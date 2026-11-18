// SharpSCTP
// Copyright (C) 2026 Lukas Volf, assisted by Claude Code
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

using SharpSCTP.Chunks;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SharpSCTP
{
    /// <summary>
    /// An SCTP association (RFC 9260) over a datagram transport of the caller's: SCTP packets the transport receives are
    /// handed to <see cref="Receive(ReadOnlySpan{byte})"/>, and the packets the association sends go to the delegate it was
    /// created with. Over DTLS this is SCTP as WebRTC data channels run it (RFC 8261): one association, no IP addresses.
    /// </summary>
    /// <remarks>
    /// Thread-safe. Events are raised one at a time, in order, never while the association's lock is held, so a handler may
    /// call back into the association; they are raised on whichever thread is in the association at the time: the one in
    /// <see cref="Receive(ReadOnlySpan{byte})"/>, a timer's, or the caller's. The send delegate is likewise never called
    /// concurrently or under the lock.
    /// <para>
    /// The steady state allocates nothing: packets, messages and chunks are pooled. The price is that a
    /// <see cref="MessageReceived"/> handler is given its message only for the time it runs: <see cref="SctpMessageEventArgs.Data"/>
    /// and the arguments object itself are reused after it returns, so a handler that keeps a message copies it.
    /// </para>
    /// </remarks>
    public sealed partial class SctpAssociation : IDisposable
    {
        private const int MinFragment = 64;

        private readonly object _lock = new object();
        private readonly SctpAssociationOptions _options;
        private readonly Action<byte[], int, int> _sendPacket;
        private readonly HMACSHA256 _cookieMac = new HMACSHA256(SecureRandom.Bytes(32));

        // packets to send, and events to raise: queued under the lock, sent and raised after it, one thread at a time
        private readonly object _outboxLock = new object();
        private readonly Queue<(byte[] Buffer, int Length)> _outbox = new Queue<(byte[], int)>(32);
        private bool _outboxDraining;
        private readonly object _eventsLock = new object();
        private readonly Queue<PendingEvent> _events = new Queue<PendingEvent>(32);
        private bool _eventsDraining;
        private readonly SctpMessageEventArgs _messageArgs = new SctpMessageEventArgs();
        private readonly SctpStreamEventArgs _streamArgs = new SctpStreamEventArgs();

        private readonly PacketBuilder _builder;
        private readonly List<ChunkRef> _chunks = new List<ChunkRef>(16);
        private readonly SackChunk _sackIn = new SackChunk();
        private readonly ForwardTsnChunk _forwardTsnIn = new ForwardTsnChunk();
        private readonly IForwardTsnChunk _iforwardTsnIn = new IForwardTsnChunk();
        private readonly Action _onT1, _onT2, _onT3, _onSackTimer, _onHeartbeatTimer, _onReconfigTimer;

        private enum EventKind : byte
        {
            Action,
            Message,
            BufferedAmountLow,
        }

        private struct PendingEvent
        {
            public EventKind Kind;
            public Action Action;
            public ushort StreamId;
            public uint Ppid;
            public bool Unordered;
            public byte[] Buffer;  // of a message: rented, returned once its handler returns
            public int Length;
        }

        private readonly SctpTimer _t1;          // INIT and COOKIE ECHO
        private readonly SctpTimer _t2;          // SHUTDOWN and SHUTDOWN ACK
        private readonly SctpTimer _t3;          // retransmission of DATA, and FORWARD TSN
        private readonly SctpTimer _sackTimer;   // delayed SACK
        private readonly SctpTimer _heartbeatTimer;
        private readonly SctpTimer _reconfigTimer;

        private SctpState _state = SctpState.Closed;
        private bool _terminated;
        private bool _disposed;
        private TaskCompletionSource<bool> _connected = NewCompletion();
        private readonly TaskCompletionSource<bool> _closed = NewCompletion();

        // the TCB of both directions
        private uint _localTag;
        private uint _peerTag;
        private uint _localInitialTsn;
        private uint _peerInitialTsn;
        private ushort _outboundStreamCount;
        private ushort _inboundStreamCount;
        private bool _peerForwardTsn;
        private bool _peerReConfig;
        private bool _peerZeroChecksum;
        private bool _interleaving;
        private int _errorCount;

        // the handshake
        private InitChunk _init;
        private CookieEchoChunk _cookieEcho;
        private long _t1Rto;

        // round trip and timeout (RFC 9260 6.3)
        private bool _hasRtt;
        private double _srtt;
        private double _rttvar;
        private long _rto;

        // heartbeat
        private bool _heartbeatOutstanding;
        private ulong _heartbeatNonce;

        // control chunks waiting for the next packet
        private readonly List<Chunk> _control = new List<Chunk>();

        // statistics, of the association's whole life
        private long _packetsSent, _packetsReceived, _bytesSent, _bytesReceived;
        private long _chunksSent, _chunksRetransmitted, _bytesRetransmitted;
        private long _messagesSent, _messagesReceived, _userBytesSent, _userBytesReceived, _messagesAbandoned;
        private long _fastRetransmits, _retransmissionTimeouts;

        /// <summary>A new association, closed. <paramref name="sendPacket"/> transmits a packet: the buffer is the association's no more once it returns.</summary>
        public SctpAssociation(SctpAssociationOptions options, Action<byte[], int, int> sendPacket)
        {
            _options = (options ?? new SctpAssociationOptions()).Clone();
            _sendPacket = sendPacket ?? throw new ArgumentNullException(nameof(sendPacket));
            if (_options.MaxPacketSize < 256 || _options.MaxPacketSize > 65535)
                throw new ArgumentOutOfRangeException(nameof(options), "MaxPacketSize must be between 256 and 65535.");
            if (_options.OutboundStreams == 0 || _options.InboundStreams == 0)
                throw new ArgumentOutOfRangeException(nameof(options), "There must be at least one stream in each direction.");

            _builder = new PacketBuilder(_options.MaxPacketSize);
            // the handlers' delegates made once: a method group converted on each fire would allocate
            _onT1 = OnT1;
            _onT2 = OnT2;
            _onT3 = OnT3;
            _onSackTimer = OnSackTimer;
            _onHeartbeatTimer = OnHeartbeatTimer;
            _onReconfigTimer = OnReconfigTimer;
            _t1 = new SctpTimer(t => OnTimer(t, _onT1));
            _t2 = new SctpTimer(t => OnTimer(t, _onT2));
            _t3 = new SctpTimer(t => OnTimer(t, _onT3));
            _sackTimer = new SctpTimer(t => OnTimer(t, _onSackTimer));
            _heartbeatTimer = new SctpTimer(t => OnTimer(t, _onHeartbeatTimer));
            _reconfigTimer = new SctpTimer(t => OnTimer(t, _onReconfigTimer));
            _rto = (long)_options.RtoInitial.TotalMilliseconds;
        }

        /// <summary>The state changed.</summary>
        public event EventHandler<SctpStateChangedEventArgs> StateChanged;

        /// <summary>The association is established: messages may be sent.</summary>
        public event EventHandler Connected;

        /// <summary>The association closed, for good.</summary>
        public event EventHandler<SctpClosedEventArgs> Closed;

        /// <summary>
        /// A message arrived, whole. Its data, and the arguments object, are the handler's only while it runs: they are reused
        /// once it returns, so a handler that keeps the message copies it (<c>e.Data.ToArray()</c>).
        /// </summary>
        public event EventHandler<SctpMessageEventArgs> MessageReceived;

        /// <summary>Streams were reset, of either direction (RFC 6525).</summary>
        public event EventHandler<SctpStreamsResetEventArgs> StreamsReset;

        /// <summary>The bytes queued of a stream fell to its threshold, or below (<see cref="SetBufferedAmountLowThreshold"/>).</summary>
        public event EventHandler<SctpStreamEventArgs> BufferedAmountLow;

        /// <summary>The peer restarted the association (RFC 9260 5.2.4 A): all that was queued and all the streams' sequence numbers are gone.</summary>
        public event EventHandler Restarted;

        public SctpAssociationOptions Options => _options.Clone();

        public SctpState State
        {
            get { lock (_lock) return _state; }
        }

        /// <summary>
        /// The peer's port, of <see cref="SctpAssociationOptions.RemotePort"/>. It may be set until the association connects,
        /// as WebRTC learns it of the peer's description ("a=sctp-port") after the association is made.
        /// </summary>
        public ushort RemotePort
        {
            get { lock (_lock) return _options.RemotePort; }
            set
            {
                lock (_lock)
                {
                    if (_state != SctpState.Closed || _terminated)
                        throw new InvalidOperationException("The peer's port is fixed once the association connects.");
                    _options.RemotePort = value;
                }
            }
        }

        /// <summary>Streams this side may send on, as negotiated; 0 until established.</summary>
        public ushort OutboundStreams
        {
            get { lock (_lock) return _outboundStreamCount; }
        }

        /// <summary>Streams the peer may send on, as negotiated; 0 until established.</summary>
        public ushort InboundStreams
        {
            get { lock (_lock) return _inboundStreamCount; }
        }

        /// <summary>Whether the peer supports partial reliability (RFC 3758); known once established.</summary>
        public bool PeerSupportsPartialReliability
        {
            get { lock (_lock) return _peerForwardTsn && _options.PartialReliability; }
        }

        /// <summary>Whether the peer supports stream reset (RFC 6525); known once established.</summary>
        public bool PeerSupportsStreamReset
        {
            get { lock (_lock) return _peerReConfig && _options.StreamReset; }
        }

        /// <summary>Whether messages are interleaved (I-DATA, RFC 8260): both sides offered it. Known once established.</summary>
        public bool MessageInterleavingInUse
        {
            get { lock (_lock) return _interleaving; }
        }

        /// <summary>Whether packets are sent with a zero checksum (RFC 9653): both sides accept them.</summary>
        public bool ZeroChecksumInUse
        {
            get { lock (_lock) return _options.ZeroChecksum && _peerZeroChecksum; }
        }

        /// <summary>The current retransmission timeout.</summary>
        public TimeSpan Rto
        {
            get { lock (_lock) return TimeSpan.FromMilliseconds(_rto); }
        }

        /// <summary>The smoothed round-trip time, or null before one is measured.</summary>
        public TimeSpan? SmoothedRtt
        {
            get { lock (_lock) return _hasRtt ? TimeSpan.FromMilliseconds(_srtt) : (TimeSpan?)null; }
        }

        /// <summary>The congestion window, in bytes.</summary>
        public int CongestionWindow
        {
            get { lock (_lock) return _cwnd; }
        }

        /// <summary>Bytes in flight: sent and not yet acknowledged.</summary>
        public int BytesInFlight
        {
            get { lock (_lock) return _flightSize; }
        }

        /// <summary>Bytes of all streams queued and not yet sent.</summary>
        public long BufferedAmount
        {
            get { lock (_lock) return _sendQueueBytes; }
        }

        /// <summary>Completes when the association closes, of whatever reason.</summary>
        public Task Completion => _closed.Task;

        /// <summary>
        /// Starts the handshake, as the side that sends the INIT, and completes once established. Both sides may connect at once,
        /// as WebRTC endpoints do: the INITs crossing make one association (RFC 9260 5.2.1). A side that does not connect still
        /// answers an INIT and becomes established of the peer's.
        /// </summary>
        public Task ConnectAsync(CancellationToken cancellationToken = default)
        {
            Task task;
            lock (_lock)
            {
                ThrowIfDisposed();
                if (_terminated)
                    throw new InvalidOperationException("The association is closed.");
                if (_state == SctpState.Closed)
                    StartHandshake();
                task = _connected.Task;
            }
            Flush();
            if (!cancellationToken.CanBeCanceled || task.IsCompleted)
                return task;
            return WaitAsync(task, cancellationToken);
        }

        private static async Task WaitAsync(Task task, CancellationToken cancellationToken)
        {
            var cancelled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (cancellationToken.Register(() => cancelled.TrySetCanceled(cancellationToken)))
                await (await Task.WhenAny(task, cancelled.Task).ConfigureAwait(false)).ConfigureAwait(false);
        }

        /// <summary>An SCTP packet received from the transport. Malformed packets, and packets of a wrong checksum, are dropped.</summary>
        public void Receive(byte[] buffer, int offset, int count) => Receive(new ReadOnlySpan<byte>(buffer, offset, count));

        /// <summary>An SCTP packet received from the transport. Malformed packets, and packets of a wrong checksum, are dropped.</summary>
        public void Receive(ReadOnlySpan<byte> packet)
        {
            if (!SctpPacket.Verify(packet, _options.ZeroChecksum, out _))
            {
                Log("dropped a packet of a wrong checksum");
                return;
            }
            lock (_lock)
            {
                if (_disposed)
                    return;
                // the chunks are read where they are: none is made an object but those of the handshake and of control
                if (SctpPacket.Scan(packet, _chunks))
                {
                    _packetsReceived++;
                    _bytesReceived += packet.Length;
                    Process(packet);
                }
                else
                    Log("dropped a malformed packet");
            }
            Flush();
        }

        /// <summary>
        /// Queues a message on a stream. Throws if the association is not established, the stream is not one of those
        /// negotiated or is being reset, the message is empty (SCTP cannot carry one), or the send buffer is full.
        /// </summary>
        public void Send(ushort streamId, uint payloadProtocolId, ReadOnlySpan<byte> data, SctpSendOptions options = null)
        {
            lock (_lock)
                Enqueue(streamId, payloadProtocolId, data, options ?? SctpSendOptions.Default);
            Flush();
        }

        /// <summary>Bytes of a stream queued and not yet sent.</summary>
        public long GetBufferedAmount(ushort streamId)
        {
            lock (_lock)
                return _outStreams.TryGetValue(streamId, out OutboundStream stream) ? stream.Buffered : 0;
        }

        /// <summary>The bytes queued of a stream at or below which <see cref="BufferedAmountLow"/> is raised, when they fall to it.</summary>
        public void SetBufferedAmountLowThreshold(ushort streamId, long threshold)
        {
            lock (_lock)
                GetOutStream(streamId).LowThreshold = Math.Max(0, threshold);
        }

        /// <summary>
        /// The stream's share of the link while others have messages queued too: streams are served by weighted fair queueing,
        /// each in proportion to its priority (RFC 8260 3.6). The priorities of WebRTC (RFC 8831 6.4) are 128 below normal,
        /// 256 normal (the default), 512 high and 1024 extra high; 0 counts as 1.
        /// </summary>
        public void SetStreamPriority(ushort streamId, ushort priority)
        {
            lock (_lock)
                SetPriority(streamId, priority);
        }

        /// <summary>The stream's priority, of <see cref="SetStreamPriority"/>.</summary>
        public ushort GetStreamPriority(ushort streamId)
        {
            lock (_lock)
                return _outStreams.TryGetValue(streamId, out OutboundStream stream) ? stream.Priority : DefaultStreamPriority;
        }

        /// <summary>A snapshot of the association's counters and of its state, as RTCSctpTransportStats has some of them.</summary>
        public SctpStatistics GetStatistics()
        {
            lock (_lock)
            {
                int unacknowledged = 0;
                foreach (OutboundChunk chunk in _outstanding)
                    if (!chunk.Acked && !chunk.Abandoned)
                        unacknowledged++;
                return new SctpStatistics
                {
                    PacketsSent = _packetsSent,
                    PacketsReceived = _packetsReceived,
                    BytesSent = _bytesSent,
                    BytesReceived = _bytesReceived,
                    MessagesSent = _messagesSent,
                    MessagesReceived = _messagesReceived,
                    MessageBytesSent = _userBytesSent,
                    MessageBytesReceived = _userBytesReceived,
                    MessagesAbandoned = _messagesAbandoned,
                    DataChunksSent = _chunksSent,
                    DataChunksRetransmitted = _chunksRetransmitted,
                    BytesRetransmitted = _bytesRetransmitted,
                    FastRetransmits = _fastRetransmits,
                    RetransmissionTimeouts = _retransmissionTimeouts,
                    UnacknowledgedChunks = unacknowledged,
                    CongestionWindow = _cwnd,
                    SlowStartThreshold = _ssthresh,
                    BytesInFlight = _flightSize,
                    PeerReceiveWindow = _peerRwnd,
                    ReceiveWindow = (uint)Math.Max(0, _options.ReceiveWindow - _receiveBuffered),
                    BufferedAmount = _sendQueueBytes,
                    SmoothedRtt = _hasRtt ? TimeSpan.FromMilliseconds(_srtt) : (TimeSpan?)null,
                    Rto = TimeSpan.FromMilliseconds(_rto),
                    Mtu = _options.MaxPacketSize,
                };
            }
        }

        /// <summary>
        /// Resets the outgoing streams' sequence numbers (RFC 6525), once what is queued on them is sent; as a WebRTC data
        /// channel closes. Nothing more may be sent on them until <see cref="StreamsReset"/> tells of it. Throws if the peer
        /// does not support stream reset.
        /// </summary>
        public void ResetStreams(params ushort[] streamIds)
        {
            lock (_lock)
                RequestReset(streamIds);
            Flush();
        }

        /// <summary>Shuts the association down gracefully (RFC 9260 9.2), once all that is queued is acknowledged, and completes once closed.</summary>
        public Task ShutdownAsync()
        {
            lock (_lock)
            {
                if (!_disposed)
                    StartShutdown();
            }
            Flush();
            return _closed.Task;
        }

        /// <summary>Closes the association at once, telling the peer with an ABORT of the reason given.</summary>
        public void Abort(string reason = null)
        {
            lock (_lock)
            {
                if (!_disposed)
                    AbortLocally(reason);
            }
            Flush();
        }

        /// <summary>Aborts the association, if it is open, and frees its timers.</summary>
        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                    return;
                AbortLocally("disposed");
                _disposed = true;
                _t1.Dispose();
                _t2.Dispose();
                _t3.Dispose();
                _sackTimer.Dispose();
                _heartbeatTimer.Dispose();
                _reconfigTimer.Dispose();
                _cookieMac.Dispose();
            }
            Flush();
        }

        // ---- processing of a packet received, under the lock ----

        private bool HasTcb => _state != SctpState.Closed;

        private bool Logging => _options.Log != null;

        private static uint VerificationTagOf(ReadOnlySpan<byte> packet) => BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(4));

        private bool DataStates => _state == SctpState.Established || _state == SctpState.ShutdownPending || _state == SctpState.ShutdownSent;

        private void Process(ReadOnlySpan<byte> packet)
        {
            ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2));
            if (destinationPort != _options.LocalPort)
            {
                if (Logging)
                    Log("dropped a packet of port " + destinationPort);
                return;
            }
            uint verificationTag = VerificationTagOf(packet);

            ChunkRef first = _chunks[0];
            if (first.Type == (byte)ChunkType.Init)
            {
                // RFC 9260 8.5.1: an INIT is alone, of a tag of zero
                if (_chunks.Count == 1 && verificationTag == 0 && Parse(packet, first) is InitChunk init)
                    HandleInit(init);
                return;
            }
            foreach (ChunkRef chunk in _chunks)
                if (chunk.Type == (byte)ChunkType.Init)
                    return;

            int index = 0;
            if (first.Type == (byte)ChunkType.CookieEcho)
            {
                if (!(Parse(packet, first) is CookieEchoChunk echo) || !HandleCookieEcho(verificationTag, echo))
                    return;
                index = 1;
            }
            else if (!HasTcb)
            {
                HandleOutOfTheBlue(verificationTag);
                return;
            }
            else if (!AcceptVerificationTag(packet, verificationTag))
            {
                return;
            }

            bool dataReceived = false;
            bool sackNow = false;
            for (; index < _chunks.Count && HasTcb; index++)
            {
                ChunkRef chunk = _chunks[index];
                ReadOnlySpan<byte> value = chunk.Value(packet);
                switch ((ChunkType)chunk.Type)
                {
                    // the chunks of the steady state, read in place or into objects reused
                    case ChunkType.Data:
                    case ChunkType.IData:
                        bool idata = chunk.Type == (byte)ChunkType.IData;
                        if (idata != _interleaving)
                        {
                            // RFC 8260 2.2: DATA once I-DATA is negotiated, or I-DATA when it is not
                            AbortLocally(idata ? "an I-DATA chunk, of message interleaving not negotiated" : "a DATA chunk, of message interleaving negotiated", SctpCloseReason.ProtocolViolation);
                            return;
                        }
                        if (DataStates)
                        {
                            dataReceived = true;
                            sackNow |= HandleData(chunk.Flags, value, idata);
                        }
                        continue;
                    case ChunkType.Sack:
                        if (_state >= SctpState.Established && SackChunk.ParseInto(value, _sackIn))
                            HandleSack(_sackIn, true);
                        continue;
                    case ChunkType.ForwardTsn:
                        if (_interleaving)
                        {
                            AbortLocally("a FORWARD TSN, of message interleaving negotiated", SctpCloseReason.ProtocolViolation);
                            return;
                        }
                        if (_options.PartialReliability && DataStates && ForwardTsnChunk.ParseInto(value, _forwardTsnIn))
                        {
                            HandleForwardTsn(_forwardTsnIn);
                            sackNow = true;
                            dataReceived = true;
                        }
                        continue;
                    case ChunkType.IForwardTsn:
                        if (!_interleaving)
                        {
                            AbortLocally("an I-FORWARD TSN, of message interleaving not negotiated", SctpCloseReason.ProtocolViolation);
                            return;
                        }
                        if (_options.PartialReliability && DataStates && IForwardTsnChunk.ParseInto(value, _iforwardTsnIn))
                        {
                            HandleIForwardTsn(_iforwardTsnIn);
                            sackNow = true;
                            dataReceived = true;
                        }
                        continue;
                }

                // the rest, rare, as objects
                Chunk parsed = Parse(packet, chunk);
                if (parsed == null)
                    break;
                switch (parsed)
                {
                    case InitChunk initAck:
                        HandleInitAck(initAck);
                        return;
                    case CookieEchoChunk _:
                        // only as the first chunk
                        break;
                    case CookieAckChunk _:
                        if (_state == SctpState.CookieEchoed)
                            EnterEstablished();
                        break;
                    case HeartbeatChunk heartbeat:
                        if (!heartbeat.IsAck)
                            QueueControl(new HeartbeatChunk(true, heartbeat.Value));
                        else
                            HandleHeartbeatAck(heartbeat);
                        break;
                    case AbortChunk abort:
                        Terminate(SctpCloseReason.AbortedByPeer, Describe("aborted by the peer", abort.Causes));
                        return;
                    case ShutdownChunk shutdown:
                        HandleShutdown(shutdown);
                        break;
                    case ShutdownAckChunk _:
                        HandleShutdownAck();
                        break;
                    case ShutdownCompleteChunk _:
                        if (_state == SctpState.ShutdownAckSent)
                            Terminate(SctpCloseReason.Shutdown, "shut down");
                        return;
                    case ErrorChunk error:
                        HandleError(error);
                        break;
                    case ReConfigChunk reconfig:
                        if (_options.StreamReset && _state >= SctpState.Established)
                            HandleReConfig(reconfig);
                        break;
                    case UnknownChunk unknown:
                        // RFC 9260 3.2: the upper two bits of the type say what to do of a chunk unrecognized
                        int action = unknown.TypeValue >> 6;
                        if (action == 1 || action == 3)
                            QueueControl(new ErrorChunk(new List<ErrorCause> { new ErrorCause(ErrorCauseCode.UnrecognizedChunkType, unknown.Raw) }));
                        if (action == 0 || action == 1)
                            index = _chunks.Count;
                        break;
                }
            }

            if (dataReceived && HasTcb)
                AfterData(sackNow);
            Transmit();
        }

        private static Chunk Parse(ReadOnlySpan<byte> packet, ChunkRef chunk) =>
            Chunk.Parse(chunk.Type, chunk.Flags, chunk.Value(packet), chunk.Raw(packet));

        /// <summary>RFC 9260 8.5: of a packet of a TCB, its tag must be this side's, but of an ABORT or SHUTDOWN COMPLETE of the T bit.</summary>
        private bool AcceptVerificationTag(ReadOnlySpan<byte> packet, uint verificationTag)
        {
            ChunkRef first = _chunks[0];
            bool tagReflected = (first.Flags & 1) != 0;
            if (first.Type == (byte)ChunkType.Abort)
            {
                uint expected = tagReflected ? _peerTag : _localTag;
                if (verificationTag == expected && (_state != SctpState.CookieWait || !tagReflected) && Parse(packet, first) is AbortChunk abort)
                    Terminate(SctpCloseReason.AbortedByPeer, Describe("aborted by the peer", abort.Causes));
                return false;
            }
            if (first.Type == (byte)ChunkType.ShutdownComplete)
            {
                uint expected = tagReflected ? _peerTag : _localTag;
                if (verificationTag == expected && _state == SctpState.ShutdownAckSent)
                    Terminate(SctpCloseReason.Shutdown, "shut down");
                return false;
            }
            if (first.Type == (byte)ChunkType.ShutdownAck && (_state == SctpState.CookieWait || _state == SctpState.CookieEchoed))
            {
                // RFC 9260 8.5.1 E: as out of the blue
                SendOutOfTheBlue(new ShutdownCompleteChunk(true), verificationTag);
                return false;
            }
            if (verificationTag != _localTag)
            {
                Log("dropped a packet of a wrong verification tag");
                return false;
            }
            return true;
        }

        /// <summary>RFC 9260 8.4: a packet of no association.</summary>
        private void HandleOutOfTheBlue(uint verificationTag)
        {
            foreach (ChunkRef chunk in _chunks)
            {
                switch ((ChunkType)chunk.Type)
                {
                    case ChunkType.Abort:
                    case ChunkType.ShutdownComplete:
                    case ChunkType.CookieAck:
                    case ChunkType.Error:
                        return;
                    case ChunkType.ShutdownAck:
                        SendOutOfTheBlue(new ShutdownCompleteChunk(true), verificationTag);
                        return;
                }
            }
            SendOutOfTheBlue(new AbortChunk(true, null), verificationTag);
        }

        private void SendOutOfTheBlue(Chunk chunk, uint verificationTag)
        {
            BeginPacket(verificationTag).TryAdd(chunk);
            EmitPacket(false);
        }

        private void HandleError(ErrorChunk error)
        {
            foreach (ErrorCause cause in error.Causes)
            {
                if (cause.Code == ErrorCauseCode.StaleCookie && _state == SctpState.CookieEchoed)
                {
                    // RFC 9260 5.2.6: start over
                    Log("stale cookie: the handshake starts over");
                    _cookieEcho = null;
                    SetState(SctpState.CookieWait);
                    SendHandshakePacket(0, _init);
                    _t1.Start(_t1Rto);
                }
                else if (cause.Code == ErrorCauseCode.UnrecognizedChunkType && cause.Info.Length > 0)
                {
                    if (cause.Info[0] == (byte)ChunkType.ReConfig)
                        _peerReConfig = false;
                    else if (cause.Info[0] == (byte)ChunkType.ForwardTsn)
                        _peerForwardTsn = false;
                    Log("the peer did not recognize chunk type " + cause.Info[0]);
                }
                else
                {
                    Log("the peer reported: " + cause);
                }
            }
        }

        // ---- the round trip, timeout and error count ----

        private void MeasureRtt(long rtt)
        {
            if (rtt < 0)
                return;
            // RFC 9260 6.3.1
            if (!_hasRtt)
            {
                _srtt = rtt;
                _rttvar = rtt / 2.0;
                _hasRtt = true;
            }
            else
            {
                _rttvar = 0.75 * _rttvar + 0.25 * Math.Abs(_srtt - rtt);
                _srtt = 0.875 * _srtt + 0.125 * rtt;
            }
            _rto = ClampRto((long)(_srtt + Math.Max(4 * _rttvar, 10)));
        }

        private long ClampRto(long rto) =>
            Math.Min(Math.Max(rto, (long)_options.RtoMin.TotalMilliseconds), (long)_options.RtoMax.TotalMilliseconds);

        private void BackOffRto() => _rto = ClampRto(_rto * 2);

        /// <summary>A timeout of the peer: the association closes past the limit (RFC 9260 8.1). False then.</summary>
        private bool CountError(string what)
        {
            _errorCount++;
            if (_errorCount > _options.MaxRetransmissions)
            {
                AbortLocally("too many retransmissions", SctpCloseReason.Timeout);
                return false;
            }
            if (Logging)
                Log(what + ", error count " + _errorCount);
            return true;
        }

        // ---- timers ----

        private void OnTimer(SctpTimer timer, Action handler)
        {
            lock (_lock)
            {
                if (_disposed || !timer.TryConsume())
                    return;
                try
                {
                    handler();
                }
                catch (Exception e)
                {
                    Log("timer failed: " + e);
                }
            }
            Flush();
        }

        private void OnHeartbeatTimer()
        {
            if (_state != SctpState.Established && _state != SctpState.ShutdownPending)
                return;
            if (_heartbeatOutstanding)
            {
                if (!CountError("a heartbeat went unanswered"))
                    return;
                BackOffRto();
            }
            byte[] info = new byte[16];
            _heartbeatNonce = ((ulong)SecureRandom.UInt32() << 32) | SecureRandom.UInt32();
            System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(info, Clock.Now);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(8), _heartbeatNonce);
            _heartbeatOutstanding = true;
            QueueControl(HeartbeatChunk.Create(info));
            Transmit();
            StartHeartbeatTimer();
        }

        private void StartHeartbeatTimer()
        {
            if (_options.HeartbeatInterval > TimeSpan.Zero)
                _heartbeatTimer.Start((long)_options.HeartbeatInterval.TotalMilliseconds + _rto);
        }

        private void HandleHeartbeatAck(HeartbeatChunk ack)
        {
            byte[] info = ack.Info;
            if (info == null || info.Length != 16 || !_heartbeatOutstanding)
                return;
            if (System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(info.AsSpan(8)) != _heartbeatNonce)
                return;
            _heartbeatOutstanding = false;
            _errorCount = 0;
            MeasureRtt(Clock.Now - System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(info));
        }

        // ---- state, closing, events and output ----

        private void SetState(SctpState state)
        {
            if (_state == state)
                return;
            SctpState old = _state;
            _state = state;
            if (Logging)
                Log("state " + old + " -> " + state);
            Raise(() => StateChanged?.Invoke(this, new SctpStateChangedEventArgs(old, state)));
        }

        private void AbortLocally(string reason, SctpCloseReason closeReason = SctpCloseReason.Aborted, ushort cause = ErrorCauseCode.UserInitiatedAbort)
        {
            if (_terminated)
                return;
            // of COOKIE-WAIT, the peer's tag is not known: there is no one to tell
            if (HasTcb && _state != SctpState.CookieWait)
            {
                BeginPacket(_peerTag).TryAdd(new AbortChunk(false, new List<ErrorCause> { ErrorCause.Text(cause, reason) }));
                EmitPacket(UseZeroChecksum);
            }
            Terminate(closeReason, reason ?? "aborted");
        }

        private void Terminate(SctpCloseReason reason, string message)
        {
            if (_terminated)
                return;
            _terminated = true;
            _t1.Stop();
            _t2.Stop();
            _t3.Stop();
            _sackTimer.Stop();
            _heartbeatTimer.Stop();
            _reconfigTimer.Stop();
            ClearSendState();
            _control.Clear();
            SetState(SctpState.Closed);
            if (Logging)
                Log("closed: " + reason + ", " + message);
            var exception = new SctpException(reason, message);
            TaskCompletionSource<bool> connected = _connected;
            Raise(() => connected.TrySetException(exception));
            Raise(() =>
            {
                Closed?.Invoke(this, new SctpClosedEventArgs(reason, message));
                _closed.TrySetResult(true);
            });
        }

        private static string Describe(string what, List<ErrorCause> causes)
        {
            if (causes == null || causes.Count == 0)
                return what;
            return what + ": " + string.Join(", ", causes);
        }

        private void QueueControl(Chunk chunk) => _control.Add(chunk);

        private bool UseZeroChecksum => _options.ZeroChecksum && _peerZeroChecksum;

        /// <summary>The packet builder, begun anew for a packet of the tag given; <see cref="EmitPacket"/> queues what it holds.</summary>
        private PacketBuilder BeginPacket(uint verificationTag)
        {
            _builder.Begin(_options.LocalPort, _options.RemotePort, verificationTag);
            return _builder;
        }

        private void EmitPacket(bool zeroChecksum)
        {
            byte[] buffer = _builder.Detach(zeroChecksum, out int length);
            _packetsSent++;
            _bytesSent += length;
            lock (_outboxLock)
                _outbox.Enqueue((buffer, length));
        }

        private void Raise(Action action) => Enqueue(new PendingEvent { Kind = EventKind.Action, Action = action });

        /// <summary>A message to deliver, in a rented buffer that is returned once the handler returns.</summary>
        private void RaiseMessage(ushort streamId, uint ppid, byte[] buffer, int length, bool unordered)
        {
            _messagesReceived++;
            _userBytesReceived += length;
            Enqueue(new PendingEvent { Kind = EventKind.Message, StreamId = streamId, Ppid = ppid, Buffer = buffer, Length = length, Unordered = unordered });
        }

        private void RaiseBufferedAmountLow(ushort streamId) =>
            Enqueue(new PendingEvent { Kind = EventKind.BufferedAmountLow, StreamId = streamId });

        private void Enqueue(PendingEvent e)
        {
            lock (_eventsLock)
                _events.Enqueue(e);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SctpAssociation));
        }

        private void Log(string message)
        {
            Action<string> log = _options.Log;
            if (log != null)
            {
                try
                {
                    log(message);
                }
                catch
                {
                    // a logger of its own failure
                }
            }
        }

        /// <summary>The packets queued, sent, then the events raised: each of one thread at a time, in order, not under the lock.</summary>
        private void Flush()
        {
            FlushOutbox();
            FlushEvents();
        }

        private void FlushOutbox()
        {
            (byte[] Buffer, int Length) packet;
            lock (_outboxLock)
            {
                if (_outboxDraining || _outbox.Count == 0)
                    return;
                _outboxDraining = true;
                packet = _outbox.Dequeue();
            }
            while (true)
            {
                try
                {
                    _sendPacket(packet.Buffer, 0, packet.Length);
                }
                catch (Exception e)
                {
                    // a datagram lost: SCTP retransmits
                    Log("the transport failed to send: " + e.Message);
                }
                ArrayPool<byte>.Shared.Return(packet.Buffer);
                lock (_outboxLock)
                {
                    if (_outbox.Count == 0)
                    {
                        _outboxDraining = false;
                        return;
                    }
                    packet = _outbox.Dequeue();
                }
            }
        }

        private void FlushEvents()
        {
            PendingEvent e;
            lock (_eventsLock)
            {
                if (_eventsDraining || _events.Count == 0)
                    return;
                _eventsDraining = true;
                e = _events.Dequeue();
            }
            while (true)
            {
                try
                {
                    switch (e.Kind)
                    {
                        case EventKind.Message:
                            EventHandler<SctpMessageEventArgs> received = MessageReceived;
                            if (received != null)
                            {
                                _messageArgs.Set(e.StreamId, e.Ppid, new ReadOnlyMemory<byte>(e.Buffer, 0, e.Length), e.Unordered);
                                received(this, _messageArgs);
                            }
                            break;
                        case EventKind.BufferedAmountLow:
                            EventHandler<SctpStreamEventArgs> low = BufferedAmountLow;
                            if (low != null)
                            {
                                _streamArgs.StreamId = e.StreamId;
                                low(this, _streamArgs);
                            }
                            break;
                        default:
                            e.Action();
                            break;
                    }
                }
                catch (Exception exception)
                {
                    Log("an event handler failed: " + exception);
                }
                finally
                {
                    if (e.Buffer != null)
                    {
                        _messageArgs.Set(0, 0, default, false);
                        ArrayPool<byte>.Shared.Return(e.Buffer);
                    }
                }
                lock (_eventsLock)
                {
                    if (_events.Count == 0)
                    {
                        _eventsDraining = false;
                        return;
                    }
                    e = _events.Dequeue();
                }
            }
        }

        private static TaskCompletionSource<bool> NewCompletion() =>
            new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    }

}
