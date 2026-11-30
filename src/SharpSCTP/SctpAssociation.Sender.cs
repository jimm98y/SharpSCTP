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
using System.Collections.Generic;

namespace SharpSCTP
{
    public sealed partial class SctpAssociation
    {
        // Messages and chunks are pooled, and a message's bytes are in a buffer of the shared array pool: sending allocates nothing.
        private sealed class OutboundMessage
        {
            public OutboundMessage()
            {
                Node = new LinkedListNode<OutboundMessage>(this);
            }

            public readonly LinkedListNode<OutboundMessage> Node; // of its stream's queue
            public ushort StreamId;
            public uint Ppid;
            public byte[] Data;        // rented: longer than the message
            public int Length;
            public int Offset;         // the bytes before it are in chunks
            public int LiveChunks;     // its chunks not yet acknowledged past the cumulative TSN
            public bool Unordered;
            public bool SackImmediately;
            public int MaxRetransmits; // -1: no limit
            public long ExpiresAt;     // long.MaxValue: never
            public ushort Ssn;         // of DATA, ordered
            public uint Mid;           // of I-DATA
            public uint NextFsn;       // of I-DATA
            public bool Queued;        // in its stream's queue: not all of it is in chunks yet
            public bool Abandoned;
            public int Remaining => Length - Offset;
        }

        private sealed class OutboundChunk
        {
            public readonly DataChunk Chunk = new DataChunk();
            public OutboundMessage Message;
            public int Size;
            public int Transmissions;
            public long SentAt;
            public bool Acked;        // of a gap ack block; it may still be reneged
            public bool InFlight;
            public bool Retransmit;
            public bool Abandoned;
            public int MissIndications;
            public bool FastRetransmitted;
            public uint Tsn => Chunk.Tsn;
        }

        private sealed class OutboundStream
        {
            public OutboundStream()
            {
                ScheduleNode = new LinkedListNode<OutboundStream>(this);
            }

            public readonly LinkedListNode<OutboundStream> ScheduleNode; // in the schedule while its queue is not empty
            public ushort Id;
            public ushort Priority = DefaultStreamPriority;
            public double FinishTime; // of the weighted fair queue: when its next unit would finish being sent
            public ushort NextSsn;
            public uint NextOrderedMid;
            public uint NextUnorderedMid;
            public long Buffered;
            public long LowThreshold;
            public bool Resetting;   // asked to reset: nothing more is sent on it
            public readonly LinkedList<OutboundMessage> Queue = new LinkedList<OutboundMessage>();
            public bool Scheduled => ScheduleNode.List != null;
        }

        private readonly Stack<OutboundMessage> _messagePool = new Stack<OutboundMessage>();
        private readonly Stack<OutboundChunk> _chunkPool = new Stack<OutboundChunk>();
        private readonly SackChunk _cumulativeAck = new SackChunk();
        private readonly ForwardTsnChunk _forwardTsnOut = new ForwardTsnChunk();
        private readonly IForwardTsnChunk _iforwardTsnOut = new IForwardTsnChunk();
        private readonly Dictionary<ushort, ushort> _forwardSsns = new Dictionary<ushort, ushort>();
        private readonly Dictionary<(ushort, bool), uint> _forwardMids = new Dictionary<(ushort, bool), uint>();

        /// <summary>A message back to its pool, once nothing refers to it: not queued, and none of its chunks outstanding.</summary>
        private void TryRelease(OutboundMessage message)
        {
            if (message.Queued || message.LiveChunks > 0 || message.Data == null)
                return;
            ReturnData(message.Data);
            message.Data = null;
            _messagePool.Push(message);
        }

        // The buffers of messages acknowledged, kept of the association for those to come: of each size of a power of two
        // of 256 bytes to 64 KB, as many as MaxSpareData bytes of all - of the array pool's alone, each rented of the thread
        // that sends and returned of the one a SACK comes of, so of neither's own cache: of 1000 data channels of 30
        // messages a second, 4 in 10 a new array, all that a data channel allocated. Of the association's lock.
        private const int SpareDataClasses = 9, MinSpareData = 256, MaxSpareData = 256 * 1024;
        private readonly Stack<byte[]>[] _spareData = new Stack<byte[]>[SpareDataClasses];
        private int _spareDataBytes;

        // of a length, its size: 256 << the class; -1 of none of the sizes kept
        private static int DataClass(int length)
        {
            int size = MinSpareData;
            for (int c = 0; c < SpareDataClasses; c++, size <<= 1)
            {
                if (length <= size)
                    return c;
            }
            return -1;
        }

        private byte[] RentData(int length)
        {
            int c = DataClass(length);
            if (c >= 0 && _spareData[c] is { Count: > 0 } spare)
            {
                byte[] buffer = spare.Pop();
                _spareDataBytes -= buffer.Length;
                return buffer;
            }
            // of the pool, of a size of its own of a power of two too: of the class's size, to be kept
            return ArrayPool<byte>.Shared.Rent(c >= 0 ? MinSpareData << c : length);
        }

        private void ReturnData(byte[] buffer)
        {
            int c = DataClass(buffer.Length);
            if (c >= 0 && buffer.Length == MinSpareData << c && _spareDataBytes + buffer.Length <= MaxSpareData)
            {
                (_spareData[c] ??= new Stack<byte[]>()).Push(buffer);
                _spareDataBytes += buffer.Length;
                return;
            }
            ArrayPool<byte>.Shared.Return(buffer);
        }

        private void Release(OutboundChunk chunk)
        {
            OutboundMessage message = chunk.Message;
            chunk.Message = null;
            chunk.Chunk.UserData = default;
            if (message != null)
            {
                message.LiveChunks--;
                TryRelease(message);
            }
            _chunkPool.Push(chunk);
        }

        // The streams with messages queued, served by weighted fair queueing (RFC 8260 3.6), of their priorities: each unit
        // finishes in virtual time its bytes over the stream's priority after the one before, and the stream whose next unit
        // finishes first is served. A unit is one fragment with I-DATA, and a whole message with DATA, since the DATA fragments
        // of a message must have consecutive TSNs. Of equal priorities and sizes this is round robin: ties go in list order,
        // and a stream served moves to the back.
        internal const ushort DefaultStreamPriority = 256;
        private readonly LinkedList<OutboundStream> _schedule = new LinkedList<OutboundStream>();
        private double _virtualTime;
        private OutboundMessage _inProgress;   // with DATA: the message partly in chunks, whose fragments come next
        private int _queuedMessages;
        private readonly List<OutboundChunk> _outstanding = new List<OutboundChunk>(); // of TSN order, all after the cumulative ack point
        private readonly Dictionary<ushort, OutboundStream> _outStreams = new Dictionary<ushort, OutboundStream>();
        private long _sendQueueBytes;

        private uint _nextTsn;
        private uint _cumulativeAckPoint;      // the peer's cumulative TSN ack, as last told
        private uint _advancedPeerAckPoint;    // RFC 3758 3.5
        private bool _forwardTsnDue;
        private uint _peerRwnd;
        private int _cwnd;
        private int _ssthresh;
        private int _partialBytesAcked;
        private int _flightSize;
        private bool _fastRecovery;
        private uint _fastRecoveryExit;
        private bool _fastRetransmitDue;

        private int Mtu => _options.MaxPacketSize;

        private void InitializeSendSide(uint initialTsn)
        {
            _nextTsn = initialTsn;
            _cumulativeAckPoint = initialTsn - 1;
            _advancedPeerAckPoint = initialTsn - 1;
            // RFC 9260 7.2.1
            _cwnd = Math.Min(4 * Mtu, Math.Max(2 * Mtu, 4380));
            _ssthresh = int.MaxValue;
            _partialBytesAcked = 0;
            _flightSize = 0;
            _fastRecovery = false;
            _outStreams.Clear();
            InitializeReconfig(initialTsn);
        }

        private void ClearSendState()
        {
            foreach (OutboundChunk chunk in _outstanding)
                Release(chunk);
            _outstanding.Clear();
            _schedule.Clear();
            _virtualTime = 0;
            _inProgress = null;
            _queuedMessages = 0;
            _sendQueueBytes = 0;
            _flightSize = 0;
            _forwardTsnDue = false;
            foreach (OutboundStream stream in _outStreams.Values)
            {
                stream.Buffered = 0;
                while (stream.Queue.First != null)
                {
                    OutboundMessage message = stream.Queue.First.Value;
                    stream.Queue.RemoveFirst();
                    message.Queued = false;
                    TryRelease(message);
                }
            }
        }

        private OutboundStream GetOutStream(ushort streamId)
        {
            if (!_outStreams.TryGetValue(streamId, out OutboundStream stream))
                _outStreams[streamId] = stream = new OutboundStream { Id = streamId };
            return stream;
        }

        private void Unqueue(OutboundStream stream, OutboundMessage message)
        {
            if (!message.Queued)
                return;
            message.Queued = false;
            stream.Queue.Remove(message.Node);
            _queuedMessages--;
            if (_inProgress == message)
                _inProgress = null;
            if (stream.Queue.Count == 0 && stream.Scheduled)
            {
                _schedule.Remove(stream.ScheduleNode);
                if (_schedule.Count == 0)
                    _virtualTime = 0;
            }
            else if (stream.Scheduled && message.Offset == 0)
            {
                // a message dropped before any of it was sent: the stream's next unit is another
                stream.FinishTime = _virtualTime + Cost(stream);
            }
        }

        /// <summary>The virtual time the stream's next unit takes: its bytes over the stream's priority.</summary>
        private double Cost(OutboundStream stream)
        {
            OutboundMessage head = stream.Queue.First.Value;
            int bytes = head.Remaining;
            if (_interleaving)
                bytes = Math.Min(bytes, Math.Max(MinFragment, Mtu - 12 - DataChunk.HeaderLength(true)));
            return (double)bytes / Math.Max((ushort)1, stream.Priority);
        }

        private void Schedule(OutboundStream stream)
        {
            stream.FinishTime = _virtualTime + Cost(stream);
            _schedule.AddLast(stream.ScheduleNode);
        }

        /// <summary>A unit of the stream sent: virtual time moves to its finish, and the stream goes to the back, of its next unit.</summary>
        private void Served(OutboundStream stream)
        {
            if (stream.FinishTime > _virtualTime)
                _virtualTime = stream.FinishTime;
            if (stream.Scheduled)
            {
                stream.FinishTime = _virtualTime + Cost(stream);
                if (stream.ScheduleNode != _schedule.Last)
                {
                    _schedule.Remove(stream.ScheduleNode);
                    _schedule.AddLast(stream.ScheduleNode);
                }
            }
        }

        /// <summary>The scheduled stream whose next unit finishes first; of a tie, the one ahead in the list.</summary>
        private OutboundStream NextStream()
        {
            LinkedListNode<OutboundStream> best = _schedule.First;
            for (LinkedListNode<OutboundStream> node = best?.Next; node != null; node = node.Next)
                if (node.Value.FinishTime < best.Value.FinishTime)
                    best = node;
            return best?.Value;
        }

        private void SetPriority(ushort streamId, ushort priority)
        {
            OutboundStream stream = GetOutStream(streamId);
            if (stream.Priority == priority)
                return;
            stream.Priority = priority;
            if (stream.Scheduled && !(_inProgress != null && _inProgress.StreamId == streamId))
                stream.FinishTime = _virtualTime + Cost(stream);
        }

        private void Enqueue(ushort streamId, uint ppid, ReadOnlySpan<byte> data, SctpSendOptions options)
        {
            ThrowIfDisposed();
            if (_state != SctpState.Established)
                throw new InvalidOperationException("The association is " + (_state == SctpState.Closed ? "closed" : "not established") + ".");
            if (streamId >= _outboundStreamCount)
                throw new ArgumentOutOfRangeException(nameof(streamId), "Stream " + streamId + " is not one of the " + _outboundStreamCount + " negotiated.");
            if (data.Length == 0)
                throw new ArgumentException("SCTP cannot send an empty message.", nameof(data));
            OutboundStream stream = GetOutStream(streamId);
            if (stream.Resetting)
                throw new InvalidOperationException("Stream " + streamId + " is being reset.");
            if (_sendQueueBytes + data.Length > _options.MaxSendBuffer)
                throw new InvalidOperationException("The send buffer is full.");

            bool partial = _options.PartialReliability && _peerForwardTsn;
            OutboundMessage message = _messagePool.Count > 0 ? _messagePool.Pop() : new OutboundMessage();
            message.StreamId = streamId;
            message.Ppid = ppid;
            message.Data = RentData(data.Length);
            data.CopyTo(message.Data);
            message.Length = data.Length;
            message.Offset = 0;
            message.LiveChunks = 0;
            message.Unordered = options.Unordered;
            message.SackImmediately = options.SackImmediately;
            message.MaxRetransmits = partial && options.MaxRetransmits.HasValue ? Math.Max(0, options.MaxRetransmits.Value) : -1;
            message.ExpiresAt = partial && options.Lifetime.HasValue ? Clock.Now + (long)options.Lifetime.Value.TotalMilliseconds : long.MaxValue;
            message.Ssn = 0;
            message.Mid = 0;
            message.NextFsn = 0;
            message.Abandoned = false;
            stream.Queue.AddLast(message.Node);
            message.Queued = true;
            _queuedMessages++;
            if (!stream.Scheduled)
                Schedule(stream);
            _sendQueueBytes += message.Length;
            stream.Buffered += message.Length;
            Transmit();
        }

        private void ReduceBuffered(OutboundStream stream, ushort streamId, int bytes)
        {
            long before = stream.Buffered;
            stream.Buffered -= bytes;
            _sendQueueBytes -= bytes;
            if (before > stream.LowThreshold && stream.Buffered <= stream.LowThreshold)
                RaiseBufferedAmountLow(streamId);
        }

        /// <summary>The message whose fragment comes next in the round robin. Messages given up before any of them was sent are dropped.</summary>
        private OutboundMessage NextMessage(long now)
        {
            while (true)
            {
                OutboundMessage message;
                if (!_interleaving && _inProgress != null)
                    message = _inProgress;
                else if (_schedule.First != null)
                    message = NextStream().Queue.First.Value;
                else
                    return null;
                if (message.Abandoned || message.Offset == 0 && now >= message.ExpiresAt)
                {
                    OutboundStream stream = GetOutStream(message.StreamId);
                    int remaining = message.Remaining;
                    message.Abandoned = true;
                    _messagesAbandoned++;
                    Unqueue(stream, message);
                    ReduceBuffered(stream, message.StreamId, remaining);
                    TryRelease(message);
                    continue;
                }
                return message;
            }
        }

        private bool CanSendData => _state == SctpState.Established || _state == SctpState.ShutdownPending || _state == SctpState.ShutdownReceived;

        /// <summary>All that may be sent now: the SACK due, control chunks, a FORWARD TSN, retransmissions, then new data, of the windows.</summary>
        private void Transmit()
        {
            if (!HasTcb || _state == SctpState.CookieWait || _state == SctpState.CookieEchoed)
                return;
            TryStartReconfig();
            TransmitPackets();
            // a reset whose streams' messages just got their TSNs, or a SHUTDOWN once all is acknowledged
            if (TryStartReconfig() | CheckShutdown())
                TransmitPackets();
        }

        private void TransmitPackets()
        {
            long now = Clock.Now;
            bool zero = UseZeroChecksum;

            while (true)
            {
                PacketBuilder packet = BeginPacket(_peerTag);
                bool dataAdded = false;

                if (_sackDue)
                {
                    packet.TryAdd(CreateSack(packet.Remaining));
                    _sackDue = false;
                    _sackTimer.Stop();
                    _dataPacketsSinceSack = 0;
                }
                while (_control.Count > 0)
                {
                    if (!packet.TryAdd(_control[0]))
                    {
                        if (packet.IsEmpty)
                            _control.RemoveAt(0); // too large for any packet
                        break;
                    }
                    _control.RemoveAt(0);
                }
                if (_forwardTsnDue && _control.Count == 0)
                {
                    if (packet.TryAdd(CreateForwardTsn()))
                        _forwardTsnDue = false;
                }

                if (CanSendData && _control.Count == 0)
                {
                    bool retransmitting = false;
                    bool ignoreCwnd = _fastRetransmitDue;
                    _fastRetransmitDue = false;
                    for (int i = 0; i < _outstanding.Count; i++)
                    {
                        OutboundChunk chunk = _outstanding[i];
                        if (!chunk.Retransmit)
                            continue;
                        if (ShouldAbandon(chunk, now))
                        {
                            Abandon(chunk.Message);
                            continue;
                        }
                        retransmitting = true;
                        if (!ignoreCwnd && _flightSize >= _cwnd)
                            break;
                        if (_state == SctpState.ShutdownPending)
                            chunk.Chunk.Immediate = true;
                        if (!packet.TryAdd(chunk.Chunk))
                            break;
                        chunk.Retransmit = false;
                        chunk.InFlight = true;
                        chunk.Transmissions++;
                        _chunksRetransmitted++;
                        _bytesRetransmitted += chunk.Size;
                        chunk.SentAt = now;
                        _flightSize += chunk.Size;
                        dataAdded = true;
                        if (i == 0)
                            _t3.Start(_rto);
                    }
                    if (retransmitting && !dataAdded && packet.IsEmpty)
                        break;

                    // new data, once nothing is waiting to be retransmitted
                    if (!HasRetransmissions())
                        dataAdded |= AddNewData(packet, now);
                }

                if (packet.IsEmpty)
                    break;
                EmitPacket(zero);
                if (dataAdded)
                    _t3.StartIfStopped(_rto);
            }
        }

        private bool HasUnacknowledged()
        {
            foreach (OutboundChunk chunk in _outstanding)
                if (!chunk.Acked && !chunk.Abandoned)
                    return true;
            return false;
        }

        private bool HasRetransmissions()
        {
            foreach (OutboundChunk chunk in _outstanding)
                if (chunk.Retransmit)
                    return true;
            return false;
        }

        private bool AddNewData(PacketBuilder packet, long now)
        {
            bool added = false;
            while (_flightSize < _cwnd)
            {
                OutboundMessage message = NextMessage(now);
                if (message == null)
                    break;
                int room = (packet.Remaining - DataChunk.HeaderLength(_interleaving)) & ~3;
                int size = Math.Min(message.Remaining, room);
                if (size <= 0 || size < message.Remaining && size < MinFragment)
                    break;
                // RFC 9260 6.1: of a window closed, one chunk if nothing is in flight, to probe it
                if (_peerRwnd < size && !(_flightSize == 0 && !added))
                    break;

                OutboundStream stream = GetOutStream(message.StreamId);
                bool beginning = message.Offset == 0;
                if (beginning)
                {
                    if (_interleaving)
                        message.Mid = message.Unordered ? stream.NextUnorderedMid++ : stream.NextOrderedMid++;
                    else if (!message.Unordered)
                        message.Ssn = stream.NextSsn++;
                }
                OutboundChunk outbound = _chunkPool.Count > 0 ? _chunkPool.Pop() : new OutboundChunk();
                DataChunk data = outbound.Chunk;
                data.IsIData = _interleaving;
                data.Tsn = _nextTsn++;
                data.StreamId = message.StreamId;
                data.Ssn = message.Unordered ? (ushort)0 : message.Ssn;
                data.Mid = message.Mid;
                data.Fsn = _interleaving ? message.NextFsn++ : 0;
                data.Ppid = message.Ppid;
                data.UserData = new ReadOnlyMemory<byte>(message.Data, message.Offset, size);
                data.Unordered = message.Unordered;
                data.Beginning = beginning;
                data.Ending = size == message.Remaining;
                // RFC 7053 4.1: of a shutdown pending, the SHUTDOWN waits on the SACK; or the sender asked for it
                data.Immediate = _state == SctpState.ShutdownPending || message.SackImmediately && data.Ending;
                packet.TryAdd(data);
                message.Offset += size;
                message.LiveChunks++;
                outbound.Message = message;
                outbound.Size = size;
                outbound.Transmissions = 1;
                outbound.SentAt = now;
                outbound.Acked = false;
                outbound.InFlight = true;
                outbound.Retransmit = false;
                outbound.Abandoned = false;
                outbound.MissIndications = 0;
                outbound.FastRetransmitted = false;
                _outstanding.Add(outbound);
                _flightSize += size;
                _peerRwnd = _peerRwnd > (uint)size ? _peerRwnd - (uint)size : 0;
                ReduceBuffered(stream, message.StreamId, size);
                _chunksSent++;
                _userBytesSent += size;
                if (message.Remaining == 0)
                {
                    _messagesSent++;
                    Unqueue(stream, message);
                    Served(stream);
                }
                else if (_interleaving)
                {
                    Served(stream);
                }
                else
                {
                    _inProgress = message;
                }
                added = true;
            }
            return added;
        }

        // ---- acknowledgements (RFC 9260 6.2.1, 7.2) ----

        /// <summary>The cumulative ack of a SHUTDOWN: a SACK of no gaps, of the window as it was.</summary>
        private void HandleCumulativeAck(uint cumulativeTsnAck)
        {
            _cumulativeAck.CumulativeTsnAck = cumulativeTsnAck;
            _cumulativeAck.GapAckBlocks.Clear();
            _cumulativeAck.DuplicateTsns.Clear();
            HandleSack(_cumulativeAck, false);
        }

        private void HandleSack(SackChunk sack, bool updateWindow)
        {
            uint cumulative = sack.CumulativeTsnAck;
            if (Serial.Lt(cumulative, _cumulativeAckPoint))
                return; // RFC 9260 6.2.1 D i: older than one already processed
            if (Serial.Ge(cumulative, _nextTsn))
            {
                AbortLocally("a SACK of a TSN never sent", SctpCloseReason.ProtocolViolation);
                return;
            }

            long now = Clock.Now;
            int flightBefore = _flightSize;
            bool cumulativeAdvanced = Serial.Gt(cumulative, _cumulativeAckPoint);
            int bytesAcked = 0;
            bool anyNewlyAcked = false;
            uint highestNewlyAcked = cumulative;
            long rttSample = -1;

            // chunks of the cumulative ack, gone
            int removed = 0;
            while (removed < _outstanding.Count && Serial.Le(_outstanding[removed].Tsn, cumulative))
            {
                OutboundChunk chunk = _outstanding[removed++];
                if (!chunk.Acked && !chunk.Abandoned)
                {
                    bytesAcked += chunk.Size;
                    anyNewlyAcked = true;
                    if (chunk.Transmissions == 1)
                        rttSample = now - chunk.SentAt;
                }
                if (chunk.InFlight)
                    _flightSize -= chunk.Size;
            }
            if (removed > 0)
            {
                for (int i = 0; i < removed; i++)
                    Release(_outstanding[i]);
                _outstanding.RemoveRange(0, removed);
            }
            if (cumulativeAdvanced)
                _cumulativeAckPoint = cumulative;
            if (Serial.Lt(_advancedPeerAckPoint, _cumulativeAckPoint))
                _advancedPeerAckPoint = _cumulativeAckPoint;

            // gap ack blocks: acked, or reneged of a SACK before
            uint highestGapAcked = cumulative;
            foreach (OutboundChunk chunk in _outstanding)
            {
                uint offset = chunk.Tsn - cumulative;
                bool inGap = false;
                foreach (GapAckBlock block in sack.GapAckBlocks)
                {
                    if (offset >= block.Start && offset <= block.End)
                    {
                        inGap = true;
                        break;
                    }
                }
                if (inGap)
                {
                    highestGapAcked = chunk.Tsn;
                    if (!chunk.Acked)
                    {
                        chunk.Acked = true;
                        chunk.Retransmit = false;
                        if (!chunk.Abandoned)
                        {
                            bytesAcked += chunk.Size;
                            anyNewlyAcked = true;
                            highestNewlyAcked = chunk.Tsn;
                            if (chunk.Transmissions == 1)
                                rttSample = now - chunk.SentAt;
                        }
                        if (chunk.InFlight)
                        {
                            chunk.InFlight = false;
                            _flightSize -= chunk.Size;
                        }
                    }
                }
                else if (chunk.Acked && updateWindow)
                {
                    // reneged (RFC 9260 6.2.1): unacknowledged again, retransmitted once T3 expires
                    chunk.Acked = false;
                }
            }

            if (rttSample >= 0)
                MeasureRtt(rttSample);
            if (anyNewlyAcked)
                _errorCount = 0;

            // fast retransmit (RFC 9260 7.2.4), of the highest TSN newly acknowledged
            bool marked = false;
            uint missingBefore = _fastRecovery && cumulativeAdvanced ? highestGapAcked : highestNewlyAcked;
            if (anyNewlyAcked || _fastRecovery && cumulativeAdvanced)
            {
                foreach (OutboundChunk chunk in _outstanding)
                {
                    if (!Serial.Lt(chunk.Tsn, missingBefore))
                        break;
                    if (chunk.Acked || chunk.Abandoned || chunk.Retransmit)
                        continue;
                    chunk.MissIndications++;
                    if (chunk.MissIndications >= 3 && !chunk.FastRetransmitted)
                    {
                        chunk.MissIndications = 0;
                        chunk.FastRetransmitted = true;
                        if (ShouldAbandon(chunk, now))
                        {
                            Abandon(chunk.Message);
                            continue;
                        }
                        chunk.Retransmit = true;
                        if (chunk.InFlight)
                        {
                            chunk.InFlight = false;
                            _flightSize -= chunk.Size;
                        }
                        marked = true;
                    }
                }
            }
            if (_fastRecovery && Serial.Ge(_cumulativeAckPoint, _fastRecoveryExit))
                _fastRecovery = false;
            if (marked)
            {
                if (Logging)
                    Log("fast retransmit, cwnd " + _cwnd + ", flight " + _flightSize + (_fastRecovery ? ", in fast recovery" : ""));
                _fastRetransmitDue = true;
                if (!_fastRecovery)
                {
                    _fastRetransmits++;
                    _fastRecovery = true;
                    _fastRecoveryExit = _nextTsn - 1;
                    _ssthresh = Math.Max(_cwnd / 2, 4 * Mtu);
                    _cwnd = _ssthresh;
                    _partialBytesAcked = 0;
                }
            }

            // the congestion window (RFC 9260 7.2.1, 7.2.2)
            if (cumulativeAdvanced && !_fastRecovery && bytesAcked > 0)
            {
                bool fullyUsed = flightBefore + Mtu >= _cwnd;
                if (_cwnd <= _ssthresh)
                {
                    if (fullyUsed)
                        _cwnd += Math.Min(bytesAcked, Mtu);
                }
                else
                {
                    _partialBytesAcked += bytesAcked;
                    if (_partialBytesAcked >= _cwnd && fullyUsed)
                    {
                        _partialBytesAcked -= _cwnd;
                        _cwnd += Mtu;
                    }
                }
            }
            if (_flightSize <= 0)
            {
                _flightSize = 0;
                _partialBytesAcked = 0;
            }

            if (updateWindow)
            {
                long rwnd = (long)sack.AdvertisedReceiverWindowCredit - _flightSize;
                _peerRwnd = rwnd > 0 ? (uint)rwnd : 0;
            }

            // partial reliability (RFC 3758 3.5 C1-C3)
            AdvancePeerAckPoint();

            // the retransmission timer (RFC 9260 6.3.2)
            if (!HasUnacknowledged() && !Serial.Gt(_advancedPeerAckPoint, _cumulativeAckPoint))
                _t3.Stop();
            else if (cumulativeAdvanced)
                _t3.Start(_rto);
            else
                _t3.StartIfStopped(_rto);
        }

        private void OnT3()
        {
            if (!CanSendData && _state != SctpState.ShutdownSent)
                return;
            if (_outstanding.Count == 0)
                return;
            if (!CountError("retransmission timeout"))
                return;
            BackOffRto();
            _retransmissionTimeouts++;
            // RFC 9260 7.2.3
            _ssthresh = Math.Max(_cwnd / 2, 4 * Mtu);
            _cwnd = Mtu;
            _partialBytesAcked = 0;
            _fastRecovery = false;
            long now = Clock.Now;
            // by index: abandoning marks chunks, and removes none
            for (int i = 0; i < _outstanding.Count; i++)
            {
                OutboundChunk chunk = _outstanding[i];
                if (chunk.Acked || chunk.Abandoned)
                    continue;
                if (ShouldAbandon(chunk, now))
                {
                    Abandon(chunk.Message);
                    continue;
                }
                if (chunk.InFlight)
                {
                    chunk.InFlight = false;
                    _flightSize -= chunk.Size;
                }
                chunk.Retransmit = true;
            }
            AdvancePeerAckPoint();
            _t3.Start(_rto);
            Transmit();
        }

        // ---- partial reliability (RFC 3758) ----

        private static bool ShouldAbandon(OutboundChunk chunk, long now)
        {
            OutboundMessage message = chunk.Message;
            if (message.Abandoned)
                return true;
            return message.MaxRetransmits >= 0 && chunk.Transmissions > message.MaxRetransmits || now >= message.ExpiresAt;
        }

        private void Abandon(OutboundMessage message)
        {
            if (!message.Abandoned)
            {
                message.Abandoned = true;
                _messagesAbandoned++;
                if (message.Queued)
                {
                    OutboundStream stream = GetOutStream(message.StreamId);
                    int remaining = message.Remaining;
                    Unqueue(stream, message);
                    ReduceBuffered(stream, message.StreamId, remaining);
                    TryRelease(message);
                }
            }
            foreach (OutboundChunk chunk in _outstanding)
            {
                if (chunk.Message != message || chunk.Abandoned)
                    continue;
                chunk.Abandoned = true;
                chunk.Retransmit = false;
                if (chunk.InFlight)
                {
                    chunk.InFlight = false;
                    _flightSize -= chunk.Size;
                }
            }
        }

        private void AdvancePeerAckPoint()
        {
            if (Serial.Lt(_advancedPeerAckPoint, _cumulativeAckPoint))
                _advancedPeerAckPoint = _cumulativeAckPoint;
            foreach (OutboundChunk chunk in _outstanding)
            {
                if (Serial.Le(chunk.Tsn, _advancedPeerAckPoint))
                    continue;
                if (chunk.Tsn != _advancedPeerAckPoint + 1 || !chunk.Abandoned)
                    break;
                _advancedPeerAckPoint = chunk.Tsn;
            }
            if (Serial.Gt(_advancedPeerAckPoint, _cumulativeAckPoint))
            {
                _forwardTsnDue = true;
                _t3.StartIfStopped(_rto);
            }
        }

        private Chunk CreateForwardTsn()
        {
            if (_interleaving)
                return CreateIForwardTsn();
            ForwardTsnChunk chunk = _forwardTsnOut;
            chunk.NewCumulativeTsn = _advancedPeerAckPoint;
            chunk.Streams.Clear();
            Dictionary<ushort, ushort> streams = _forwardSsns;
            streams.Clear();
            foreach (OutboundChunk outstanding in _outstanding)
            {
                if (Serial.Gt(outstanding.Tsn, _advancedPeerAckPoint))
                    break;
                if (outstanding.Chunk.Unordered)
                    continue;
                ushort stream = outstanding.Chunk.StreamId;
                ushort ssn = outstanding.Chunk.Ssn;
                if (!streams.TryGetValue(stream, out ushort highest) || Serial.Gt(ssn, highest))
                    streams[stream] = ssn;
            }
            foreach (var pair in streams)
                chunk.Streams.Add((pair.Key, pair.Value));
            return chunk;
        }

        /// <summary>
        /// RFC 8260 2.3: the highest MID given up of each stream, ordered and unordered apart. Only messages given up are
        /// listed; with fragments interleaved, a message of the same stream still being sent may have TSNs below the new
        /// cumulative TSN, and its MID is higher than any listed, as a stream's messages go one after another.
        /// </summary>
        private IForwardTsnChunk CreateIForwardTsn()
        {
            IForwardTsnChunk chunk = _iforwardTsnOut;
            chunk.NewCumulativeTsn = _advancedPeerAckPoint;
            chunk.Streams.Clear();
            Dictionary<(ushort, bool), uint> streams = _forwardMids;
            streams.Clear();
            foreach (OutboundChunk outstanding in _outstanding)
            {
                if (Serial.Gt(outstanding.Tsn, _advancedPeerAckPoint))
                    break;
                if (!outstanding.Abandoned)
                    continue;
                var key = (outstanding.Chunk.StreamId, outstanding.Chunk.Unordered);
                uint mid = outstanding.Chunk.Mid;
                if (!streams.TryGetValue(key, out uint highest) || Serial.Gt(mid, highest))
                    streams[key] = mid;
            }
            foreach (var pair in streams)
                chunk.Streams.Add((pair.Key.Item1, pair.Key.Item2, pair.Value));
            return chunk;
        }
    }
}
