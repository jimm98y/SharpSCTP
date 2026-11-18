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

using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SharpSCTP.DataChannels
{
    public enum DataChannelState
    {
        Connecting,
        Open,
        Closing,
        Closed,
    }

    /// <summary>How a data channel is created, as RTCDataChannelInit has it.</summary>
    public sealed class DataChannelOptions
    {
        /// <summary>Deliver messages in the order sent.</summary>
        public bool Ordered { get; set; } = true;

        /// <summary>The most times a message is retransmitted; null for no limit. Not with <see cref="MaxPacketLifeTime"/>.</summary>
        public int? MaxRetransmits { get; set; }

        /// <summary>How long a message is retransmitted, in milliseconds; null for no limit. Not with <see cref="MaxRetransmits"/>.</summary>
        public int? MaxPacketLifeTime { get; set; }

        /// <summary>The subprotocol's name.</summary>
        public string Protocol { get; set; } = "";

        /// <summary>Negotiated out of band, of an <see cref="Id"/> both sides agree on: no DATA_CHANNEL_OPEN is sent.</summary>
        public bool Negotiated { get; set; }

        /// <summary>The stream of the channel; required when negotiated, chosen by the transport otherwise.</summary>
        public ushort? Id { get; set; }

        /// <summary>
        /// The channel's share of the link while others send too, and the priority sent in DATA_CHANNEL_OPEN (RFC 8831 6.4:
        /// 128 below normal, 256 normal, 512 high, 1024 extra high).
        /// </summary>
        public ushort Priority { get; set; } = 256;
    }

    /// <summary>
    /// A message received on a data channel. Reused from one message to the next: <see cref="Data"/> is valid only while the
    /// handler runs, so a handler that keeps a message copies it, or takes its <see cref="Text"/>.
    /// </summary>
    public sealed class DataChannelMessageEventArgs : EventArgs
    {
        private string _text;

        internal DataChannelMessageEventArgs()
        {
        }

        public DataChannelMessageEventArgs(ReadOnlyMemory<byte> data, bool isBinary)
        {
            Set(data, isBinary);
        }

        internal void Set(ReadOnlyMemory<byte> data, bool isBinary)
        {
            Data = data;
            IsBinary = isBinary;
            _text = null;
        }

        /// <summary>The message's bytes, of a string its UTF-8: in a buffer reused once the handler returns.</summary>
        public ReadOnlyMemory<byte> Data { get; private set; }

        public bool IsBinary { get; private set; }

        /// <summary>The message as a string, decoded when first asked for, of a message sent as one; null of a binary message.</summary>
        public string Text
        {
            get
            {
                if (IsBinary)
                    return null;
                if (_text == null)
                {
                    if (Data.Length == 0)
                        _text = "";
                    else if (MemoryMarshal.TryGetArray(Data, out ArraySegment<byte> segment))
                        _text = Encoding.UTF8.GetString(segment.Array, segment.Offset, segment.Count);
                    else
                        _text = Encoding.UTF8.GetString(Data.ToArray());
                }
                return _text;
            }
        }
    }

    public sealed class DataChannelEventArgs : EventArgs
    {
        public DataChannelEventArgs(DataChannel channel)
        {
            Channel = channel;
        }

        public DataChannel Channel { get; }
    }

    /// <summary>A WebRTC data channel (RFC 8831): one SCTP stream of each direction, of the same id.</summary>
    public sealed class DataChannel
    {
        private readonly DataChannelTransport _transport;
        private long _bufferedAmountLowThreshold;
        private long _messagesSent, _bytesSent, _messagesReceived, _bytesReceived;

        internal DataChannel(DataChannelTransport transport, ushort id, string label, DataChannelOptions options, bool initiator)
        {
            _transport = transport;
            Id = id;
            Label = label ?? "";
            Protocol = options.Protocol ?? "";
            Ordered = options.Ordered;
            MaxRetransmits = options.MaxRetransmits;
            MaxPacketLifeTime = options.MaxPacketLifeTime;
            Negotiated = options.Negotiated;
            Priority = options.Priority;
            Initiator = initiator;
            // RFC 8832 6: the side that sends DATA_CHANNEL_OPEN sends ordered until the ACK, so the OPEN arrives first
            Acknowledged = Negotiated || !initiator;
            // made once, so that sending allocates nothing
            TimeSpan? lifetime = MaxPacketLifeTime.HasValue ? TimeSpan.FromMilliseconds(MaxPacketLifeTime.Value) : (TimeSpan?)null;
            SendOptions = new SctpSendOptions { Unordered = !Ordered, MaxRetransmits = MaxRetransmits, Lifetime = lifetime };
            SendOptionsBeforeAck = new SctpSendOptions { Unordered = false, MaxRetransmits = MaxRetransmits, Lifetime = lifetime };
        }

        internal SctpSendOptions SendOptions { get; }
        internal SctpSendOptions SendOptionsBeforeAck { get; }

        public ushort Id { get; internal set; }

        // of an id the transport picked, not one given: picked again of a DTLS role set later
        internal bool IdAllocated { get; set; }

        public string Label { get; }
        public string Protocol { get; }
        public bool Ordered { get; }
        public int? MaxRetransmits { get; }
        public int? MaxPacketLifeTime { get; }
        public bool Negotiated { get; }
        public ushort Priority { get; }

        public DataChannelState State { get; internal set; }

        internal bool Initiator { get; }
        internal bool Acknowledged { get; set; }
        internal bool IncomingReset { get; set; }
        internal bool OutgoingReset { get; set; }

        /// <summary>Messages sent on the channel, as RTCDataChannelStats counts them: each one queued.</summary>
        public long MessagesSent => Interlocked.Read(ref _messagesSent);

        /// <summary>Bytes of the messages sent, of their payloads.</summary>
        public long BytesSent => Interlocked.Read(ref _bytesSent);

        /// <summary>Messages received on the channel.</summary>
        public long MessagesReceived => Interlocked.Read(ref _messagesReceived);

        /// <summary>Bytes of the messages received, of their payloads.</summary>
        public long BytesReceived => Interlocked.Read(ref _bytesReceived);

        internal void CountSent(int bytes)
        {
            Interlocked.Increment(ref _messagesSent);
            Interlocked.Add(ref _bytesSent, bytes);
        }

        internal void CountReceived(int bytes)
        {
            Interlocked.Increment(ref _messagesReceived);
            Interlocked.Add(ref _bytesReceived, bytes);
        }

        /// <summary>Bytes queued on the channel and not yet sent.</summary>
        public long BufferedAmount => _transport.Association.GetBufferedAmount(Id);

        /// <summary>The bytes queued at or below which <see cref="BufferedAmountLow"/> is raised, when they fall to it.</summary>
        public long BufferedAmountLowThreshold
        {
            get => _bufferedAmountLowThreshold;
            set
            {
                _bufferedAmountLowThreshold = Math.Max(0, value);
                _transport.Association.SetBufferedAmountLowThreshold(Id, _bufferedAmountLowThreshold);
            }
        }

        /// <summary>
        /// The channel opened: messages may be sent. A handler added once it has opened, while it is open, is called at once on
        /// the thread that adds it, so none misses it however soon the channel opens.
        /// </summary>
        public event EventHandler Opened
        {
            add
            {
                bool opened;
                lock (_openedLock)
                {
                    opened = _openedRaised;
                    if (!opened)
                        _opened += value;
                }
                if (opened && State == DataChannelState.Open)
                    value?.Invoke(this, EventArgs.Empty);
            }
            remove
            {
                lock (_openedLock)
                    _opened -= value;
            }
        }

        private readonly object _openedLock = new object();
        private EventHandler _opened;
        private bool _openedRaised;

        public event EventHandler<DataChannelMessageEventArgs> MessageReceived;

        /// <summary>The channel closed: both of its streams are reset, or the association closed.</summary>
        public event EventHandler Closed;

        public event EventHandler BufferedAmountLow;

        /// <summary>Sends a string, as UTF-8.</summary>
        public void Send(string text) => _transport.SendText(this, text ?? "");

        public void Send(byte[] data) => _transport.Send(this, data ?? Array.Empty<byte>(), true);

        public void Send(byte[] data, int offset, int count) => _transport.Send(this, new ReadOnlySpan<byte>(data, offset, count), true);

        public void Send(ReadOnlySpan<byte> data) => _transport.Send(this, data, true);

        /// <summary>Closes the channel: its outgoing stream reset once what is queued is sent, then the peer's (RFC 8831 6.7).</summary>
        public void Close() => _transport.Close(this);

        public override string ToString() => "DataChannel " + Id + " '" + Label + "' " + State;

        internal void RaiseOpened()
        {
            EventHandler handlers;
            lock (_openedLock)
            {
                _openedRaised = true;
                handlers = _opened;
                _opened = null;
            }
            handlers?.Invoke(this, EventArgs.Empty);
        }
        internal void RaiseMessage(DataChannelMessageEventArgs e) => MessageReceived?.Invoke(this, e);
        internal void RaiseClosed() => Closed?.Invoke(this, EventArgs.Empty);
        internal void RaiseBufferedAmountLow() => BufferedAmountLow?.Invoke(this, EventArgs.Empty);
    }
}
