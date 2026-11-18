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
using System.Buffers;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;

namespace SharpSCTP.DataChannels
{
    /// <summary>
    /// WebRTC data channels (RFC 8831) on an SCTP association: channels opened of DATA_CHANNEL_OPEN (RFC 8832) or negotiated
    /// out of band, messages of their PPIDs, and channels closed by resetting their streams. Stream ids are even of the DTLS
    /// client, odd of the server (RFC 8832 6), so the two sides never pick the same.
    /// </summary>
    /// <remarks>
    /// Channel events are raised on the association's event thread, one at a time; a channel's <see cref="DataChannel.Opened"/>
    /// of a channel created while the association is established is raised on the thread pool, as it would otherwise be raised
    /// before the caller could subscribe to it.
    /// </remarks>
    public sealed class DataChannelTransport : IDisposable
    {
        private readonly object _lock = new object();
        private readonly Dictionary<ushort, DataChannel> _channels = new Dictionary<ushort, DataChannel>();
        private readonly HashSet<DataChannel> _opening = new HashSet<DataChannel>();
        private readonly DataChannelMessageEventArgs _messageArgs = new DataChannelMessageEventArgs();
        private static readonly byte[] EmptyMessage = new byte[1];
        private bool _disposed;

        /// <param name="association">The association, connected or not; channels created before it is established open once it is.</param>
        /// <param name="isDtlsClient">Whether this side is the DTLS client, of the even stream ids.</param>
        public DataChannelTransport(SctpAssociation association, bool isDtlsClient)
        {
            Association = association ?? throw new ArgumentNullException(nameof(association));
            _isDtlsClient = isDtlsClient;
            association.Connected += OnConnected;
            association.MessageReceived += OnMessageReceived;
            association.StreamsReset += OnStreamsReset;
            association.BufferedAmountLow += OnBufferedAmountLow;
            association.Closed += OnAssociationClosed;
            association.Restarted += OnAssociationClosed;
        }

        public SctpAssociation Association { get; }

        /// <summary>
        /// Whether this side is the DTLS client. It may be set until the association connects, as a WebRTC offerer learns its
        /// role from the answer; the channels created before then without an id are given ids of the role set.
        /// </summary>
        public bool IsDtlsClient
        {
            get => _isDtlsClient;
            set
            {
                lock (_lock)
                {
                    if (value == _isDtlsClient)
                        return;
                    if (Association.State != SctpState.Closed)
                        throw new InvalidOperationException("The DTLS role is fixed once the association connects.");
                    _isDtlsClient = value;
                    var allocated = new List<DataChannel>();
                    foreach (var channel in _channels.Values)
                        if (channel.IdAllocated)
                            allocated.Add(channel);
                    foreach (var channel in allocated)
                        _channels.Remove(channel.Id);
                    foreach (var channel in allocated)
                    {
                        channel.Id = AllocateId();
                        _channels[channel.Id] = channel;
                    }
                }
            }
        }

        private bool _isDtlsClient;

        /// <summary>The largest message the peer accepts ("a=max-message-size", RFC 8841: 65536 when not given); 0 for no limit.</summary>
        public long MaxMessageSize { get; set; } = 65536;

        /// <summary>The peer opened a channel.</summary>
        public event EventHandler<DataChannelEventArgs> DataChannelReceived;

        /// <summary>The channels not yet closed.</summary>
        public IReadOnlyList<DataChannel> Channels
        {
            get
            {
                lock (_lock)
                    return new List<DataChannel>(_channels.Values);
            }
        }

        /// <summary>Creates a channel, opened once the association is established, of DATA_CHANNEL_OPEN unless negotiated.</summary>
        public DataChannel CreateDataChannel(string label, DataChannelOptions options = null)
        {
            options = options ?? new DataChannelOptions();
            label = label ?? "";
            if (Encoding.UTF8.GetByteCount(label) > ushort.MaxValue || Encoding.UTF8.GetByteCount(options.Protocol ?? "") > ushort.MaxValue)
                throw new ArgumentException("The label and the protocol are each at most 65535 bytes of UTF-8.");
            if (options.MaxRetransmits.HasValue && options.MaxPacketLifeTime.HasValue)
                throw new ArgumentException("A channel has a retransmission limit or a lifetime, not both.");
            if (options.Negotiated && !options.Id.HasValue)
                throw new ArgumentException("A negotiated channel needs an id.");
            if (options.Id == ushort.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(options), "Stream 65535 is reserved.");

            DataChannel channel;
            lock (_lock)
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(DataChannelTransport));
                ushort id = options.Id ?? AllocateId();
                if (_channels.ContainsKey(id))
                    throw new InvalidOperationException("Stream " + id + " is in use by another channel.");
                channel = new DataChannel(this, id, label, options, !options.Negotiated) { State = DataChannelState.Connecting, IdAllocated = !options.Id.HasValue };
                _channels[id] = channel;
            }
            if (Association.State == SctpState.Established)
                Open(channel, true);
            return channel;
        }

        private ushort AllocateId()
        {
            int limit = Association.OutboundStreams > 0 ? Association.OutboundStreams : ushort.MaxValue;
            for (int id = IsDtlsClient ? 0 : 1; id < limit && id < ushort.MaxValue; id += 2)
                if (!_channels.ContainsKey((ushort)id))
                    return (ushort)id;
            throw new InvalidOperationException("No stream ids are free.");
        }

        private void Open(DataChannel channel, bool raiseLater)
        {
            lock (_lock)
            {
                if (channel.State != DataChannelState.Connecting || !_opening.Add(channel))
                    return;
            }
            try
            {
                // the association's streams are made anew once it is established: what was set of a channel before is set again
                Association.SetStreamPriority(channel.Id, channel.Priority);
                if (channel.BufferedAmountLowThreshold > 0)
                    Association.SetBufferedAmountLowThreshold(channel.Id, channel.BufferedAmountLowThreshold);
                if (!channel.Negotiated)
                {
                    var open = new DcepOpen
                    {
                        Ordered = channel.Ordered,
                        MaxRetransmits = channel.MaxRetransmits,
                        MaxPacketLifeTime = channel.MaxPacketLifeTime,
                        Priority = channel.Priority,
                        Label = channel.Label,
                        Protocol = channel.Protocol,
                    };
                    Association.Send(channel.Id, DataChannelPpid.Dcep, open.Serialize());
                }
            }
            catch (Exception)
            {
                Finish(channel);
                return;
            }
            lock (_lock)
            {
                _opening.Remove(channel);
                if (channel.State != DataChannelState.Connecting)
                    return;
                channel.State = DataChannelState.Open;
            }
            if (raiseLater)
                Task.Run(() => channel.RaiseOpened());
            else
                channel.RaiseOpened();
        }

        internal void Send(DataChannel channel, ReadOnlySpan<byte> data, bool binary)
        {
            if (channel.State != DataChannelState.Open)
                throw new InvalidOperationException("The channel is " + channel.State.ToString().ToLowerInvariant() + ".");
            if (MaxMessageSize > 0 && data.Length > MaxMessageSize)
                throw new ArgumentException("The message is larger than the peer accepts, " + MaxMessageSize + " bytes.", nameof(data));

            int length = data.Length;
            uint ppid;
            if (data.Length == 0)
            {
                // RFC 8831 6.6: an empty message is one byte of an "empty" PPID, as SCTP carries none
                ppid = binary ? DataChannelPpid.BinaryEmpty : DataChannelPpid.StringEmpty;
                data = EmptyMessage;
            }
            else
            {
                ppid = binary ? DataChannelPpid.Binary : DataChannelPpid.String;
            }
            Association.Send(channel.Id, ppid, data, channel.Acknowledged ? channel.SendOptions : channel.SendOptionsBeforeAck);
            channel.CountSent(length);
        }

        /// <summary>A string, encoded as UTF-8 into a rented buffer: the association copies it as it queues it.</summary>
        internal void SendText(DataChannel channel, string text)
        {
            if (text.Length == 0)
            {
                Send(channel, ReadOnlySpan<byte>.Empty, false);
                return;
            }
            byte[] buffer = ArrayPool<byte>.Shared.Rent(Encoding.UTF8.GetMaxByteCount(text.Length));
            try
            {
                int length = Encoding.UTF8.GetBytes(text, 0, text.Length, buffer, 0);
                Send(channel, new ReadOnlySpan<byte>(buffer, 0, length), false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        internal void Close(DataChannel channel)
        {
            lock (_lock)
            {
                if (channel.State == DataChannelState.Closing || channel.State == DataChannelState.Closed)
                    return;
                channel.State = DataChannelState.Closing;
            }
            if (!ResetOutgoing(channel))
                Finish(channel);
        }

        /// <summary>The channel's outgoing stream reset; false if it cannot be, and the channel closes as it is.</summary>
        private bool ResetOutgoing(DataChannel channel)
        {
            if (Association.State != SctpState.Established || !Association.PeerSupportsStreamReset)
                return false;
            try
            {
                Association.ResetStreams(channel.Id);
                return true;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
        }

        private void Finish(DataChannel channel)
        {
            lock (_lock)
            {
                _opening.Remove(channel);
                if (channel.State == DataChannelState.Closed)
                    return;
                channel.State = DataChannelState.Closed;
                if (_channels.TryGetValue(channel.Id, out DataChannel current) && current == channel)
                    _channels.Remove(channel.Id);
            }
            channel.RaiseClosed();
        }

        private DataChannel Find(ushort id)
        {
            lock (_lock)
                return _channels.TryGetValue(id, out DataChannel channel) ? channel : null;
        }

        // ---- the association's events ----

        private void OnConnected(object sender, EventArgs e)
        {
            List<DataChannel> connecting = new List<DataChannel>();
            lock (_lock)
            {
                foreach (DataChannel channel in _channels.Values)
                    if (channel.State == DataChannelState.Connecting)
                        connecting.Add(channel);
            }
            connecting.Sort((a, b) => a.Id.CompareTo(b.Id));
            foreach (DataChannel channel in connecting)
                Open(channel, false);
        }

        private void OnMessageReceived(object sender, SctpMessageEventArgs e)
        {
            if (e.PayloadProtocolId == DataChannelPpid.Dcep)
            {
                HandleDcep(e);
                return;
            }
            DataChannel channel = Find(e.StreamId);
            if (channel == null || channel.State == DataChannelState.Closed)
                return;
            // the association raises its events one at a time: one arguments object serves them all
            DataChannelMessageEventArgs message = _messageArgs;
            switch (e.PayloadProtocolId)
            {
                case DataChannelPpid.String:
                case DataChannelPpid.StringPartial:
                    message.Set(e.Data, false);
                    break;
                case DataChannelPpid.Binary:
                case DataChannelPpid.BinaryPartial:
                    message.Set(e.Data, true);
                    break;
                case DataChannelPpid.StringEmpty:
                    message.Set(ReadOnlyMemory<byte>.Empty, false);
                    break;
                case DataChannelPpid.BinaryEmpty:
                    message.Set(ReadOnlyMemory<byte>.Empty, true);
                    break;
                default:
                    return;
            }
            channel.CountReceived(message.Data.Length);
            try
            {
                channel.RaiseMessage(message);
            }
            finally
            {
                message.Set(ReadOnlyMemory<byte>.Empty, true);
            }
        }

        private void HandleDcep(SctpMessageEventArgs e)
        {
            if (e.Data.Length == 0)
                return;
            if (e.Data.Span[0] == DcepOpen.MessageTypeAck)
            {
                DataChannel acknowledged = Find(e.StreamId);
                if (acknowledged != null)
                    acknowledged.Acknowledged = true;
                return;
            }
            DcepOpen open = DcepOpen.Parse(e.Data.ToArray());
            if (open == null)
                return;
            var options = new DataChannelOptions
            {
                Ordered = open.Ordered,
                MaxRetransmits = open.MaxRetransmits,
                MaxPacketLifeTime = open.MaxPacketLifeTime,
                Protocol = open.Protocol,
                Priority = open.Priority,
                Id = e.StreamId,
            };
            DataChannel channel;
            DataChannel replaced = null;
            lock (_lock)
            {
                if (_disposed)
                    return;
                if (_channels.TryGetValue(e.StreamId, out DataChannel existing))
                {
                    // a channel closing whose incoming stream the peer has reset: the peer is done with it, and opens the id anew,
                    // its OPEN ahead of the response that would have closed the old one here
                    if (existing.State != DataChannelState.Closing || !existing.IncomingReset)
                        return; // RFC 8832 6: of a stream in use, the OPEN is not of a new channel
                    replaced = existing;
                    replaced.State = DataChannelState.Closed;
                }
                channel = new DataChannel(this, e.StreamId, open.Label, options, false) { State = DataChannelState.Open };
                _channels[e.StreamId] = channel;
            }
            replaced?.RaiseClosed();
            try
            {
                // RFC 8832 5.1: the priority of the OPEN is the channel's, of both directions
                Association.SetStreamPriority(e.StreamId, channel.Priority);
                Association.Send(e.StreamId, DataChannelPpid.Dcep, new[] { DcepOpen.MessageTypeAck });
            }
            catch (InvalidOperationException)
            {
                Finish(channel);
                return;
            }
            DataChannelReceived?.Invoke(this, new DataChannelEventArgs(channel));
            channel.RaiseOpened();
        }

        private void OnStreamsReset(object sender, SctpStreamsResetEventArgs e)
        {
            foreach (ushort id in e.StreamIds)
            {
                DataChannel channel;
                bool answer = false;
                bool finished;
                lock (_lock)
                {
                    if (!_channels.TryGetValue(id, out channel))
                        continue;
                    if (e.Incoming)
                    {
                        channel.IncomingReset = true;
                        if (channel.State == DataChannelState.Open || channel.State == DataChannelState.Connecting)
                        {
                            // the peer closed the channel: this side's stream is reset in turn (RFC 8831 6.7)
                            channel.State = DataChannelState.Closing;
                            answer = true;
                        }
                    }
                    else
                    {
                        channel.OutgoingReset = true;
                    }
                    finished = channel.IncomingReset && channel.OutgoingReset;
                }
                if (answer && !ResetOutgoing(channel))
                    finished = true;
                if (finished)
                    Finish(channel);
            }
        }

        private void OnBufferedAmountLow(object sender, SctpStreamEventArgs e) => Find(e.StreamId)?.RaiseBufferedAmountLow();

        private void OnAssociationClosed(object sender, EventArgs e) => CloseAll();

        private void CloseAll()
        {
            List<DataChannel> channels;
            lock (_lock)
                channels = new List<DataChannel>(_channels.Values);
            foreach (DataChannel channel in channels)
                Finish(channel);
        }

        /// <summary>Stops listening to the association, and closes the channels as they are, of no stream reset.</summary>
        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                    return;
                _disposed = true;
            }
            Association.Connected -= OnConnected;
            Association.MessageReceived -= OnMessageReceived;
            Association.StreamsReset -= OnStreamsReset;
            Association.BufferedAmountLow -= OnBufferedAmountLow;
            Association.Closed -= OnAssociationClosed;
            Association.Restarted -= OnAssociationClosed;
            CloseAll();
        }
    }
}
