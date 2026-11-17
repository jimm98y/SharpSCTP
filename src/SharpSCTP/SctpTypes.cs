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
using System.Collections.Generic;

namespace SharpSCTP
{
    /// <summary>The states of an association (RFC 9260 4).</summary>
    public enum SctpState
    {
        Closed,
        CookieWait,
        CookieEchoed,
        Established,
        ShutdownPending,
        ShutdownSent,
        ShutdownReceived,
        ShutdownAckSent,
    }

    /// <summary>Why an association closed.</summary>
    public enum SctpCloseReason
    {
        /// <summary>Shut down gracefully, by either side.</summary>
        Shutdown,
        /// <summary>Aborted locally, by <see cref="SctpAssociation.Abort(string)"/> or <see cref="SctpAssociation.Dispose"/>.</summary>
        Aborted,
        /// <summary>The peer sent an ABORT.</summary>
        AbortedByPeer,
        /// <summary>The peer stopped answering: the association's retransmission limit was exceeded, or the handshake's.</summary>
        Timeout,
        /// <summary>The peer broke the protocol in a way the association cannot recover from.</summary>
        ProtocolViolation,
    }

    /// <summary>The settings of an association. Defaults match WebRTC data channels over DTLS (RFC 8831, RFC 8261).</summary>
    public sealed class SctpAssociationOptions
    {
        /// <summary>The SCTP port of this side, 5000 by default, as "a=sctp-port" defaults to.</summary>
        public ushort LocalPort { get; set; } = 5000;

        /// <summary>The SCTP port of the peer, 5000 by default.</summary>
        public ushort RemotePort { get; set; } = 5000;

        /// <summary>The largest SCTP packet sent, in bytes. Over DTLS, its plaintext limit (RFC 8261 5: 1200 fits IPv6 paths).</summary>
        public int MaxPacketSize { get; set; } = 1200;

        /// <summary>The receive window advertised to the peer, in bytes. Messages are reassembled within it, so it should be larger than the largest message expected.</summary>
        public int ReceiveWindow { get; set; } = 1024 * 1024;

        /// <summary>The most bytes that may wait in the send queue before <see cref="SctpAssociation.Send(ushort, uint, ReadOnlySpan{byte}, SctpSendOptions)"/> refuses more.</summary>
        public int MaxSendBuffer { get; set; } = 16 * 1024 * 1024;

        /// <summary>The number of outbound streams asked for.</summary>
        public ushort OutboundStreams { get; set; } = 65535;

        /// <summary>The number of inbound streams offered.</summary>
        public ushort InboundStreams { get; set; } = 65535;

        /// <summary>The retransmission timeout before any round trip has been measured (RFC 9260 RTO.Initial).</summary>
        public TimeSpan RtoInitial { get; set; } = TimeSpan.FromSeconds(1);

        /// <summary>The lower bound of the retransmission timeout. RFC 9260 says 1 second; WebRTC stacks use less.</summary>
        public TimeSpan RtoMin { get; set; } = TimeSpan.FromMilliseconds(400);

        /// <summary>The upper bound of the retransmission timeout.</summary>
        public TimeSpan RtoMax { get; set; } = TimeSpan.FromSeconds(60);

        /// <summary>Consecutive retransmission timeouts and unanswered heartbeats tolerated before the association closes (RFC 9260 Association.Max.Retrans).</summary>
        public int MaxRetransmissions { get; set; } = 10;

        /// <summary>Retransmissions of INIT and COOKIE ECHO before the handshake gives up (RFC 9260 Max.Init.Retransmits).</summary>
        public int MaxInitRetransmissions { get; set; } = 8;

        /// <summary>How often the peer is probed with a HEARTBEAT; <see cref="TimeSpan.Zero"/> disables heartbeats.</summary>
        public TimeSpan HeartbeatInterval { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>How long a SACK may be delayed (RFC 9260 6.2: at most 500 ms).</summary>
        public TimeSpan SackDelay { get; set; } = TimeSpan.FromMilliseconds(200);

        /// <summary>How long a State Cookie stays valid (RFC 9260 Valid.Cookie.Life).</summary>
        public TimeSpan CookieLifetime { get; set; } = TimeSpan.FromSeconds(60);

        /// <summary>Offer partial reliability (FORWARD TSN, RFC 3758). Messages sent with a retransmission or lifetime limit are reliable when either side lacks it.</summary>
        public bool PartialReliability { get; set; } = true;

        /// <summary>Offer stream reset (RE-CONFIG, RFC 6525), which data channels need to close.</summary>
        public bool StreamReset { get; set; } = true;

        /// <summary>
        /// Offer message interleaving (I-DATA, RFC 8260): used once the peer offers it too, so that a large message on one
        /// stream no longer holds up the messages of the others. Off by default, as browsers have it.
        /// </summary>
        public bool MessageInterleaving { get; set; }

        /// <summary>
        /// Accept, and send when the peer accepts them too, packets with a zero checksum (RFC 9653).
        /// Only for a transport that protects its datagrams itself, such as DTLS.
        /// </summary>
        public bool ZeroChecksum { get; set; }

        /// <summary>Receives diagnostic messages, if set.</summary>
        public Action<string> Log { get; set; }

        internal SctpAssociationOptions Clone() => (SctpAssociationOptions)MemberwiseClone();
    }

    /// <summary>
    /// A snapshot of an association's counters, which count from its creation, and of its state when taken
    /// (<see cref="SctpAssociation.GetStatistics"/>).
    /// </summary>
    public sealed class SctpStatistics
    {
        internal SctpStatistics()
        {
        }

        /// <summary>SCTP packets sent, of every kind.</summary>
        public long PacketsSent { get; internal set; }

        /// <summary>SCTP packets received, of a good checksum and well formed.</summary>
        public long PacketsReceived { get; internal set; }

        /// <summary>Bytes of the packets sent, of their SCTP headers.</summary>
        public long BytesSent { get; internal set; }

        /// <summary>Bytes of the packets received, of their SCTP headers.</summary>
        public long BytesReceived { get; internal set; }

        /// <summary>Messages all of whose fragments have been sent once.</summary>
        public long MessagesSent { get; internal set; }

        /// <summary>Messages delivered.</summary>
        public long MessagesReceived { get; internal set; }

        /// <summary>Bytes of the messages' data sent the first time, not of retransmissions.</summary>
        public long MessageBytesSent { get; internal set; }

        /// <summary>Bytes of the messages delivered.</summary>
        public long MessageBytesReceived { get; internal set; }

        /// <summary>Messages given up on, of their retransmission or lifetime limits (RFC 3758).</summary>
        public long MessagesAbandoned { get; internal set; }

        /// <summary>DATA or I-DATA chunks sent the first time.</summary>
        public long DataChunksSent { get; internal set; }

        /// <summary>DATA or I-DATA chunks retransmitted, by fast retransmit or of a timeout.</summary>
        public long DataChunksRetransmitted { get; internal set; }

        /// <summary>Bytes of the user data retransmitted.</summary>
        public long BytesRetransmitted { get; internal set; }

        /// <summary>Times fast recovery was entered, of loss reported by gap ack blocks (RFC 9260 7.2.4).</summary>
        public long FastRetransmits { get; internal set; }

        /// <summary>Times the retransmission timer expired (RFC 9260 6.3.3).</summary>
        public long RetransmissionTimeouts { get; internal set; }

        /// <summary>Chunks sent and not yet acknowledged.</summary>
        public int UnacknowledgedChunks { get; internal set; }

        /// <summary>The congestion window, in bytes.</summary>
        public int CongestionWindow { get; internal set; }

        /// <summary>The slow start threshold, in bytes; <see cref="int.MaxValue"/> until the first loss.</summary>
        public int SlowStartThreshold { get; internal set; }

        /// <summary>Bytes sent and not yet acknowledged.</summary>
        public int BytesInFlight { get; internal set; }

        /// <summary>The peer's receive window, as last advertised, less the bytes in flight since.</summary>
        public uint PeerReceiveWindow { get; internal set; }

        /// <summary>The receive window this side advertises.</summary>
        public uint ReceiveWindow { get; internal set; }

        /// <summary>Bytes of all streams queued and not yet sent.</summary>
        public long BufferedAmount { get; internal set; }

        /// <summary>The smoothed round-trip time, or null before one is measured.</summary>
        public TimeSpan? SmoothedRtt { get; internal set; }

        /// <summary>The current retransmission timeout.</summary>
        public TimeSpan Rto { get; internal set; }

        /// <summary>The largest packet sent, of <see cref="SctpAssociationOptions.MaxPacketSize"/>.</summary>
        public int Mtu { get; internal set; }
    }

    /// <summary>How a message is sent.</summary>
    public sealed class SctpSendOptions
    {
        internal static readonly SctpSendOptions Default = new SctpSendOptions();

        /// <summary>Deliver as soon as it arrives, not in the order of its stream.</summary>
        public bool Unordered { get; set; }

        /// <summary>The most times the message is retransmitted before it is given up (RFC 3758); null for no limit.</summary>
        public int? MaxRetransmits { get; set; }

        /// <summary>How long the message is retransmitted before it is given up (RFC 3758); null for no limit.</summary>
        public TimeSpan? Lifetime { get; set; }

        /// <summary>
        /// Asks the peer to acknowledge the message's last fragment at once, not after its delayed SACK timer (RFC 7053): as
        /// for the last message of a burst, when this side waits on its acknowledgement. Peers that do not know the flag ignore it.
        /// </summary>
        public bool SackImmediately { get; set; }
    }

    /// <summary>A message received. Reused from one message to the next: its <see cref="Data"/> is valid only while the handler runs.</summary>
    public sealed class SctpMessageEventArgs : EventArgs
    {
        internal SctpMessageEventArgs()
        {
        }

        public SctpMessageEventArgs(ushort streamId, uint payloadProtocolId, ReadOnlyMemory<byte> data, bool unordered)
        {
            Set(streamId, payloadProtocolId, data, unordered);
        }

        internal void Set(ushort streamId, uint payloadProtocolId, ReadOnlyMemory<byte> data, bool unordered)
        {
            StreamId = streamId;
            PayloadProtocolId = payloadProtocolId;
            Data = data;
            Unordered = unordered;
        }

        public ushort StreamId { get; private set; }
        public uint PayloadProtocolId { get; private set; }

        /// <summary>The message: in a buffer of the association's, reused once the handler returns. Copy it to keep it.</summary>
        public ReadOnlyMemory<byte> Data { get; private set; }

        public bool Unordered { get; private set; }
    }

    /// <summary>Why an association closed.</summary>
    public sealed class SctpClosedEventArgs : EventArgs
    {
        public SctpClosedEventArgs(SctpCloseReason reason, string message)
        {
            Reason = reason;
            Message = message;
        }

        public SctpCloseReason Reason { get; }

        /// <summary>A description of the reason, such as the error causes of an ABORT.</summary>
        public string Message { get; }
    }

    /// <summary>Streams whose sequence numbers were reset (RFC 6525).</summary>
    public sealed class SctpStreamsResetEventArgs : EventArgs
    {
        public SctpStreamsResetEventArgs(IReadOnlyList<ushort> streamIds, bool incoming)
        {
            StreamIds = streamIds;
            Incoming = incoming;
        }

        /// <summary>The streams reset.</summary>
        public IReadOnlyList<ushort> StreamIds { get; }

        /// <summary>True when the peer reset its outgoing streams, this side's incoming; false when this side's own request to reset its outgoing streams succeeded.</summary>
        public bool Incoming { get; }
    }

    /// <summary>A stream, of an event about it. Reused from one event to the next.</summary>
    public sealed class SctpStreamEventArgs : EventArgs
    {
        internal SctpStreamEventArgs()
        {
        }

        public SctpStreamEventArgs(ushort streamId)
        {
            StreamId = streamId;
        }

        public ushort StreamId { get; internal set; }
    }

    public sealed class SctpStateChangedEventArgs : EventArgs
    {
        public SctpStateChangedEventArgs(SctpState oldState, SctpState newState)
        {
            OldState = oldState;
            NewState = newState;
        }

        public SctpState OldState { get; }
        public SctpState NewState { get; }
    }

    /// <summary>An association closed while an operation waited on it.</summary>
    public sealed class SctpException : Exception
    {
        public SctpException(SctpCloseReason reason, string message) : base(message)
        {
            Reason = reason;
        }

        public SctpCloseReason Reason { get; }
    }
}
