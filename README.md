# SharpSCTP
SCTP and WebRTC data channels written in C#, for netstandard2.0, net472, net8.0 and net10.0, without any native dependencies.

SharpSCTP does no I/O of its own. SCTP packets the transport receives go into `SctpAssociation.Receive`, and the packets the association sends come out of a delegate. Over DTLS this is SCTP as WebRTC runs it ([RFC 8261](https://www.rfc-editor.org/rfc/rfc8261)); over UDP it is SCTP as [RFC 6951](https://www.rfc-editor.org/rfc/rfc6951) encapsulates it, which is what the samples use.

## What it implements
SCTP, [RFC 9260](https://www.rfc-editor.org/rfc/rfc9260):
1. The four-way handshake of a signed State Cookie. Either side may connect, or both at once, as WebRTC endpoints do: crossing INITs make one association (5.2.1). A restarted peer is detected (5.2.4).
1. DATA, fragmented to the packet size and reassembled. Ordered and unordered delivery on up to 65535 streams in each direction.
1. Selective acknowledgements, delayed SACKs (every second packet, or after 200 ms), duplicate and gap reporting.
1. Retransmission on timeout (Karn's algorithm, RTO backoff), fast retransmit and fast recovery, slow start and congestion avoidance, and zero-window probing.
1. Heartbeats, the association error count, graceful shutdown (9.2) of either or both sides, ABORT, and out-of-the-blue packets (8.4).
1. Unrecognized chunks and parameters handled as their type bits say, and reported.

Extensions:
1. Partial reliability, FORWARD TSN ([RFC 3758](https://www.rfc-editor.org/rfc/rfc3758)): messages limited by retransmissions or by lifetime.
1. Stream reset, RE-CONFIG ([RFC 6525](https://www.rfc-editor.org/rfc/rfc6525)): outgoing streams reset once what was sent on them is acknowledged; incoming resets deferred until all the peer sent before them has arrived.
1. Message interleaving, I-DATA and I-FORWARD TSN ([RFC 8260](https://www.rfc-editor.org/rfc/rfc8260)), opt-in and used when both sides offer it. Streams are served a fragment at a time, so a large message on one stream no longer holds up the others. Without interleaving they are served a message at a time.
1. Stream priorities: streams with messages queued share the link by weighted fair queueing ([RFC 8260](https://www.rfc-editor.org/rfc/rfc8260) 3.6), each in proportion to its priority (`SetStreamPriority`; 256 by default). Of equal priorities this is round robin. A data channel's stream takes the channel's `Priority`, of both sides, as RTCDataChannel's priority does.
1. Statistics: `GetStatistics()` counts packets, messages and bytes sent and received, retransmissions, fast retransmits, timeouts and abandoned messages, with the congestion and receive windows, RTT and RTO; a data channel counts its messages and bytes, as `RTCSctpTransportStats` and `RTCDataChannelStats` need.
1. SACK-IMMEDIATELY ([RFC 7053](https://www.rfc-editor.org/rfc/rfc7053)): honored when received, and set on the data sent while a shutdown is pending, since the SHUTDOWN waits on the SACK. A message may ask for it of its own (`SctpSendOptions.SackImmediately`), as for the last of a burst.
1. Zero checksum ([RFC 9653](https://www.rfc-editor.org/rfc/rfc9653)), opt-in, for a transport that protects its datagrams itself, such as DTLS.
1. CRC32c in hardware where .NET 8+ has it (SSE4.2, ARM64 CRC), sliced tables elsewhere.
1. No allocations in the steady state: packets, messages and chunks are pooled, packets are parsed in place, and buffers come from the shared array pool. This covers sending, receiving, SACKs, retransmission and reassembly, with or without interleaving, and data channel binary and text messages.

WebRTC data channels, [RFC 8831](https://www.rfc-editor.org/rfc/rfc8831) and DCEP [RFC 8832](https://www.rfc-editor.org/rfc/rfc8832):
1. Channels opened in band (DATA_CHANNEL_OPEN / ACK) or negotiated out of band by id.
1. Even stream ids for the DTLS client, odd ones for the server.
1. Reliable, retransmission-limited and lifetime-limited channels, ordered or not. An unordered channel sends ordered until its OPEN is acknowledged.
1. String, binary and empty messages, by their PPIDs (51, 53, 56, 57; 52 and 54 are accepted).
1. Closing: the channel's outgoing stream is reset, then the peer resets its own, and the id is free again.
1. `BufferedAmount` and `BufferedAmountLow`, for backpressure as RTCDataChannel has it.

## Data channels
```cs
// the transport's datagrams in, the association's packets out
var association = new SctpAssociation(new SctpAssociationOptions(), (buffer, offset, count) => transport.Send(buffer, offset, count));
var channels = new DataChannelTransport(association, isDtlsClient: true);
channels.DataChannelReceived += (s, e) =>
{
    DataChannel channel = e.Channel;
    channel.MessageReceived += (_, m) => Console.WriteLine(m.IsBinary ? $"{m.Data.Length} bytes" : m.Text);
};

// a channel may be created before the association is established: it opens once it is
DataChannel chat = channels.CreateDataChannel("chat");
chat.Opened += (s, e) => chat.Send("hello");

// both WebRTC endpoints connect (RFC 8841 9.3)
await association.ConnectAsync();

// each datagram the transport receives
association.Receive(datagram, 0, length);
```

Other kinds of channel:
```cs
var state = channels.CreateDataChannel("state", new DataChannelOptions { Ordered = false, MaxRetransmits = 0 });
var timed = channels.CreateDataChannel("timed", new DataChannelOptions { MaxPacketLifeTime = 500 });
var agreed = channels.CreateDataChannel("agreed", new DataChannelOptions { Negotiated = true, Id = 7 });
```

## SCTP on its own
```cs
var association = new SctpAssociation(options, send);
association.MessageReceived += (s, e) => { /* e.StreamId, e.PayloadProtocolId, e.Data, e.Unordered */ };
association.StreamsReset += (s, e) => { /* e.StreamIds, e.Incoming */ };
association.Closed += (s, e) => { /* e.Reason, e.Message */ };
await association.ConnectAsync();
association.Send(streamId: 1, payloadProtocolId: 53, data, new SctpSendOptions { Unordered = true, Lifetime = TimeSpan.FromSeconds(1) });
association.ResetStreams(1);
await association.ShutdownAsync();
```

`SctpAssociation` is thread-safe. Its events are raised one at a time and in order, never while its lock is held, so a handler may call back into it. The send delegate is never called concurrently, and its buffer is reused once it returns.

A received message is the handler's only while it runs. `e.Data` is a `ReadOnlyMemory<byte>` over a pooled buffer, and the arguments object is reused for the next message, so a handler that keeps a message copies it (`e.Data.ToArray()`). The same holds for `DataChannelMessageEventArgs`; its `Text` is a new string, so it may be kept.

## Using it in SharpWebRTC
- **Transport.** DTLS application data on the ICE pair (the DTLS session that keys SRTP carries SCTP too) goes into `association.Receive`. The association's send delegate writes to `DtlsTransport.Send`. Set `MaxPacketSize` to the DTLS transport's `GetSendLimit()`.
- **Roles.** `isDtlsClient` is the DTLS role the negotiation settled on. Both sides call `ConnectAsync` once DTLS is up.
- **SDP.** `m=application 9 UDP/DTLS/SCTP webrtc-datachannel`, `a=sctp-port:5000` (`LocalPort` and `RemotePort`), and `a=max-message-size`. Set `DataChannelTransport.MaxMessageSize` to the peer's value and advertise one no larger than `ReceiveWindow`.
- **Interleaving.** `MessageInterleaving = true` is safe to set: it is negotiated in the INIT, and a peer that does not offer I-DATA gets DATA as before.
- **Zero checksum.** Over DTLS, `ZeroChecksum = true` is safe. It is negotiated in the INIT alone and takes effect only if the peer offers it too.

## Samples
A server that echoes every channel's messages, and a client that chats with it, over UDP:
```
dotnet run --project src/SharpSCTP.Server -- 5000
dotnet run --project src/SharpSCTP.Client -- 127.0.0.1 5000
```
The client sends each line typed, and has `/bench <MiB>`, `/unordered`, `/stats`, `/close` and `/quit`. With `--bench <MiB>` it runs one throughput test and exits. With `--interleave` it offers message interleaving, which the server always offers. Both take `--verbose` to log what the association does.

## Tests
```
dotnet test src/SharpSCTP.Tests
```
`TestAllocations` (net10.0) measures the bytes allocated per message in the steady state, through loss too, and fails above a few bytes. The other tests run two associations over a simulated network of delay, jitter, loss and duplication: the handshake (including crossing INITs and loss), ordering, fragmentation of messages up to 2 MiB, retransmission, partial reliability, stream reset, shutdown, abort, timeouts, heartbeats, zero checksum and message interleaving, plus the data channel layer on top.

## Public API and versions
The public API is listed in `src/SharpSCTP/PublicAPI.*.txt`, and the build checks it against the last release. The version has to say what changed, as semantic versioning has it: a breaking change needs a new major version, an addition a new minor one. See [doc/public-api.md](doc/public-api.md) for how to add to the API, remove from it, and release.

## Limits
- Messages are delivered whole, so one larger than `ReceiveWindow` cannot be received: the association aborts, as Chrome's does. Keep the window above the largest message you accept, and advertise `a=max-message-size` no larger.
- Without message interleaving, which browsers do not offer today, a large message holds up the messages queued behind it on all streams.
- No SCTP-AUTH, ASCONF, ECN or multihoming. Over DTLS on one ICE pair, WebRTC needs none of them.
- Incoming and SSN/TSN reset requests and Add Incoming Streams requests are answered "denied"; WebRTC does not use them.
