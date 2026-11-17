// SharpSCTP sample server: data channels over SCTP over UDP.
//
// Each client (by its UDP address) gets its own association and a DataChannelTransport in the DTLS server's role
// (odd stream ids). Each UDP datagram carries one SCTP packet, as in RFC 6951. There is no DTLS here; in WebRTC the
// same association runs over DTLS (RFC 8261) and its packets are DTLS application data instead.
//
// Channels a client opens:
//   any label but "bench": every message is echoed back, text as text, binary as binary
//   "bench": binary messages are counted; the text "done" is answered with the count
//
//   dotnet run --project src/SharpSCTP.Server -- [port=5000] [--verbose]

using SharpSCTP;
using SharpSCTP.DataChannels;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;

int port = args.Where(a => !a.StartsWith("--")).Select(int.Parse).DefaultIfEmpty(5000).First();
bool verbose = args.Contains("--verbose");

using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
socket.DualMode = true;
socket.Bind(new IPEndPoint(IPAddress.IPv6Any, port));
if (OperatingSystem.IsWindows())
{
    // otherwise an ICMP port unreachable from a client that went away fails the next receive (SIO_UDP_CONNRESET)
    socket.IOControl(unchecked((int)0x9800000C), new byte[4], null);
}
Console.WriteLine($"SCTP over UDP on port {port}. Ctrl+C to stop.");

var sessions = new ConcurrentDictionary<IPEndPoint, Session>();
using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (s, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};

var receiver = new Thread(() =>
{
    byte[] buffer = new byte[65536];
    EndPoint any = new IPEndPoint(IPAddress.IPv6Any, 0);
    while (!stop.IsCancellationRequested)
    {
        int count;
        EndPoint from = any;
        try
        {
            count = socket.ReceiveFrom(buffer, ref from);
        }
        catch (SocketException) when (!stop.IsCancellationRequested)
        {
            continue;
        }
        catch (Exception)
        {
            break;
        }
        var remote = (IPEndPoint)from;
        Session session = sessions.GetOrAdd(remote, r => new Session(socket, r, verbose, () => sessions.TryRemove(r, out _)));
        session.Association.Receive(buffer, 0, count);
    }
}) { IsBackground = true };
receiver.Start();

stop.Token.WaitHandle.WaitOne();
Console.WriteLine("Shutting down.");
var shutdowns = sessions.Values.Select(s => s.Association.ShutdownAsync()).ToArray();
System.Threading.Tasks.Task.WaitAll(shutdowns, TimeSpan.FromSeconds(3));
foreach (Session session in sessions.Values)
    session.Association.Dispose();

/// <summary>One client: its association (with the DTLS server's stream ids) and its channels.</summary>
sealed class Session
{
    private readonly IPEndPoint _remote;

    public Session(Socket socket, IPEndPoint remote, bool verbose, Action removed)
    {
        _remote = remote;
        // offered to every client; used with those that offer it too
        var options = new SctpAssociationOptions { MessageInterleaving = true };
        if (verbose)
            options.Log = message => Console.WriteLine($"[{remote}] {message}");
        Association = new SctpAssociation(options, (buffer, offset, count) => socket.SendTo(buffer, offset, count, SocketFlags.None, remote));
        Channels = new DataChannelTransport(Association, isDtlsClient: false) { MaxMessageSize = 256 * 1024 };

        Association.Connected += (s, e) => Console.WriteLine($"[{remote}] connected: {Association.OutboundStreams} streams, " +
            $"partial reliability {Association.PeerSupportsPartialReliability}, stream reset {Association.PeerSupportsStreamReset}, " +
            $"interleaving {Association.MessageInterleavingInUse}");
        Association.Closed += (s, e) =>
        {
            Console.WriteLine($"[{remote}] closed: {e.Reason} ({e.Message})");
            removed();
        };
        Channels.DataChannelReceived += (s, e) => OnChannel(e.Channel);
    }

    public SctpAssociation Association { get; }
    public DataChannelTransport Channels { get; }

    private void OnChannel(DataChannel channel)
    {
        Console.WriteLine($"[{_remote}] channel {channel.Id} '{channel.Label}' opened: " +
            $"{(channel.Ordered ? "ordered" : "unordered")}, " +
            (channel.MaxRetransmits.HasValue ? $"{channel.MaxRetransmits} retransmits" : channel.MaxPacketLifeTime.HasValue ? $"{channel.MaxPacketLifeTime} ms lifetime" : "reliable"));
        channel.Closed += (s, e) => Console.WriteLine($"[{_remote}] channel {channel.Id} '{channel.Label}' closed");

        if (channel.Label == "bench")
        {
            long bytes = 0;
            int messages = 0;
            channel.MessageReceived += (s, e) =>
            {
                if (e.IsBinary)
                {
                    bytes += e.Data.Length;
                    messages++;
                }
                else if (e.Text == "done")
                {
                    Console.WriteLine($"[{_remote}] bench: {messages} messages, {bytes} bytes");
                    channel.Send($"received {messages} messages, {bytes} bytes");
                    bytes = 0;
                    messages = 0;
                }
            };
            return;
        }

        channel.MessageReceived += (s, e) =>
        {
            if (e.IsBinary)
            {
                Console.WriteLine($"[{_remote}] channel {channel.Id}: {e.Data.Length} bytes");
                // the message's buffer is the handler's only while it runs: sending it copies it
                channel.Send(e.Data.Span);
            }
            else
            {
                Console.WriteLine($"[{_remote}] channel {channel.Id}: {e.Text}");
                channel.Send(e.Text);
            }
        };
    }
}
