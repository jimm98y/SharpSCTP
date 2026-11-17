// SharpSCTP sample client: data channels over SCTP over UDP, to the sample server.
//
// The client takes the DTLS client's role for stream ids (even ones), connects, and opens a channel "chat". Each line
// typed is sent on it and the server echoes it back. Commands:
//   /bench <MiB>   sends that much binary data on a channel "bench", as fast as the association allows, and reports the rate
//   /unordered     opens an unordered channel of no retransmissions, as for game state, and sends 10 messages on it
//   /stats         prints the association's statistics, and those of "chat"
//   /close         closes "chat" (its streams are reset) and opens it again
//   /quit          shuts the association down gracefully
//
//   dotnet run --project src/SharpSCTP.Client -- [host=127.0.0.1] [port=5000] [--bench <MiB>] [--interleave] [--verbose]
//
// --interleave offers message interleaving (I-DATA, RFC 8260): then a chat line typed during /bench is not stuck behind it.
//
// With --bench the client runs one benchmark and exits, without reading the console.

using SharpSCTP;
using SharpSCTP.DataChannels;
using System;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

string[] positional = args.Where((a, i) => !a.StartsWith("--") && (i == 0 || args[i - 1] != "--bench")).ToArray();
string host = positional.Length > 0 ? positional[0] : "127.0.0.1";
int port = positional.Length > 1 ? int.Parse(positional[1]) : 5000;
bool verbose = args.Contains("--verbose");
int benchIndex = Array.IndexOf(args, "--bench");
int? benchOnly = benchIndex >= 0 ? int.Parse(args[benchIndex + 1]) : (int?)null;

IPAddress address = (await Dns.GetHostAddressesAsync(host)).First();
using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
socket.Connect(new IPEndPoint(address, port));

var options = new SctpAssociationOptions { MessageInterleaving = args.Contains("--interleave") };
if (verbose)
    options.Log = message => Console.WriteLine("[sctp] " + message);
using var association = new SctpAssociation(options, (buffer, offset, count) => socket.Send(buffer, offset, count, SocketFlags.None));
using var channels = new DataChannelTransport(association, isDtlsClient: true) { MaxMessageSize = 256 * 1024 };
association.Closed += (s, e) => Console.WriteLine($"association closed: {e.Reason} ({e.Message})");

var receiver = new Thread(() =>
{
    byte[] buffer = new byte[65536];
    while (true)
    {
        int count;
        try
        {
            count = socket.Receive(buffer);
        }
        catch (SocketException)
        {
            // nothing listening yet: the INIT is retransmitted
            if (association.State == SctpState.Closed && association.Completion.IsCompleted)
                return;
            Thread.Sleep(100);
            continue;
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        association.Receive(buffer, 0, count);
    }
}) { IsBackground = true };
receiver.Start();

// a channel may be created before the association is up: it opens once it is
DataChannel chat = OpenChat();

Console.WriteLine($"connecting to {host}:{port} ...");
try
{
    await association.ConnectAsync(new CancellationTokenSource(TimeSpan.FromSeconds(30)).Token);
}
catch (Exception e)
{
    Console.WriteLine("could not connect: " + e.Message);
    return 1;
}
Console.WriteLine($"connected: {association.OutboundStreams} streams, interleaving {association.MessageInterleavingInUse}");

if (benchOnly.HasValue)
{
    await Bench(benchOnly.Value);
    await association.ShutdownAsync();
    return 0;
}

Console.WriteLine("type a line to send it; /bench <MiB>, /unordered, /stats, /close, /quit");
string line;
while ((line = Console.ReadLine()) != null)
{
    if (association.State != SctpState.Established)
        break;
    if (line == "/quit")
        break;
    if (line.StartsWith("/bench"))
    {
        await Bench(int.TryParse(line.Substring(6).Trim(), out int mib) ? mib : 10);
    }
    else if (line == "/unordered")
    {
        DataChannel game = channels.CreateDataChannel("state", new DataChannelOptions { Ordered = false, MaxRetransmits = 0 });
        var done = new SemaphoreSlim(0);
        int echoed = 0;
        game.MessageReceived += (s, e) =>
        {
            if (Interlocked.Increment(ref echoed) == 10)
                done.Release();
        };
        await WaitOpen(game);
        for (int i = 0; i < 10; i++)
            game.Send("tick " + i);
        bool all = await done.WaitAsync(TimeSpan.FromSeconds(2));
        Console.WriteLine($"unordered: {echoed} of 10 echoed{(all ? "" : " (some may be lost: they are not retransmitted)")}");
        game.Close();
    }
    else if (line == "/stats")
    {
        SctpStatistics st = association.GetStatistics();
        Console.WriteLine($"packets {st.PacketsSent} sent, {st.PacketsReceived} received; messages {st.MessagesSent} sent, {st.MessagesReceived} received");
        Console.WriteLine($"retransmitted {st.DataChunksRetransmitted} chunks ({st.BytesRetransmitted} bytes), {st.FastRetransmits} fast retransmits, {st.RetransmissionTimeouts} timeouts, {st.MessagesAbandoned} abandoned");
        Console.WriteLine($"cwnd {st.CongestionWindow}, in flight {st.BytesInFlight}, peer rwnd {st.PeerReceiveWindow}, srtt {st.SmoothedRtt?.TotalMilliseconds:F1} ms, rto {st.Rto.TotalMilliseconds:F0} ms");
        Console.WriteLine($"chat: {chat.MessagesSent} messages ({chat.BytesSent} bytes) sent, {chat.MessagesReceived} ({chat.BytesReceived} bytes) received");
    }
    else if (line == "/close")
    {
        var closed = new TaskCompletionSource<bool>();
        chat.Closed += (s, e) => closed.TrySetResult(true);
        chat.Close();
        await closed.Task;
        Console.WriteLine($"channel {chat.Id} closed; opening it again");
        chat = OpenChat();
    }
    else if (chat.State == DataChannelState.Open)
    {
        chat.Send(line);
    }
    else
    {
        Console.WriteLine("chat is " + chat.State);
    }
}

Console.WriteLine("shutting down ...");
await Task.WhenAny(association.ShutdownAsync(), Task.Delay(5000));
return 0;

DataChannel OpenChat()
{
    DataChannel channel = channels.CreateDataChannel("chat");
    channel.Opened += (s, e) => Console.WriteLine($"channel {channel.Id} '{channel.Label}' open");
    channel.MessageReceived += (s, e) => Console.WriteLine(e.IsBinary ? $"< {e.Data.Length} bytes" : "< " + e.Text);
    return channel;
}

static async Task WaitOpen(DataChannel channel)
{
    var open = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
    channel.Opened += (s, e) => open.TrySetResult(true);
    if (channel.State == DataChannelState.Open)
        open.TrySetResult(true);
    await open.Task;
}

async Task Bench(int mib)
{
    const int MessageSize = 64 * 1024;
    const long HighWater = 4 * 1024 * 1024;
    DataChannel bench = channels.CreateDataChannel("bench");
    var reply = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    bench.MessageReceived += (s, e) => reply.TrySetResult(e.Text);
    var drained = new SemaphoreSlim(0);
    bench.BufferedAmountLowThreshold = HighWater / 4;
    bench.BufferedAmountLow += (s, e) => drained.Release();
    await WaitOpen(bench);

    byte[] payload = new byte[MessageSize];
    new Random(1).NextBytes(payload);
    long total = (long)mib * 1024 * 1024;
    var watch = Stopwatch.StartNew();
    for (long sent = 0; sent < total; sent += MessageSize)
    {
        // backpressure: wait for the queue to drain below the threshold, as an RTCDataChannel's bufferedamountlow
        while (bench.BufferedAmount > HighWater)
            await drained.WaitAsync(100);
        bench.Send(payload, 0, (int)Math.Min(MessageSize, total - sent));
    }
    bench.Send("done");
    string answer = await reply.Task;
    watch.Stop();
    double seconds = watch.Elapsed.TotalSeconds;
    Console.WriteLine($"bench: {mib} MiB in {seconds:F2} s, {mib * 8 / seconds:F1} Mbit/s; server {answer}; " +
        $"cwnd {association.CongestionWindow}, srtt {association.SmoothedRtt?.TotalMilliseconds:F1} ms");
    bench.Close();
}
