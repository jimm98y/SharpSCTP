using System;
using System.Collections.Generic;
using System.Threading;

[assembly: Parallelize(Scope = ExecutionScope.MethodLevel)]

namespace SharpSCTP.Tests
{
    [TestClass]
    public static class TestAssembly
    {
        [AssemblyInitialize]
        public static void Initialize(TestContext context)
        {
            ThreadPool.GetMinThreads(out int workers, out int ports);
            ThreadPool.SetMinThreads(Math.Max(workers, 64), Math.Max(ports, 64));
        }
    }

    /// <summary>One direction of a network: packets delivered after a delay and jitter, some lost or duplicated, of a seeded random.</summary>
    internal sealed class SimulatedLink : IDisposable
    {
        private readonly object _lock = new object();
        private readonly List<(long Due, long Seq, byte[] Packet)> _queue = new List<(long, long, byte[])>();
        private readonly Random _random;
        private readonly Thread _thread;
        private long _seq;
        private bool _closed;

        public SimulatedLink(int seed)
        {
            _random = new Random(seed);
            _thread = new Thread(Run) { IsBackground = true, Name = "link" };
            _thread.Start();
        }

        public Action<byte[]> Deliver { get; set; }
        public int DelayMs { get; set; } = 2;
        public int JitterMs { get; set; }
        public double LossRate { get; set; }
        public double DuplicateRate { get; set; }
        /// <summary>Of each packet, true to drop it: before loss is drawn.</summary>
        public Func<byte[], bool> Drop { get; set; }
        public bool Down { get; set; }
        public int Sent;
        public int Lost;

        public void Send(byte[] buffer, int offset, int count)
        {
            byte[] packet = new byte[count];
            Buffer.BlockCopy(buffer, offset, packet, 0, count);
            Interlocked.Increment(ref Sent);
            lock (_lock)
            {
                if (_closed)
                    return;
                if (Down || Drop != null && Drop(packet) || _random.NextDouble() < LossRate)
                {
                    Lost++;
                    return;
                }
                int copies = _random.NextDouble() < DuplicateRate ? 2 : 1;
                for (int i = 0; i < copies; i++)
                {
                    long due = Environment.TickCount + DelayMs + (JitterMs > 0 ? _random.Next(JitterMs) : 0);
                    _queue.Add((due, _seq++, packet));
                }
                Monitor.Pulse(_lock);
            }
        }

        private void Run()
        {
            while (true)
            {
                byte[] packet;
                lock (_lock)
                {
                    while (true)
                    {
                        if (_closed)
                            return;
                        if (_queue.Count == 0)
                        {
                            Monitor.Wait(_lock);
                            continue;
                        }
                        int next = 0;
                        for (int i = 1; i < _queue.Count; i++)
                            if (_queue[i].Due < _queue[next].Due || _queue[i].Due == _queue[next].Due && _queue[i].Seq < _queue[next].Seq)
                                next = i;
                        long wait = _queue[next].Due - Environment.TickCount;
                        if (wait > 0)
                        {
                            Monitor.Wait(_lock, (int)wait);
                            continue;
                        }
                        packet = _queue[next].Packet;
                        _queue.RemoveAt(next);
                        break;
                    }
                }
                try
                {
                    Deliver?.Invoke(packet);
                }
                catch (Exception e)
                {
                    Console.WriteLine("delivery failed: " + e);
                }
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                _closed = true;
                Monitor.PulseAll(_lock);
            }
        }
    }

    /// <summary>Two associations of two links between them.</summary>
    internal sealed class AssociationPair : IDisposable
    {
        public readonly SctpAssociation A;
        public readonly SctpAssociation B;
        public readonly SimulatedLink AtoB;
        public readonly SimulatedLink BtoA;

        public AssociationPair(SctpAssociationOptions a = null, SctpAssociationOptions b = null, int seed = 1)
        {
            AtoB = new SimulatedLink(seed);
            BtoA = new SimulatedLink(seed + 1000);
            A = new SctpAssociation(a ?? Fast(), AtoB.Send);
            B = new SctpAssociation(b ?? Fast(), BtoA.Send);
            AtoB.Deliver = p => B.Receive(p, 0, p.Length);
            BtoA.Deliver = p => A.Receive(p, 0, p.Length);
        }

        /// <summary>Options of timeouts short enough for tests.</summary>
        public static SctpAssociationOptions Fast() => new SctpAssociationOptions
        {
            RtoInitial = TimeSpan.FromMilliseconds(200),
            RtoMin = TimeSpan.FromMilliseconds(60),
            RtoMax = TimeSpan.FromSeconds(1),
            SackDelay = TimeSpan.FromMilliseconds(20),
        };

        public void SetLoss(double loss, int jitterMs = 0, double duplicates = 0)
        {
            foreach (SimulatedLink link in new[] { AtoB, BtoA })
            {
                link.LossRate = loss;
                link.JitterMs = jitterMs;
                link.DuplicateRate = duplicates;
            }
        }

        public void ConnectBoth(int timeoutMs = 10000)
        {
            var a = A.ConnectAsync();
            var b = B.ConnectAsync();
            Assert.IsTrue(a.Wait(timeoutMs), "A did not connect");
            Assert.IsTrue(b.Wait(timeoutMs), "B did not connect");
        }

        public void ConnectA(int timeoutMs = 10000)
        {
            var connected = new ManualResetEventSlim();
            B.Connected += (s, e) => connected.Set();
            if (B.State == SctpState.Established)
                connected.Set();
            Assert.IsTrue(A.ConnectAsync().Wait(timeoutMs), "A did not connect");
            Assert.IsTrue(connected.Wait(timeoutMs), "B did not connect");
        }

        public void Dispose()
        {
            A.Dispose();
            B.Dispose();
            AtoB.Dispose();
            BtoA.Dispose();
        }
    }

    /// <summary>A message received, copied out of its event: the association reuses the arguments once the handler returns.</summary>
    internal sealed class Received
    {
        public Received(SctpMessageEventArgs e)
        {
            StreamId = e.StreamId;
            PayloadProtocolId = e.PayloadProtocolId;
            Data = e.Data.ToArray();
            Unordered = e.Unordered;
        }

        public ushort StreamId { get; }
        public uint PayloadProtocolId { get; }
        public byte[] Data { get; }
        public bool Unordered { get; }
    }

    /// <summary>A data channel message, copied out of its event.</summary>
    internal sealed class ChannelMessage
    {
        public ChannelMessage(SharpSCTP.DataChannels.DataChannelMessageEventArgs e)
        {
            Data = e.Data.ToArray();
            IsBinary = e.IsBinary;
            Text = e.Text;
        }

        public byte[] Data { get; }
        public bool IsBinary { get; }
        public string Text { get; }
    }

    internal static class Wait
    {
        public static bool Until(Func<bool> condition, int timeoutMs = 10000)
        {
            int start = Environment.TickCount;
            while (!condition())
            {
                if (Environment.TickCount - start > timeoutMs)
                    return false;
                Thread.Sleep(5);
            }
            return true;
        }
    }
}
