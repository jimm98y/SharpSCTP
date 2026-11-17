#if NET
using SharpSCTP.DataChannels;
using System;
using System.Collections.Generic;

namespace SharpSCTP.Tests
{
    /// <summary>
    /// Allocations of the steady state: two associations of a pump on the test thread, so that a message's send, its
    /// receipt, its delivery and its SACK are all of the thread measured. Timers fire on others, and are not counted.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class TestAllocations
    {
        private sealed class Pump
        {
            private readonly object _lock = new object();
            private readonly Queue<(SctpAssociation To, byte[] Buffer, int Length)> _queue = new Queue<(SctpAssociation, byte[], int)>(1024);
            private readonly Stack<byte[]> _buffers = new Stack<byte[]>();
            private int _count;

            /// <summary>Every so many packets, one is lost: 0 for none.</summary>
            public int DropEvery { get; set; }

            public Action<byte[], int, int> To(Func<SctpAssociation> target) => (buffer, offset, count) =>
            {
                lock (_lock)
                {
                    if (DropEvery > 0 && ++_count % DropEvery == 0)
                        return;
                    byte[] copy = _buffers.Count > 0 ? _buffers.Pop() : new byte[2048];
                    Buffer.BlockCopy(buffer, offset, copy, 0, count);
                    _queue.Enqueue((target(), copy, count));
                }
            };

            public void Run()
            {
                while (true)
                {
                    (SctpAssociation To, byte[] Buffer, int Length) next;
                    lock (_lock)
                    {
                        if (_queue.Count == 0)
                            return;
                        next = _queue.Dequeue();
                    }
                    next.To.Receive(next.Buffer, 0, next.Length);
                    lock (_lock)
                        _buffers.Push(next.Buffer);
                }
            }
        }

        private static (SctpAssociation A, SctpAssociation B, Pump Pump) Connect(SctpAssociationOptions options = null)
        {
            options = options ?? new SctpAssociationOptions { HeartbeatInterval = TimeSpan.Zero };
            var pump = new Pump();
            SctpAssociation a = null, b = null;
            a = new SctpAssociation(options, pump.To(() => b));
            b = new SctpAssociation(options, pump.To(() => a));
            var connecting = a.ConnectAsync();
            b.ConnectAsync();
            for (int i = 0; i < 100 && !connecting.IsCompleted; i++)
            {
                pump.Run();
                System.Threading.Thread.Sleep(1);
            }
            Assert.AreEqual(SctpState.Established, a.State);
            return (a, b, pump);
        }

        private static long Measure(Action step, int warmup, int count)
        {
            for (int i = 0; i < warmup; i++)
                step();
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < count; i++)
                step();
            return (GC.GetAllocatedBytesForCurrentThread() - before) / count;
        }

        private static void Report(string what, long perMessage) => Console.WriteLine($"{what}: {perMessage} bytes allocated per message");

        [TestMethod]
        [DataRow(100, false)]
        [DataRow(100, true)]
        [DataRow(5000, false)]
        [DataRow(5000, true)]
        public void SctpMessages(int size, bool interleaving)
        {
            var options = new SctpAssociationOptions { HeartbeatInterval = TimeSpan.Zero, MessageInterleaving = interleaving };
            var (a, b, pump) = Connect(options);
            long received = 0;
            b.MessageReceived += (s, e) => received += e.Data.Length;
            byte[] message = new byte[size];
            long perMessage = Measure(() =>
            {
                a.Send(1, 53, message);
                pump.Run();
            }, 2000, 5000);
            Report($"SCTP {size} bytes{(interleaving ? ", interleaved" : "")}", perMessage);
            Assert.IsTrue(received > 0);
            a.Dispose();
            b.Dispose();
            Assert.IsTrue(perMessage <= 8, perMessage + " bytes per message");
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void SctpMessagesThroughLoss(bool interleaving)
        {
            var options = new SctpAssociationOptions { HeartbeatInterval = TimeSpan.Zero, MessageInterleaving = interleaving };
            var (a, b, pump) = Connect(options);
            long received = 0;
            b.MessageReceived += (s, e) => received++;
            pump.DropEvery = 20;
            byte[] message = new byte[3000];
            const int count = 5000;
            // loss recovered by fast retransmit, gap blocks and reassembly out of order, on this thread; T3 fires on a timer's
            long perMessage = Measure(() =>
            {
                a.Send(1, 53, message);
                pump.Run();
            }, 2000, count);
            Report($"SCTP 3000 bytes, 1 packet in 20 lost{(interleaving ? ", interleaved" : "")}", perMessage);
            pump.DropEvery = 0;
            for (int i = 0; i < 300 && received < 2000 + count; i++)
            {
                pump.Run();
                System.Threading.Thread.Sleep(10);
            }
            Assert.AreEqual(2000 + count, received, "all delivered");
            a.Dispose();
            b.Dispose();
            Assert.IsTrue(perMessage <= 16, perMessage + " bytes per message");
        }

        [TestMethod]
        public void DataChannelMessages()
        {
            var (a, b, pump) = Connect();
            var client = new DataChannelTransport(a, true);
            var server = new DataChannelTransport(b, false);
            DataChannel remote = null;
            server.DataChannelReceived += (s, e) => remote = e.Channel;
            DataChannel channel = client.CreateDataChannel("bench");
            pump.Run();
            Assert.IsNotNull(remote);
            long bytes = 0;
            remote.MessageReceived += (s, e) => bytes += e.Data.Length;
            byte[] binary = new byte[1000];
            string text = new string('x', 500);
            long perBinary = Measure(() =>
            {
                channel.Send(binary);
                pump.Run();
            }, 2000, 5000);
            long perText = Measure(() =>
            {
                channel.Send(text);
                pump.Run();
            }, 2000, 5000);
            Report("data channel binary", perBinary);
            Report("data channel text, not decoded", perText);
            Assert.IsTrue(bytes > 0);
            a.Dispose();
            b.Dispose();
            Assert.IsTrue(perBinary <= 8, perBinary + " bytes per binary message");
            Assert.IsTrue(perText <= 8, perText + " bytes per text message");
        }
    }
}
#endif
