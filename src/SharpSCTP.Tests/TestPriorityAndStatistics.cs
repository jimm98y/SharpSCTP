using SharpSCTP.DataChannels;
using System;
using System.Collections.Concurrent;
using System.Linq;

namespace SharpSCTP.Tests
{
    /// <summary>Stream priorities, served by weighted fair queueing, and the statistics of associations and channels.</summary>
    [TestClass]
    public class TestPriorityAndStatistics
    {
        private static SctpAssociationOptions Options(bool interleaving)
        {
            var options = AssociationPair.Fast();
            options.MessageInterleaving = interleaving;
            options.ReceiveWindow = 4 * 1024 * 1024;
            return options;
        }

        /// <summary>Of two streams with messages queued, how many of the low one's had arrived when the high one's last did.</summary>
        private static double Share(bool interleaving, ushort low, ushort high, int size)
        {
            using (var pair = new AssociationPair(Options(interleaving), Options(interleaving)))
            {
                pair.ConnectA();
                pair.A.SetStreamPriority(1, high);
                Assert.AreEqual(high, pair.A.GetStreamPriority(1));
                Assert.AreEqual((ushort)256, pair.A.GetStreamPriority(0), "the default");
                if (low != 256)
                    pair.A.SetStreamPriority(0, low);
                var order = new ConcurrentQueue<ushort>();
                pair.B.MessageReceived += (s, e) => order.Enqueue(e.StreamId);
                const int count = 200;
                // queued while the link is down, so that both streams have plenty waiting once it is up
                pair.AtoB.Down = true;
                byte[] message = new byte[size];
                for (int i = 0; i < count; i++)
                {
                    pair.A.Send(0, 53, message);
                    pair.A.Send(1, 53, message);
                }
                pair.AtoB.Down = false;
                Assert.IsTrue(Wait.Until(() => order.Count == 2 * count, 60000), "received " + order.Count);
                ushort[] all = order.ToArray();
                int lastHigh = Array.LastIndexOf(all, (ushort)1);
                int lowBefore = all.Take(lastHigh).Count(id => id == 0);
                return (double)lowBefore / count;
            }
        }

        [TestMethod]
        [DataRow(true, 1000)]
        [DataRow(true, 5000)]
        [DataRow(false, 1000)]
        [DataRow(false, 5000)]
        public void AHighPriorityStreamGetsItsShare(bool interleaving, int size)
        {
            // 1024 against 256: four units of the high stream to each of the low one's, so when the high stream's 200 messages
            // are done about 50 of the low one's are
            double share = Share(interleaving, 256, 1024, size);
            Console.WriteLine($"interleaving {interleaving}, {size} bytes: {share:P0} of the low stream before the high one finished");
            Assert.IsTrue(share > 0.1 && share < 0.45, "share " + share);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void EqualPrioritiesShareEqually(bool interleaving)
        {
            double share = Share(interleaving, 256, 256, 2000);
            Assert.IsTrue(share > 0.85, "share " + share);
        }

        [TestMethod]
        public void StatisticsCountWhatHappened()
        {
            using (var pair = new AssociationPair(Options(false), Options(false), seed: 5))
            {
                pair.ConnectBoth();
                pair.AtoB.LossRate = 0.05;
                long delivered = 0;
                pair.B.MessageReceived += (s, e) => System.Threading.Interlocked.Increment(ref delivered);
                const int count = 300, size = 3000;
                for (int i = 0; i < count; i++)
                    pair.A.Send((ushort)(i % 3), 53, new byte[size]);
                Assert.IsTrue(Wait.Until(() => System.Threading.Interlocked.Read(ref delivered) == count, 60000));
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0, 10000));

                SctpStatistics a = pair.A.GetStatistics();
                SctpStatistics b = pair.B.GetStatistics();
                Assert.AreEqual(count, a.MessagesSent);
                Assert.AreEqual((long)count * size, a.MessageBytesSent);
                Assert.AreEqual(count, b.MessagesReceived);
                Assert.AreEqual((long)count * size, b.MessageBytesReceived);
                Assert.AreEqual(0, a.MessagesAbandoned);
                Assert.IsTrue(a.DataChunksSent >= count * 3, "a 3000-byte message is three chunks of 1200-byte packets");
                Assert.IsTrue(a.DataChunksRetransmitted > 0, "of loss");
                Assert.IsTrue(a.BytesRetransmitted > 0);
                Assert.IsTrue(a.FastRetransmits + a.RetransmissionTimeouts > 0);
                Assert.AreEqual(0, a.UnacknowledgedChunks);
                Assert.AreEqual(0, a.BytesInFlight);
                Assert.AreEqual(0, a.BufferedAmount);
                Assert.IsTrue(a.PacketsSent > b.PacketsReceived * 0.9 && a.PacketsSent >= b.PacketsReceived, a.PacketsSent + " sent, " + b.PacketsReceived + " received");
                Assert.IsTrue(a.BytesSent > (long)count * size);
                Assert.IsTrue(b.PacketsSent > 0 && a.PacketsReceived > 0, "SACKs");
                Assert.IsNotNull(a.SmoothedRtt);
                Assert.IsTrue(a.CongestionWindow > 0 && a.PeerReceiveWindow > 0 && b.ReceiveWindow > 0);
                Assert.AreEqual(1200, a.Mtu);
            }
        }

        [TestMethod]
        public void AbandonedMessagesAreCounted()
        {
            using (var pair = new AssociationPair(Options(false), Options(false), seed: 6))
            {
                pair.ConnectA();
                pair.AtoB.LossRate = 0.3;
                var lossy = new SctpSendOptions { MaxRetransmits = 0, Unordered = true };
                for (int i = 0; i < 100; i++)
                    pair.A.Send(1, 53, new byte[500], lossy);
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0 && pair.A.BufferedAmount == 0, 30000));
                SctpStatistics a = pair.A.GetStatistics();
                Assert.IsTrue(a.MessagesAbandoned > 0, "abandoned " + a.MessagesAbandoned);
            }
        }

        [TestMethod]
        public void ChannelPriorityAndCounters()
        {
            using (var pair = new AssociationPair(Options(true), Options(true)))
            using (var client = new DataChannelTransport(pair.A, true))
            using (var server = new DataChannelTransport(pair.B, false))
            {
                var remotes = new BlockingCollection<DataChannel>();
                server.DataChannelReceived += (s, e) => remotes.Add(e.Channel);
                // created before the association is up: its priority is set on the stream once it opens
                DataChannel channel = client.CreateDataChannel("urgent", new DataChannelOptions { Priority = 1024 });
                pair.ConnectBoth();
                Assert.IsTrue(remotes.TryTake(out DataChannel remote, 10000));
                Assert.AreEqual((ushort)1024, remote.Priority, "of the OPEN");
                Assert.AreEqual((ushort)1024, pair.A.GetStreamPriority(channel.Id));
                Assert.IsTrue(Wait.Until(() => pair.B.GetStreamPriority(remote.Id) == 1024));

                long received = 0;
                remote.MessageReceived += (s, e) => System.Threading.Interlocked.Increment(ref received);
                Assert.IsTrue(Wait.Until(() => channel.State == DataChannelState.Open));
                channel.Send(new byte[100]);
                channel.Send("hello");
                channel.Send("");
                Assert.IsTrue(Wait.Until(() => System.Threading.Interlocked.Read(ref received) == 3));
                Assert.AreEqual(3, channel.MessagesSent);
                Assert.AreEqual(105, channel.BytesSent);
                Assert.AreEqual(3, remote.MessagesReceived);
                Assert.AreEqual(105, remote.BytesReceived);
                Assert.AreEqual(0, remote.MessagesSent);
            }
        }
    }
}
