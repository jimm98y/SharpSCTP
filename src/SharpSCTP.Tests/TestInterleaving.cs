using SharpSCTP.Chunks;
using SharpSCTP.DataChannels;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;

namespace SharpSCTP.Tests
{
    /// <summary>Message interleaving, I-DATA and I-FORWARD TSN (RFC 8260).</summary>
    [TestClass]
    public class TestInterleaving
    {
        private static SctpAssociationOptions Interleaved(bool on = true)
        {
            var options = AssociationPair.Fast();
            options.MessageInterleaving = on;
            options.ReceiveWindow = 4 * 1024 * 1024;
            return options;
        }

        private static ConcurrentQueue<Received> Collect(SctpAssociation association)
        {
            var received = new ConcurrentQueue<Received>();
            association.MessageReceived += (s, e) => received.Enqueue(new Received(e));
            return received;
        }

        private static byte[] Message(int index, int length)
        {
            byte[] data = new byte[Math.Max(4, length)];
            new Random(index).NextBytes(data);
            BitConverter.GetBytes(index).CopyTo(data, 0);
            return data;
        }

        [TestMethod]
        public void IDataAndIForwardTsnRoundTrip()
        {
            var builder = new PacketBuilder(1200, 5000, 5000, 9);
            builder.TryAdd(new DataChunk { IsIData = true, Tsn = 1, StreamId = 2, Mid = 3, Ppid = 51, Beginning = true, UserData = new byte[] { 7 } });
            builder.TryAdd(new DataChunk { IsIData = true, Tsn = 2, StreamId = 2, Mid = 3, Fsn = 1, Ending = true, Unordered = true, UserData = new byte[] { 8, 9 } });
            var forward = new IForwardTsnChunk { NewCumulativeTsn = 10 };
            forward.Streams.Add((4, true, 0xFFFFFFFE));
            forward.Streams.Add((5, false, 6));
            builder.TryAdd(forward);
            SctpPacket packet = SctpPacket.Parse(builder.Build(false), false);
            var first = (DataChunk)packet.Chunks[0];
            var second = (DataChunk)packet.Chunks[1];
            Assert.IsTrue(first.IsIData && first.Beginning);
            Assert.AreEqual(51u, first.Ppid);
            Assert.AreEqual(0u, first.Fsn);
            Assert.AreEqual(3u, first.Mid);
            Assert.AreEqual(1u, second.Fsn);
            Assert.AreEqual(0u, second.Ppid);
            Assert.IsTrue(second.Unordered && second.Ending);
            CollectionAssert.AreEqual(new byte[] { 8, 9 }, second.UserData.ToArray());
            var f = (IForwardTsnChunk)packet.Chunks[2];
            Assert.AreEqual(10u, f.NewCumulativeTsn);
            Assert.AreEqual(((ushort)4, true, 0xFFFFFFFEu), f.Streams[0]);
            Assert.AreEqual(((ushort)5, false, 6u), f.Streams[1]);
        }

        [TestMethod]
        public void NegotiatedOnlyWhenBothOffer()
        {
            using (var pair = new AssociationPair(Interleaved(), Interleaved()))
            {
                pair.ConnectBoth();
                Assert.IsTrue(pair.A.MessageInterleavingInUse);
                Assert.IsTrue(pair.B.MessageInterleavingInUse);
                Assert.IsTrue(pair.A.PeerSupportsPartialReliability, "of I-FORWARD TSN");
            }
            using (var pair = new AssociationPair(Interleaved(), Interleaved(false)))
            {
                pair.ConnectA();
                Assert.IsFalse(pair.A.MessageInterleavingInUse);
                Assert.IsFalse(pair.B.MessageInterleavingInUse);
                var received = Collect(pair.B);
                pair.A.Send(0, 53, Message(0, 5000));
                Assert.IsTrue(Wait.Until(() => received.Count == 1));
            }
        }

        [TestMethod]
        public void ASmallMessageOvertakesALargeOneOfAnotherStream()
        {
            foreach (bool interleaved in new[] { true, false })
            {
                using (var pair = new AssociationPair(Interleaved(interleaved), Interleaved(interleaved)))
                {
                    pair.ConnectA();
                    var order = new ConcurrentQueue<ushort>();
                    pair.B.MessageReceived += (s, e) => order.Enqueue(e.StreamId);
                    // queued while the link is down, so both are waiting when sending starts
                    pair.AtoB.Down = true;
                    pair.A.Send(0, 53, Message(0, 2 * 1024 * 1024));
                    pair.A.Send(1, 51, Message(1, 10));
                    pair.AtoB.Down = false;
                    Assert.IsTrue(Wait.Until(() => order.Count == 2, 30000));
                    if (interleaved)
                        CollectionAssert.AreEqual(new ushort[] { 1, 0 }, order.ToArray(), "interleaved: the small message does not wait");
                    else
                        CollectionAssert.AreEqual(new ushort[] { 0, 1 }, order.ToArray(), "of DATA, a message's fragments go together");
                }
            }
        }

        [TestMethod]
        public void ReliableThroughLossOfManyStreamsInterleaved()
        {
            using (var pair = new AssociationPair(Interleaved(), Interleaved(), seed: 17))
            {
                pair.ConnectBoth();
                Assert.IsTrue(pair.A.MessageInterleavingInUse);
                pair.SetLoss(0.05, jitterMs: 10, duplicates: 0.03);
                var received = Collect(pair.B);
                const int count = 200;
                var unordered = new SctpSendOptions { Unordered = true };
                for (int i = 0; i < count; i++)
                    pair.A.Send((ushort)(i % 5), 53, Message(i, i % 7 == 0 ? 60000 : 300 + i * 13), i % 5 == 4 ? unordered : null);
                Assert.IsTrue(Wait.Until(() => received.Count == count, 60000), "received " + received.Count);
                foreach (var m in received)
                {
                    int i = BitConverter.ToInt32(m.Data, 0);
                    CollectionAssert.AreEqual(Message(i, i % 7 == 0 ? 60000 : 300 + i * 13), m.Data, "message " + i);
                    Assert.AreEqual((ushort)(i % 5), m.StreamId);
                }
                for (ushort stream = 0; stream < 4; stream++)
                {
                    var got = received.Where(m => m.StreamId == stream).Select(m => BitConverter.ToInt32(m.Data, 0)).ToArray();
                    CollectionAssert.AreEqual(Enumerable.Range(0, count).Where(i => i % 5 == stream).ToArray(), got, "order of stream " + stream);
                }
            }
        }

        [TestMethod]
        public void PartialReliabilityOfIForwardTsnDoesNotStall()
        {
            foreach (bool unordered in new[] { false, true })
            {
                using (var pair = new AssociationPair(Interleaved(), Interleaved(), seed: unordered ? 41 : 42))
                {
                    pair.ConnectA();
                    var received = Collect(pair.B);
                    pair.AtoB.LossRate = 0.25;
                    var lossy = new SctpSendOptions { MaxRetransmits = 0, Unordered = unordered };
                    for (int i = 0; i < 200; i++)
                    {
                        // a reliable stream interleaved with the lossy one: its messages must all arrive, whole
                        pair.A.Send(1, 53, Message(i, i % 2 == 0 ? 100 : 3000), lossy);
                        if (i % 10 == 0)
                            pair.A.Send(2, 53, Message(10000 + i, 5000));
                    }
                    Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0 && pair.A.BufferedAmount == 0, 30000), "in flight " + pair.A.BytesInFlight);
                    Assert.IsTrue(Wait.Until(() => received.Count(m => m.StreamId == 2) == 20, 30000), "reliable " + received.Count(m => m.StreamId == 2));
                    pair.AtoB.LossRate = 0;
                    pair.A.Send(1, 53, Message(99999, 10));
                    Assert.IsTrue(Wait.Until(() => received.Any(m => BitConverter.ToInt32(m.Data, 0) == 99999), 10000));
                    int lossyReceived = received.Count(m => m.StreamId == 1) - 1;
                    Assert.IsTrue(lossyReceived > 20 && lossyReceived < 200, "lossy received " + lossyReceived);
                    foreach (var m in received)
                    {
                        int i = BitConverter.ToInt32(m.Data, 0);
                        int length = i == 99999 ? 10 : i >= 10000 ? 5000 : i % 2 == 0 ? 100 : 3000;
                        CollectionAssert.AreEqual(Message(i, length), m.Data, "message " + i + " is whole");
                    }
                    if (!unordered)
                    {
                        var order = received.Where(m => m.StreamId == 1).Select(m => BitConverter.ToInt32(m.Data, 0)).ToArray();
                        CollectionAssert.AreEqual(order.OrderBy(i => i).ToArray(), order);
                    }
                }
            }
        }

        [TestMethod]
        public void StreamResetRestartsMids()
        {
            using (var pair = new AssociationPair(Interleaved(), Interleaved()))
            {
                pair.ConnectBoth();
                var received = Collect(pair.B);
                int resets = 0;
                pair.A.StreamsReset += (s, e) => Interlocked.Increment(ref resets);
                for (int i = 0; i < 10; i++)
                    pair.A.Send(3, 53, Message(i, 4000), i % 2 == 0 ? new SctpSendOptions { Unordered = true } : null);
                pair.A.ResetStreams(3);
                Assert.IsTrue(Wait.Until(() => resets == 1, 10000));
                Assert.AreEqual(10, received.Count);
                for (int i = 10; i < 20; i++)
                    pair.A.Send(3, 53, Message(i, 2000));
                Assert.IsTrue(Wait.Until(() => received.Count == 20, 10000));
                CollectionAssert.AreEqual(Enumerable.Range(10, 10).ToArray(), received.Skip(10).Select(m => BitConverter.ToInt32(m.Data, 0)).ToArray());
            }
        }

        [TestMethod]
        public void DataChannelsInterleaved()
        {
            using (var pair = new AssociationPair(Interleaved(), Interleaved()))
            using (var client = new DataChannelTransport(pair.A, true) { MaxMessageSize = 0 })
            using (var server = new DataChannelTransport(pair.B, false))
            {
                var remotes = new BlockingCollection<DataChannel>();
                server.DataChannelReceived += (s, e) => remotes.Add(e.Channel);
                pair.ConnectBoth();
                DataChannel bulk = client.CreateDataChannel("bulk");
                DataChannel chat = client.CreateDataChannel("chat");
                var order = new ConcurrentQueue<string>();
                for (int i = 0; i < 2; i++)
                {
                    Assert.IsTrue(remotes.TryTake(out DataChannel remote, 10000));
                    remote.MessageReceived += (s, e) => order.Enqueue(remote.Label);
                }
                Assert.IsTrue(Wait.Until(() => bulk.State == DataChannelState.Open && chat.State == DataChannelState.Open));
                pair.AtoB.Down = true;
                bulk.Send(new byte[1024 * 1024]);
                chat.Send("not stuck behind the bulk");
                pair.AtoB.Down = false;
                Assert.IsTrue(Wait.Until(() => order.Count == 2, 30000));
                CollectionAssert.AreEqual(new[] { "chat", "bulk" }, order.ToArray());
            }
        }
    }
}
