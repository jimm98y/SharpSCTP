using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;

namespace SharpSCTP.Tests
{
    [TestClass]
    public class TestPartialReliabilityAndReset
    {
        private static ConcurrentQueue<Received> Collect(SctpAssociation association)
        {
            var received = new ConcurrentQueue<Received>();
            association.MessageReceived += (s, e) => received.Enqueue(new Received(e));
            return received;
        }

        private static byte[] Indexed(int index, int length)
        {
            byte[] data = new byte[length];
            BitConverter.GetBytes(index).CopyTo(data, 0);
            return data;
        }

        [TestMethod]
        public void NoRetransmissionsOfLossDoesNotStall()
        {
            foreach (bool unordered in new[] { false, true })
            {
                using (var pair = new AssociationPair(seed: unordered ? 31 : 32))
                {
                    pair.ConnectA();
                    var received = Collect(pair.B);
                    pair.AtoB.LossRate = 0.3;
                    var options = new SctpSendOptions { MaxRetransmits = 0, Unordered = unordered };
                    for (int i = 0; i < 300; i++)
                        pair.A.Send(1, 53, Indexed(i, i % 2 == 0 ? 100 : 2500), options);
                    // everything is either delivered or given up: nothing stays in flight
                    Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0 && pair.A.BufferedAmount == 0, 30000), "in flight " + pair.A.BytesInFlight);
                    Thread.Sleep(500);
                    int lossy = received.Count;
                    Assert.IsTrue(lossy > 50 && lossy < 300, "received " + lossy);
                    // ordered messages kept their order, of gaps
                    if (!unordered)
                    {
                        var order = received.Select(m => BitConverter.ToInt32(m.Data, 0)).ToArray();
                        CollectionAssert.AreEqual(order.OrderBy(i => i).ToArray(), order);
                    }
                    // the stream still works, reliably, after what was skipped
                    pair.AtoB.LossRate = 0;
                    pair.A.Send(1, 53, Indexed(1000, 10));
                    Assert.IsTrue(Wait.Until(() => received.Any(m => BitConverter.ToInt32(m.Data, 0) == 1000), 10000));
                    foreach (var m in received)
                    {
                        int i = BitConverter.ToInt32(m.Data, 0);
                        Assert.AreEqual(i == 1000 ? 10 : i % 2 == 0 ? 100 : 2500, m.Data.Length, "a partial message was delivered");
                    }
                }
            }
        }

        [TestMethod]
        public void LifetimeExpiredMessagesAreGivenUp()
        {
            using (var pair = new AssociationPair(seed: 4))
            {
                pair.ConnectA();
                var received = Collect(pair.B);
                pair.AtoB.Down = true;
                var options = new SctpSendOptions { Lifetime = TimeSpan.FromMilliseconds(100) };
                for (int i = 0; i < 20; i++)
                    pair.A.Send(2, 53, Indexed(i, 3000), options);
                Thread.Sleep(400);
                pair.AtoB.Down = false;
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0 && pair.A.BufferedAmount == 0, 20000));
                pair.A.Send(2, 53, Indexed(99, 10));
                Assert.IsTrue(Wait.Until(() => received.Any(m => BitConverter.ToInt32(m.Data, 0) == 99), 10000));
                Assert.AreEqual(1, received.Count, "of 20 expired, " + (received.Count - 1) + " were delivered");
            }
        }

        [TestMethod]
        public void MaxRetransmitsIsIgnoredOfAPeerWithoutForwardTsn()
        {
            var b = AssociationPair.Fast();
            b.PartialReliability = false;
            using (var pair = new AssociationPair(null, b, seed: 9))
            {
                pair.ConnectA();
                Assert.IsFalse(pair.A.PeerSupportsPartialReliability);
                var received = Collect(pair.B);
                pair.AtoB.LossRate = 0.3;
                for (int i = 0; i < 50; i++)
                    pair.A.Send(0, 53, Indexed(i, 500), new SctpSendOptions { MaxRetransmits = 0 });
                Assert.IsTrue(Wait.Until(() => received.Count == 50, 30000), "received " + received.Count);
            }
        }

        [TestMethod]
        public void StreamResetRestartsSequenceNumbers()
        {
            using (var pair = new AssociationPair(seed: 6))
            {
                pair.ConnectBoth();
                var received = Collect(pair.B);
                var resetAtB = new ConcurrentQueue<SctpStreamsResetEventArgs>();
                var resetAtA = new ConcurrentQueue<SctpStreamsResetEventArgs>();
                pair.B.StreamsReset += (s, e) => resetAtB.Enqueue(e);
                pair.A.StreamsReset += (s, e) => resetAtA.Enqueue(e);

                for (int i = 0; i < 20; i++)
                    pair.A.Send(5, 53, Indexed(i, 2000));
                pair.A.ResetStreams(5);
                Assert.ThrowsExactly<InvalidOperationException>(() => pair.A.Send(5, 53, new byte[1]));
                Assert.IsTrue(Wait.Until(() => resetAtB.Count == 1 && resetAtA.Count == 1, 10000));
                Assert.IsTrue(resetAtB.Single().Incoming);
                Assert.IsFalse(resetAtA.Single().Incoming);
                CollectionAssert.AreEqual(new ushort[] { 5 }, resetAtB.Single().StreamIds.ToArray());
                // all sent before the reset arrived before it was told of
                Assert.AreEqual(20, received.Count);

                // the stream, of sequence numbers from 0 again
                for (int i = 20; i < 30; i++)
                    pair.A.Send(5, 53, Indexed(i, 10));
                Assert.IsTrue(Wait.Until(() => received.Count == 30, 10000));
                CollectionAssert.AreEqual(Enumerable.Range(0, 30).ToArray(), received.Select(m => BitConverter.ToInt32(m.Data, 0)).ToArray());
            }
        }

        [TestMethod]
        public void StreamResetThroughLossWaitsForTheDataBeforeIt()
        {
            using (var pair = new AssociationPair(seed: 12))
            {
                pair.ConnectA();
                pair.SetLoss(0.15, jitterMs: 10);
                var received = Collect(pair.B);
                int resets = 0;
                int receivedBeforeReset = -1;
                pair.B.StreamsReset += (s, e) =>
                {
                    receivedBeforeReset = received.Count(m => m.StreamId == 7);
                    Interlocked.Increment(ref resets);
                };
                for (int i = 0; i < 100; i++)
                    pair.A.Send(7, 53, Indexed(i, 1500));
                pair.A.ResetStreams(7);
                Assert.IsTrue(Wait.Until(() => resets == 1, 30000));
                // the reset is told of only after all that came before it
                Assert.AreEqual(100, receivedBeforeReset);
                pair.SetLoss(0);
                Assert.IsTrue(Wait.Until(() => { try { pair.A.Send(7, 53, Indexed(100, 10)); return true; } catch (InvalidOperationException) { return false; } }, 10000));
                Assert.IsTrue(Wait.Until(() => received.Count == 101, 10000));
            }
        }

        [TestMethod]
        public void ResetWithoutPeerSupportThrows()
        {
            var b = AssociationPair.Fast();
            b.StreamReset = false;
            using (var pair = new AssociationPair(null, b))
            {
                pair.ConnectA();
                Assert.IsFalse(pair.A.PeerSupportsStreamReset);
                Assert.ThrowsExactly<NotSupportedException>(() => pair.A.ResetStreams(1));
            }
        }
    }
}
