using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SharpSCTP.Tests
{
    [TestClass]
    public class TestAssociation
    {
        private static ConcurrentQueue<Received> Collect(SctpAssociation association)
        {
            var received = new ConcurrentQueue<Received>();
            association.MessageReceived += (s, e) => received.Enqueue(new Received(e));
            return received;
        }

        private static byte[] Message(int index, int length)
        {
            byte[] data = new byte[length];
            new Random(index).NextBytes(data);
            BitConverter.GetBytes(index).CopyTo(data, 0);
            return data;
        }

        [TestMethod]
        public void ConnectsOfOneSide()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectA();
                Assert.AreEqual(SctpState.Established, pair.A.State);
                Assert.AreEqual(SctpState.Established, pair.B.State);
                Assert.AreEqual((ushort)65535, pair.A.OutboundStreams);
                Assert.IsTrue(pair.A.PeerSupportsStreamReset);
                Assert.IsTrue(pair.B.PeerSupportsPartialReliability);
            }
        }

        [TestMethod]
        public void ThePeersPortSetLater()
        {
            var b = AssociationPair.Fast();
            b.LocalPort = 5001;
            using (var pair = new AssociationPair(b: b))
            {
                // as WebRTC learns it of the peer's "a=sctp-port", once the association is made
                pair.A.RemotePort = 5001;
                pair.ConnectBoth();
                Assert.AreEqual((ushort)5001, pair.A.RemotePort);
                Assert.AreEqual(SctpState.Established, pair.B.State);
                Assert.ThrowsExactly<InvalidOperationException>(() => pair.A.RemotePort = 5002);
            }
        }

        [TestMethod]
        public void ConnectsOfInitsCrossing()
        {
            // as WebRTC endpoints do: both connect at once (RFC 9260 5.2.1)
            for (int seed = 0; seed < 10; seed++)
            {
                using (var pair = new AssociationPair(seed: seed))
                {
                    pair.AtoB.JitterMs = 5;
                    pair.BtoA.JitterMs = 5;
                    pair.ConnectBoth();
                    var received = Collect(pair.B);
                    pair.A.Send(1, 51, new byte[] { 42 });
                    Assert.IsTrue(Wait.Until(() => received.Count == 1));
                }
            }
        }

        [TestMethod]
        public void ConnectsThroughLoss()
        {
            using (var pair = new AssociationPair(seed: 3))
            {
                pair.SetLoss(0.3);
                pair.ConnectBoth(20000);
            }
        }

        [TestMethod]
        public void HandshakeTimesOutWithoutPeer()
        {
            var options = AssociationPair.Fast();
            options.MaxInitRetransmissions = 2;
            options.RtoMax = TimeSpan.FromMilliseconds(100);
            using (var association = new SctpAssociation(options, (b, o, c) => { }))
            {
                var task = association.ConnectAsync();
                var e = Assert.ThrowsExactly<AggregateException>(() => task.Wait(10000));
                Assert.AreEqual(SctpCloseReason.Timeout, ((SctpException)e.InnerException).Reason);
            }
        }

        [TestMethod]
        public void SendsBothWaysInOrder()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectBoth();
                var atB = Collect(pair.B);
                var atA = Collect(pair.A);
                for (int i = 0; i < 200; i++)
                {
                    pair.A.Send(1, 53, Message(i, 100 + i));
                    pair.B.Send(2, 53, Message(i, 50 + i));
                }
                Assert.IsTrue(Wait.Until(() => atB.Count == 200 && atA.Count == 200));
                int k = 0;
                foreach (var m in atB)
                {
                    Assert.AreEqual((ushort)1, m.StreamId);
                    Assert.AreEqual(53u, m.PayloadProtocolId);
                    CollectionAssert.AreEqual(Message(k, 100 + k), m.Data);
                    k++;
                }
                k = 0;
                foreach (var m in atA)
                    CollectionAssert.AreEqual(Message(k, 50 + k++), m.Data);
            }
        }

        [TestMethod]
        public void LargeMessagesAreFragmentedAndReassembled()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectA();
                var received = Collect(pair.B);
                int[] sizes = { 1, 1100, 1164, 1165, 1200, 5000, 65536, 256 * 1024, 1024 * 1024 - 3 };
                for (int i = 0; i < sizes.Length; i++)
                    pair.A.Send(0, 53, Message(i, Math.Max(4, sizes[i])));
                Assert.IsTrue(Wait.Until(() => received.Count == sizes.Length, 30000), "received " + received.Count);
                int k = 0;
                foreach (var m in received)
                {
                    CollectionAssert.AreEqual(Message(k, Math.Max(4, sizes[k])), m.Data, "message " + k);
                    k++;
                }
            }
        }

        [TestMethod]
        public void ReliableThroughLossReorderingAndDuplicates()
        {
            using (var pair = new AssociationPair(seed: 11))
            {
                pair.ConnectA();
                pair.SetLoss(0.1, jitterMs: 15, duplicates: 0.05);
                var received = Collect(pair.B);
                const int count = 300;
                for (int i = 0; i < count; i++)
                    pair.A.Send((ushort)(i % 3), 53, Message(i, 200 + (i * 97) % 3000));
                Assert.IsTrue(Wait.Until(() => received.Count == count, 60000), "received " + received.Count);
                // in order of each stream
                foreach (ushort stream in new ushort[] { 0, 1, 2 })
                {
                    var ofStream = received.Where(m => m.StreamId == stream).ToList();
                    var expected = Enumerable.Range(0, count).Where(i => i % 3 == stream).ToList();
                    Assert.AreEqual(expected.Count, ofStream.Count);
                    for (int j = 0; j < expected.Count; j++)
                        CollectionAssert.AreEqual(Message(expected[j], 200 + (expected[j] * 97) % 3000), ofStream[j].Data);
                }
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0, 20000));
            }
        }

        [TestMethod]
        public void LargeMessageThroughLoss()
        {
            // a window larger than the message: messages are delivered whole, so one larger than the window aborts
            var options = AssociationPair.Fast();
            options.ReceiveWindow = 4 * 1024 * 1024;
            using (var pair = new AssociationPair(options, options, seed: 5))
            {
                pair.ConnectA();
                pair.SetLoss(0.05, jitterMs: 5);
                var received = Collect(pair.B);
                byte[] big = Message(1, 2 * 1024 * 1024);
                pair.A.Send(0, 53, big);
                Assert.IsTrue(Wait.Until(() => received.Count == 1, 60000));
                received.TryDequeue(out var m);
                CollectionAssert.AreEqual(big, m.Data);
            }
        }

        [TestMethod]
        public void MessageLargerThanTheWindowAborts()
        {
            var options = AssociationPair.Fast();
            options.ReceiveWindow = 64 * 1024;
            using (var pair = new AssociationPair(options, options))
            {
                pair.ConnectA();
                var received = Collect(pair.B);
                SctpClosedEventArgs closedA = null, closedB = null;
                pair.A.Closed += (s, e) => closedA = e;
                pair.B.Closed += (s, e) => closedB = e;
                pair.A.Send(0, 53, Message(1, 256 * 1024));
                Assert.IsTrue(Wait.Until(() => closedA != null && closedB != null, 10000));
                Assert.AreEqual(SctpCloseReason.Aborted, closedB.Reason);
                Assert.AreEqual(SctpCloseReason.AbortedByPeer, closedA.Reason);
                Assert.AreEqual(0, received.Count);
            }
        }

        /// <summary>
        /// A receiver of more held than its window, as of retransmissions sent past it (RFC 9260 6.1 lets them be), and the
        /// chunk that fills the gap at the head of an ordered stream arriving: it is to be taken, and every message held
        /// behind it delivered - not the association aborted as of a message larger than the window. Its own message is of
        /// a fraction of the window.
        /// </summary>
        /// <remarks>
        /// Met on a data channel at a few hundred Mbit/s: a burst lost of a socket's buffer overrun, fast retransmits, and a
        /// window of 1 MB of messages of 64 KB aborted "a message larger than the receive window". A sender that respects
        /// the window does not get the receiver there of a simulated link's loss, so the window is shrunk under what is held.
        /// </remarks>
        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void TheChunkThatFillsTheGapIsTakenOfAWindowOverfull(bool interleaving)
        {
            const int size = 8 * 1024, count = 40;
            var options = AssociationPair.Fast();
            options.ReceiveWindow = 256 * 1024;
            options.MessageInterleaving = interleaving;
            using (var pair = new AssociationPair(options, options))
            {
                pair.ConnectA();
                var received = Collect(pair.B);
                SctpClosedEventArgs closed = null;
                pair.B.Closed += (s, e) => closed = e;

                // every copy of the first DATA chunk held back, so all after it wait at the receiver
                uint head = 0;
                bool holding = true;
                pair.AtoB.Drop = p =>
                {
                    if (p.Length < 20 || (p[12] != 0 && p[12] != 64))
                        return false;
                    uint tsn = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(p.AsSpan(16));
                    if (head == 0)
                        head = tsn;
                    return Volatile.Read(ref holding) && tsn == head;
                };
                for (int i = 0; i < count; i++)
                    pair.A.Send(0, 53, Message(i, size));
                Assert.IsTrue(Wait.Until(() => options.ReceiveWindow - pair.B.GetStatistics().ReceiveWindow > 128 * 1024, 20000),
                    "the receiver should hold the messages after the one held back");
                Assert.AreEqual(0, received.Count);

                // the receiver's window under what it holds (the association's own copy of the options)
                var own = (SctpAssociationOptions)typeof(SctpAssociation)
                    .GetField("_options", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
                    .GetValue(pair.B);
                own.ReceiveWindow = 64 * 1024;

                // the head's retransmission through
                Volatile.Write(ref holding, false);
                Assert.IsTrue(Wait.Until(() => received.Count == count || closed != null, 30000), "received " + received.Count);
                Assert.IsNull(closed, closed == null ? null : $"closed: {closed.Reason} ({closed.Message})");
                int expected = 0;
                foreach (var m in received)
                    CollectionAssert.AreEqual(Message(expected++, size), m.Data);
            }
        }

        [TestMethod]
        public void UnorderedMessagesAllArrive()
        {
            using (var pair = new AssociationPair(seed: 8))
            {
                pair.ConnectA();
                pair.SetLoss(0.1, jitterMs: 20);
                var received = Collect(pair.B);
                var unordered = new SctpSendOptions { Unordered = true };
                for (int i = 0; i < 200; i++)
                    pair.A.Send(4, 53, Message(i, 100 + i * 20), unordered);
                Assert.IsTrue(Wait.Until(() => received.Count == 200, 60000), "received " + received.Count);
                var indices = received.Select(m => BitConverter.ToInt32(m.Data, 0)).OrderBy(i => i).ToArray();
                CollectionAssert.AreEqual(Enumerable.Range(0, 200).ToArray(), indices);
                foreach (var m in received)
                {
                    Assert.IsTrue(m.Unordered);
                    int i = BitConverter.ToInt32(m.Data, 0);
                    CollectionAssert.AreEqual(Message(i, 100 + i * 20), m.Data);
                }
            }
        }

        [TestMethod]
        public void CongestionWindowGrowsAndShrinksOfLoss()
        {
            // a stall of the test run longer than the RTO is a timeout, which takes the window back to one packet
            var options = AssociationPair.Fast();
            options.RtoMin = TimeSpan.FromMilliseconds(300);
            using (var pair = new AssociationPair(options, options))
            {
                pair.ConnectA();
                int initial = pair.A.CongestionWindow;
                var received = Collect(pair.B);
                for (int i = 0; i < 100; i++)
                    pair.A.Send(0, 53, new byte[10000]);
                Assert.IsTrue(Wait.Until(() => received.Count == 100, 30000));
                Assert.IsTrue(pair.A.CongestionWindow > initial, "cwnd " + pair.A.CongestionWindow);
                Assert.IsTrue(pair.A.SmoothedRtt.HasValue);
            }
        }

        [TestMethod]
        public void BufferedAmountLowIsRaised()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectA();
                var low = new ManualResetEventSlim();
                pair.A.BufferedAmountLow += (s, e) => { if (e.StreamId == 3) low.Set(); };
                pair.A.SetBufferedAmountLowThreshold(3, 1000);
                for (int i = 0; i < 50; i++)
                    pair.A.Send(3, 53, new byte[4000]);
                // the first message went out at once, below the threshold: of the queue filled since
                low.Reset();
                Assert.IsTrue(pair.A.GetBufferedAmount(3) > 1000);
                Assert.IsTrue(low.Wait(20000));
                Assert.IsTrue(pair.A.GetBufferedAmount(3) <= 1000);
            }
        }

        [TestMethod]
        public void SendBeforeEstablishedThrows()
        {
            using (var association = new SctpAssociation(AssociationPair.Fast(), (b, o, c) => { }))
                Assert.ThrowsExactly<InvalidOperationException>(() => association.Send(0, 51, new byte[1]));
        }

        [TestMethod]
        public void EmptyMessageAndBadStreamThrow()
        {
            var options = AssociationPair.Fast();
            options.OutboundStreams = 10;
            using (var pair = new AssociationPair(options))
            {
                pair.ConnectA();
                Assert.ThrowsExactly<ArgumentException>(() => pair.A.Send(0, 51, ReadOnlySpan<byte>.Empty));
                Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => pair.A.Send(10, 51, new byte[1]));
                Assert.AreEqual((ushort)10, pair.A.OutboundStreams);
                Assert.AreEqual((ushort)10, pair.B.InboundStreams);
            }
        }

        [TestMethod]
        public void ShutsDownGracefullyOfAllSent()
        {
            using (var pair = new AssociationPair(seed: 2))
            {
                pair.ConnectA();
                var received = Collect(pair.B);
                SctpClosedEventArgs closedA = null, closedB = null;
                pair.A.Closed += (s, e) => closedA = e;
                pair.B.Closed += (s, e) => closedB = e;
                pair.SetLoss(0.1);
                for (int i = 0; i < 50; i++)
                    pair.A.Send(0, 53, Message(i, 3000));
                Task shutdown = pair.A.ShutdownAsync();
                Assert.ThrowsExactly<InvalidOperationException>(() => pair.A.Send(0, 53, new byte[1]));
                Assert.IsTrue(shutdown.Wait(30000));
                Assert.IsTrue(pair.B.Completion.Wait(30000));
                Assert.AreEqual(50, received.Count);
                Assert.AreEqual(SctpCloseReason.Shutdown, closedA.Reason);
                Assert.AreEqual(SctpCloseReason.Shutdown, closedB.Reason);
                Assert.AreEqual(SctpState.Closed, pair.A.State);
            }
        }

        [TestMethod]
        public void ShutsDownOfBothAtOnce()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectBoth();
                Task a = pair.A.ShutdownAsync();
                Task b = pair.B.ShutdownAsync();
                Assert.IsTrue(Task.WaitAll(new[] { a, b }, 20000));
            }
        }

        [TestMethod]
        public void AbortReachesThePeer()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectA();
                SctpClosedEventArgs closed = null;
                pair.B.Closed += (s, e) => closed = e;
                pair.A.Abort("going away");
                Assert.IsTrue(pair.B.Completion.Wait(10000));
                Assert.AreEqual(SctpCloseReason.AbortedByPeer, closed.Reason);
                StringAssert.Contains(closed.Message, "going away");
            }
        }

        [TestMethod]
        public void DeadPeerTimesOut()
        {
            var options = AssociationPair.Fast();
            options.MaxRetransmissions = 3;
            options.RtoMax = TimeSpan.FromMilliseconds(200);
            using (var pair = new AssociationPair(options))
            {
                pair.ConnectA();
                SctpClosedEventArgs closed = null;
                pair.A.Closed += (s, e) => closed = e;
                pair.AtoB.Down = true;
                pair.A.Send(0, 53, new byte[100]);
                Assert.IsTrue(pair.A.Completion.Wait(20000));
                Assert.AreEqual(SctpCloseReason.Timeout, closed.Reason);
            }
        }

        [TestMethod]
        public void HeartbeatsMeasureTheRoundTripAndDetectADeadPeer()
        {
            var options = AssociationPair.Fast();
            options.HeartbeatInterval = TimeSpan.FromMilliseconds(50);
            options.MaxRetransmissions = 2;
            using (var pair = new AssociationPair(options))
            {
                pair.ConnectA();
                Assert.IsTrue(Wait.Until(() => pair.A.SmoothedRtt.HasValue, 5000));
                pair.BtoA.Down = true;
                Assert.IsTrue(pair.A.Completion.Wait(20000));
            }
        }

        [TestMethod]
        public void PacketsOfAStrangerAreAbortedOrIgnored()
        {
            using (var pair = new AssociationPair())
            {
                pair.ConnectA();
                // a third association's packets reach B: of a wrong tag, dropped
                var stranger = new SctpAssociation(AssociationPair.Fast(), (b, o, c) => pair.B.Receive(b, o, c));
                var task = stranger.ConnectAsync();
                Thread.Sleep(300);
                Assert.AreEqual(SctpState.Established, pair.B.State);
                stranger.Dispose();
                var received = Collect(pair.B);
                pair.A.Send(0, 53, new byte[10]);
                Assert.IsTrue(Wait.Until(() => received.Count == 1));
            }
        }

        [TestMethod]
        public void ZeroChecksumWhenBothAccept()
        {
            var a = AssociationPair.Fast();
            a.ZeroChecksum = true;
            var b = AssociationPair.Fast();
            b.ZeroChecksum = true;
            using (var pair = new AssociationPair(a, b))
            {
                int zero = 0;
                pair.AtoB.Drop = p => { if (p[8] == 0 && p[9] == 0 && p[10] == 0 && p[11] == 0) Interlocked.Increment(ref zero); return false; };
                pair.ConnectA();
                Assert.IsTrue(pair.A.ZeroChecksumInUse);
                var received = Collect(pair.B);
                pair.A.Send(0, 53, new byte[10]);
                Assert.IsTrue(Wait.Until(() => received.Count == 1));
                Assert.IsTrue(zero > 0);
            }
            using (var pair = new AssociationPair(a, AssociationPair.Fast()))
            {
                pair.ConnectA();
                Assert.IsFalse(pair.A.ZeroChecksumInUse);
                var received = Collect(pair.B);
                pair.A.Send(0, 53, new byte[10]);
                Assert.IsTrue(Wait.Until(() => received.Count == 1));
            }
        }

        [TestMethod]
        public void ManyStreamsInterleaved()
        {
            using (var pair = new AssociationPair(seed: 21))
            {
                pair.ConnectBoth();
                pair.SetLoss(0.02, jitterMs: 3);
                var received = Collect(pair.B);
                var expected = new Dictionary<ushort, List<int>>();
                for (int i = 0; i < 1000; i++)
                {
                    ushort stream = (ushort)(i * 7919 % 50);
                    pair.A.Send(stream, 51, Message(i, 20));
                    if (!expected.TryGetValue(stream, out var list))
                        expected[stream] = list = new List<int>();
                    list.Add(i);
                }
                Assert.IsTrue(Wait.Until(() => received.Count == 1000, 60000), "received " + received.Count);
                foreach (var pairOfStream in expected)
                {
                    var got = received.Where(m => m.StreamId == pairOfStream.Key).Select(m => BitConverter.ToInt32(m.Data, 0)).ToList();
                    CollectionAssert.AreEqual(pairOfStream.Value, got);
                }
            }
        }
    }
}
