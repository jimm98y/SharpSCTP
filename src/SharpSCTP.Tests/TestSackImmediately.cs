using SharpSCTP.Chunks;
using System;
using System.Collections.Concurrent;
using System.Linq;

namespace SharpSCTP.Tests
{
    /// <summary>The SACK-IMMEDIATELY flag of DATA (RFC 7053).</summary>
    [TestClass]
    public class TestSackImmediately
    {
        private static SctpAssociationOptions SlowSacks()
        {
            var options = AssociationPair.Fast();
            options.SackDelay = TimeSpan.FromSeconds(1);
            return options;
        }

        /// <summary>The flags of the data chunks A sends, as they go on the wire.</summary>
        private static ConcurrentQueue<(uint Tsn, bool Immediate)> Capture(AssociationPair pair)
        {
            var chunks = new ConcurrentQueue<(uint, bool)>();
            pair.AtoB.Drop = packet =>
            {
                SctpPacket parsed = SctpPacket.Parse(packet, true);
                if (parsed != null)
                    foreach (DataChunk data in parsed.Chunks.OfType<DataChunk>())
                        chunks.Enqueue((data.Tsn, data.Immediate));
                return false;
            };
            return chunks;
        }

        [TestMethod]
        public void AMessageAskedForIsAcknowledgedAtOnce()
        {
            // a timeout well beyond the delayed SACK, so that no retransmission draws one
            var sender = AssociationPair.Fast();
            sender.RtoInitial = sender.RtoMin = TimeSpan.FromSeconds(3);
            sender.RtoMax = TimeSpan.FromSeconds(5);
            using (var pair = new AssociationPair(sender, SlowSacks()))
            {
                pair.ConnectA();
                var chunks = Capture(pair);
                // one packet alone: the peer would wait its second for its SACK
                pair.A.Send(0, 53, new byte[100]);
                System.Threading.Thread.Sleep(300);
                Assert.IsTrue(pair.A.BytesInFlight > 0, "not yet acknowledged, of the delayed SACK");
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0, 5000));

                pair.A.Send(0, 53, new byte[3000], new SctpSendOptions { SackImmediately = true });
                Assert.IsTrue(Wait.Until(() => pair.A.BytesInFlight == 0, 300), "acknowledged at once");
                var flags = chunks.ToArray();
                Assert.AreEqual(4, flags.Length);
                CollectionAssert.AreEqual(new[] { false, false, false, true }, flags.Select(c => c.Immediate).ToArray(), "of the last fragment only");
            }
        }

        [TestMethod]
        public void DataSentWhileAShutdownIsPendingAsksForASackAtOnce()
        {
            using (var pair = new AssociationPair(AssociationPair.Fast(), SlowSacks()))
            {
                pair.ConnectA();
                var chunks = Capture(pair);
                // more than the congestion window takes at once: the rest goes once the shutdown is pending
                for (int i = 0; i < 40; i++)
                    pair.A.Send(0, 53, new byte[1000]);
                int before = chunks.Count;
                var closing = pair.A.ShutdownAsync();
                Assert.IsTrue(closing.Wait(5000), "shut down");
                var flags = chunks.ToArray();
                Assert.IsTrue(before > 0 && before < 40, "sent before the shutdown " + before);
                Assert.IsTrue(flags.Take(before).All(c => !c.Immediate), "nor of the data sent before");
                Assert.IsTrue(flags.Skip(before).Any() && flags.Skip(before).All(c => c.Immediate), "all of the data sent after");
            }
        }
    }
}
