using SharpSCTP.DataChannels;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading;

namespace SharpSCTP.Tests
{
    [TestClass]
    public class TestDataChannels
    {
        private sealed class Peers : IDisposable
        {
            public readonly AssociationPair Pair;
            public readonly DataChannelTransport Client;
            public readonly DataChannelTransport Server;
            public readonly BlockingCollection<DataChannel> ReceivedAtServer = new BlockingCollection<DataChannel>();
            public readonly BlockingCollection<DataChannel> ReceivedAtClient = new BlockingCollection<DataChannel>();

            public Peers(int seed = 1, bool connect = true)
            {
                Pair = new AssociationPair(seed: seed);
                Client = new DataChannelTransport(Pair.A, true);
                Server = new DataChannelTransport(Pair.B, false);
                Server.DataChannelReceived += (s, e) => ReceivedAtServer.Add(e.Channel);
                Client.DataChannelReceived += (s, e) => ReceivedAtClient.Add(e.Channel);
                if (connect)
                    Pair.ConnectBoth();
            }

            public void Dispose()
            {
                Client.Dispose();
                Server.Dispose();
                Pair.Dispose();
            }
        }

        private static BlockingCollection<ChannelMessage> Collect(DataChannel channel)
        {
            var messages = new BlockingCollection<ChannelMessage>();
            channel.MessageReceived += (s, e) => messages.Add(new ChannelMessage(e));
            return messages;
        }

        private static ChannelMessage Take(BlockingCollection<ChannelMessage> messages)
        {
            Assert.IsTrue(messages.TryTake(out var message, 10000), "no message");
            return message;
        }

        [TestMethod]
        public void OpensOfDcepAndCarriesStringsAndBinary()
        {
            using (var peers = new Peers())
            {
                var opened = new ManualResetEventSlim();
                DataChannel channel = peers.Client.CreateDataChannel("chat", new DataChannelOptions { Protocol = "text" });
                channel.Opened += (s, e) => opened.Set();
                Assert.IsTrue(opened.Wait(10000), "of a handler added once open, called as it is added");
                Assert.AreEqual((ushort)0, channel.Id, "the DTLS client's ids are even");

                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                Assert.AreEqual("chat", remote.Label);
                Assert.AreEqual("text", remote.Protocol);
                Assert.AreEqual((ushort)0, remote.Id);
                Assert.AreEqual(DataChannelState.Open, remote.State);
                Assert.IsTrue(remote.Ordered);
                var atServer = Collect(remote);
                var atClient = Collect(channel);

                channel.Send("hello ✓");
                channel.Send(new byte[] { 1, 2, 3 });
                channel.Send("");
                channel.Send(Array.Empty<byte>());
                var m = Take(atServer);
                Assert.IsFalse(m.IsBinary);
                Assert.AreEqual("hello ✓", m.Text);
                m = Take(atServer);
                Assert.IsTrue(m.IsBinary);
                CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, m.Data);
                m = Take(atServer);
                Assert.IsFalse(m.IsBinary);
                Assert.AreEqual("", m.Text);
                m = Take(atServer);
                Assert.IsTrue(m.IsBinary);
                Assert.AreEqual(0, m.Data.Length);

                remote.Send("back");
                Assert.AreEqual("back", Take(atClient).Text);
            }
        }

        [TestMethod]
        public void ChannelsCreatedBeforeTheAssociationOpenOnceItIs()
        {
            using (var peers = new Peers(connect: false))
            {
                DataChannel a = peers.Client.CreateDataChannel("a");
                DataChannel b = peers.Server.CreateDataChannel("b", new DataChannelOptions { Ordered = false, MaxRetransmits = 2 });
                Assert.AreEqual(DataChannelState.Connecting, a.State);
                Assert.AreEqual((ushort)1, b.Id, "the DTLS server's ids are odd");
                peers.Pair.ConnectBoth();
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remoteA, 10000));
                Assert.IsTrue(peers.ReceivedAtClient.TryTake(out DataChannel remoteB, 10000));
                Assert.AreEqual("a", remoteA.Label);
                Assert.AreEqual("b", remoteB.Label);
                Assert.IsFalse(remoteB.Ordered);
                Assert.AreEqual(2, remoteB.MaxRetransmits);
                Assert.IsTrue(Wait.Until(() => a.State == DataChannelState.Open && b.State == DataChannelState.Open));
            }
        }

        [TestMethod]
        public void OpenedOfAChannelCreatedOnceEstablished()
        {
            using (var peers = new Peers())
            {
                // open as it is made: the handler added after is called at once, once
                DataChannel channel = peers.Client.CreateDataChannel("now");
                Assert.AreEqual(DataChannelState.Open, channel.State);
                int opened = 0;
                channel.Opened += (s, e) => opened++;
                Assert.AreEqual(1, opened, "called as it is added");
                channel.Opened += (s, e) => opened++;
                Assert.AreEqual(2, opened, "each handler, once");
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out _, 10000));
                Thread.Sleep(100);
                Assert.AreEqual(2, opened, "not raised again");
            }
        }

        [TestMethod]
        public void OpenedOfAChannelCreatedBeforeAndClosed()
        {
            using (var peers = new Peers(connect: false))
            {
                DataChannel channel = peers.Client.CreateDataChannel("before");
                int early = 0, late = 0, closed = 0;
                channel.Opened += (s, e) => Interlocked.Increment(ref early);
                Assert.AreEqual(0, early, "not open yet");
                peers.Pair.ConnectBoth();
                Assert.IsTrue(Wait.Until(() => Volatile.Read(ref early) == 1));
                channel.Opened += (s, e) => late++;
                Assert.AreEqual(1, late, "added once open, called at once");
                Assert.AreEqual(1, Volatile.Read(ref early), "once");

                channel.Close();
                Assert.IsTrue(Wait.Until(() => channel.State == DataChannelState.Closed));
                channel.Opened += (s, e) => closed++;
                Assert.AreEqual(0, closed, "of a channel closed, not called");
            }
        }

        [TestMethod]
        public void TheRoleSetLaterGivesIdsOfIt()
        {
            using (var peers = new Peers(connect: false))
            {
                DataChannel a = peers.Server.CreateDataChannel("a");
                DataChannel given = peers.Server.CreateDataChannel("given", new DataChannelOptions { Id = 5 });
                Assert.AreEqual((ushort)1, a.Id);
                peers.Server.IsDtlsClient = true;
                peers.Client.IsDtlsClient = false;
                Assert.AreEqual((ushort)0, a.Id, "picked again, even");
                Assert.AreEqual((ushort)5, given.Id, "as given");
                peers.Pair.ConnectBoth();
                Assert.IsTrue(peers.ReceivedAtClient.TryTake(out DataChannel remote, 10000));
                Assert.IsTrue(peers.ReceivedAtClient.TryTake(out DataChannel remote2, 10000));
                CollectionAssert.AreEquivalent(new ushort[] { 0, 5 }, new[] { remote.Id, remote2.Id });
                Assert.ThrowsExactly<InvalidOperationException>(() => peers.Server.IsDtlsClient = false);
            }
        }

        [TestMethod]
        public void NegotiatedChannelsNeedNoDcep()
        {
            using (var peers = new Peers())
            {
                var options = new DataChannelOptions { Negotiated = true, Id = 42 };
                DataChannel a = peers.Client.CreateDataChannel("n", options);
                DataChannel b = peers.Server.CreateDataChannel("n", options);
                Assert.IsTrue(Wait.Until(() => a.State == DataChannelState.Open && b.State == DataChannelState.Open));
                var atB = Collect(b);
                a.Send("negotiated");
                Assert.AreEqual("negotiated", Take(atB).Text);
                Assert.AreEqual(0, peers.ReceivedAtServer.Count);
            }
        }

        [TestMethod]
        public void ClosingResetsBothStreamsAndFreesTheId()
        {
            using (var peers = new Peers())
            {
                DataChannel channel = peers.Client.CreateDataChannel("closing");
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                var atServer = Collect(remote);
                var closedHere = new ManualResetEventSlim();
                var closedThere = new ManualResetEventSlim();
                channel.Closed += (s, e) => closedHere.Set();
                remote.Closed += (s, e) => closedThere.Set();
                for (int i = 0; i < 10; i++)
                    channel.Send("m" + i);
                channel.Close();
                Assert.AreEqual(DataChannelState.Closing, channel.State);
                Assert.ThrowsExactly<InvalidOperationException>(() => channel.Send("late"));
                Assert.IsTrue(closedHere.Wait(10000), "closed here");
                Assert.IsTrue(closedThere.Wait(10000), "closed there");
                Assert.AreEqual(DataChannelState.Closed, remote.State);
                // all sent before the close arrived
                Assert.AreEqual(10, atServer.Count);
                Assert.AreEqual(0, peers.Client.Channels.Count);
                Assert.AreEqual(0, peers.Server.Channels.Count);

                // the id again, of a new channel, of sequence numbers from 0
                DataChannel again = peers.Client.CreateDataChannel("again");
                Assert.AreEqual((ushort)0, again.Id);
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remoteAgain, 10000));
                Assert.AreEqual("again", remoteAgain.Label);
                var atServerAgain = Collect(remoteAgain);
                again.Send("fresh");
                Assert.AreEqual("fresh", Take(atServerAgain).Text);
            }
        }

        [TestMethod]
        public void ThePeerClosing()
        {
            using (var peers = new Peers())
            {
                DataChannel channel = peers.Client.CreateDataChannel("x");
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                var closed = new ManualResetEventSlim();
                channel.Closed += (s, e) => closed.Set();
                remote.Close();
                Assert.IsTrue(closed.Wait(10000));
                Assert.IsTrue(Wait.Until(() => remote.State == DataChannelState.Closed));
            }
        }

        [TestMethod]
        public void ManyChannelsAtOnce()
        {
            using (var peers = new Peers(seed: 3))
            {
                peers.Pair.SetLoss(0.05, jitterMs: 5);
                var channels = Enumerable.Range(0, 20).Select(i => peers.Client.CreateDataChannel("c" + i)).ToArray();
                var remotes = new DataChannel[20];
                for (int i = 0; i < 20; i++)
                {
                    Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 20000));
                    remotes[int.Parse(remote.Label.Substring(1))] = remote;
                }
                var collections = remotes.Select(Collect).ToArray();
                for (int round = 0; round < 10; round++)
                    for (int i = 0; i < 20; i++)
                        channels[i].Send(i + ":" + round);
                for (int i = 0; i < 20; i++)
                    for (int round = 0; round < 10; round++)
                        Assert.AreEqual(i + ":" + round, Take(collections[i]).Text);
                Assert.AreEqual(20, channels.Select(c => c.Id).Distinct().Count());
                Assert.IsTrue(channels.All(c => c.Id % 2 == 0));
            }
        }

        [TestMethod]
        public void UnorderedPartialChannelDelivers()
        {
            using (var peers = new Peers(seed: 4))
            {
                DataChannel channel = peers.Client.CreateDataChannel("fast", new DataChannelOptions { Ordered = false, MaxPacketLifeTime = 500 });
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                Assert.AreEqual(500, remote.MaxPacketLifeTime);
                var atServer = Collect(remote);
                for (int i = 0; i < 50; i++)
                    channel.Send("u" + i);
                for (int i = 0; i < 50; i++)
                    Take(atServer);
            }
        }

        [TestMethod]
        public void TooLargeMessageThrows()
        {
            using (var peers = new Peers())
            {
                DataChannel channel = peers.Client.CreateDataChannel("big");
                Assert.IsTrue(Wait.Until(() => channel.State == DataChannelState.Open));
                Assert.ThrowsExactly<ArgumentException>(() => channel.Send(new byte[65537]));
                peers.Client.MaxMessageSize = 0;
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                var atServer = Collect(remote);
                channel.Send(new byte[300000]);
                Assert.AreEqual(300000, Take(atServer).Data.Length);
            }
        }

        [TestMethod]
        public void AssociationClosingClosesChannels()
        {
            using (var peers = new Peers())
            {
                DataChannel channel = peers.Client.CreateDataChannel("x");
                Assert.IsTrue(peers.ReceivedAtServer.TryTake(out DataChannel remote, 10000));
                var closed = new CountdownEvent(2);
                channel.Closed += (s, e) => closed.Signal();
                remote.Closed += (s, e) => closed.Signal();
                peers.Pair.A.Abort();
                Assert.IsTrue(closed.Wait(10000));
            }
        }
    }
}
