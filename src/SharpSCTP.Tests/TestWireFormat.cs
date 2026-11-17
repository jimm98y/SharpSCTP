using SharpSCTP.Chunks;
using SharpSCTP.DataChannels;
using System;
using System.Linq;
using System.Text;

namespace SharpSCTP.Tests
{
    [TestClass]
    public class TestWireFormat
    {
        [TestMethod]
        public void Crc32cOfKnownVectors()
        {
            Assert.AreEqual(0xE3069283u, Crc32c.Compute(Encoding.ASCII.GetBytes("123456789")));
            // RFC 3720 B.4
            Assert.AreEqual(0x8A9136AAu, Crc32c.Compute(new byte[32]));
            Assert.AreEqual(0x62A8AB43u, Crc32c.Compute(Enumerable.Repeat((byte)0xFF, 32).ToArray()));
            Assert.AreEqual(0x46DD794Eu, Crc32c.Compute(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()));
            Assert.AreEqual(0x113FDB5Cu, Crc32c.Compute(Enumerable.Range(0, 32).Select(i => (byte)(31 - i)).ToArray()));
        }

        [TestMethod]
        public void Crc32cOfOddLengths()
        {
            var random = new Random(7);
            byte[] data = new byte[1000];
            random.NextBytes(data);
            for (int length = 0; length < 40; length++)
            {
                // byte by byte, of the table, as reference
                uint crc = 0xFFFFFFFF;
                for (int i = 0; i < length; i++)
                {
                    crc ^= data[i];
                    for (int k = 0; k < 8; k++)
                        crc = (crc & 1) != 0 ? (crc >> 1) ^ 0x82F63B78 : crc >> 1;
                }
                Assert.AreEqual(~crc, Crc32c.Compute(data.AsSpan(0, length)), "length " + length);
            }
        }

        private static SctpPacket RoundTrip(params Chunk[] chunks)
        {
            var builder = new PacketBuilder(1200, 5000, 5001, 0x01020304);
            foreach (Chunk chunk in chunks)
                Assert.IsTrue(builder.TryAdd(chunk));
            byte[] bytes = builder.Build(false);
            SctpPacket packet = SctpPacket.Parse(bytes, false);
            Assert.IsNotNull(packet);
            Assert.AreEqual((ushort)5000, packet.SourcePort);
            Assert.AreEqual((ushort)5001, packet.DestinationPort);
            Assert.AreEqual(0x01020304u, packet.VerificationTag);
            Assert.AreEqual(chunks.Length, packet.Chunks.Count);
            return packet;
        }

        [TestMethod]
        public void InitRoundTrips()
        {
            var init = new InitChunk
            {
                InitiateTag = 0xDEADBEEF,
                AdvertisedReceiverWindowCredit = 131072,
                OutboundStreams = 1024,
                InboundStreams = 2048,
                InitialTsn = 0xFFFFFFF0,
                ForwardTsnSupported = true,
                SupportedExtensions = new[] { (byte)ChunkType.ReConfig, (byte)ChunkType.ForwardTsn },
                ZeroChecksumAcceptable = true,
                StateCookie = new byte[] { 1, 2, 3, 4, 5 },
            };
            var parsed = (InitChunk)RoundTrip(init).Chunks[0];
            Assert.AreEqual(init.InitiateTag, parsed.InitiateTag);
            Assert.AreEqual(init.AdvertisedReceiverWindowCredit, parsed.AdvertisedReceiverWindowCredit);
            Assert.AreEqual(init.OutboundStreams, parsed.OutboundStreams);
            Assert.AreEqual(init.InboundStreams, parsed.InboundStreams);
            Assert.AreEqual(init.InitialTsn, parsed.InitialTsn);
            Assert.IsTrue(parsed.ForwardTsnSupported);
            Assert.IsTrue(parsed.ZeroChecksumAcceptable);
            Assert.IsTrue(parsed.SupportsExtension(ChunkType.ReConfig));
            CollectionAssert.AreEqual(init.StateCookie, parsed.StateCookie);
        }

        [TestMethod]
        public void UnknownInitParametersAreReportedOfTheirTypeBits()
        {
            // type 0xC123: skip and report; then 0x4123: stop and report, of what follows unread
            byte[] value = new byte[16 + 8 + 8 + 4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(value, 1);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(8), 1);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(10), 1);
            Tlv.Write(value.AsSpan(16), 0xC123, new byte[] { 9, 9, 9, 9 });
            Tlv.Write(value.AsSpan(24), 0x4123, new byte[] { 8, 8, 8, 8 });
            Tlv.Write(value.AsSpan(32), ParameterType.ForwardTsnSupported, ReadOnlySpan<byte>.Empty);
            InitChunk init = InitChunk.Parse(false, value);
            Assert.AreEqual(2, init.ParametersToReport.Count);
            Assert.IsFalse(init.ForwardTsnSupported);
        }

        [TestMethod]
        public void DataAndSackRoundTrip()
        {
            var data = new DataChunk { Tsn = 7, StreamId = 3, Ssn = 9, Ppid = 51, UserData = new byte[] { 1, 2, 3 }, Beginning = true, Ending = true, Unordered = true, Immediate = true };
            var sack = new SackChunk { CumulativeTsnAck = 100, AdvertisedReceiverWindowCredit = 5000 };
            sack.GapAckBlocks.Add(new GapAckBlock(2, 4));
            sack.GapAckBlocks.Add(new GapAckBlock(7, 7));
            sack.DuplicateTsns.Add(99);
            SctpPacket packet = RoundTrip(data, sack);
            var d = (DataChunk)packet.Chunks[0];
            Assert.AreEqual(7u, d.Tsn);
            Assert.AreEqual((ushort)3, d.StreamId);
            Assert.AreEqual((ushort)9, d.Ssn);
            Assert.AreEqual(51u, d.Ppid);
            Assert.IsTrue(d.Beginning && d.Ending && d.Unordered && d.Immediate);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, d.UserData.ToArray());
            var s = (SackChunk)packet.Chunks[1];
            Assert.AreEqual(100u, s.CumulativeTsnAck);
            Assert.AreEqual(2, s.GapAckBlocks.Count);
            Assert.AreEqual((ushort)7, s.GapAckBlocks[1].Start);
            Assert.AreEqual(99u, s.DuplicateTsns[0]);
        }

        [TestMethod]
        public void ReConfigAndForwardTsnRoundTrip()
        {
            var reconfig = new ReConfigChunk();
            reconfig.Parameters.Add(new OutgoingResetRequest { RequestSequenceNumber = 1, ResponseSequenceNumber = 2, SendersLastAssignedTsn = 3, Streams = new ushort[] { 4, 6, 8 } });
            reconfig.Parameters.Add(new ReConfigResponse { ResponseSequenceNumber = 5, Result = ReConfigResult.InProgress });
            var forward = new ForwardTsnChunk { NewCumulativeTsn = 77 };
            forward.Streams.Add((1, 2));
            SctpPacket packet = RoundTrip(reconfig, forward);
            var r = (ReConfigChunk)packet.Chunks[0];
            var request = (OutgoingResetRequest)r.Parameters[0];
            CollectionAssert.AreEqual(new ushort[] { 4, 6, 8 }, request.Streams);
            Assert.AreEqual(3u, request.SendersLastAssignedTsn);
            Assert.AreEqual(ReConfigResult.InProgress, ((ReConfigResponse)r.Parameters[1]).Result);
            var f = (ForwardTsnChunk)packet.Chunks[1];
            Assert.AreEqual(77u, f.NewCumulativeTsn);
            Assert.AreEqual(((ushort)1, (ushort)2), f.Streams[0]);
        }

        [TestMethod]
        public void PacketOfWrongChecksumIsDropped()
        {
            var builder = new PacketBuilder(1200, 5000, 5000, 1);
            builder.TryAdd(new CookieAckChunk());
            byte[] bytes = builder.Build(false);
            Assert.IsNotNull(SctpPacket.Parse(bytes, false));
            bytes[13] ^= 1;
            Assert.IsNull(SctpPacket.Parse(bytes, false));
        }

        [TestMethod]
        public void ZeroChecksumIsAcceptedOnlyWhenAllowed()
        {
            var builder = new PacketBuilder(1200, 5000, 5000, 1);
            builder.TryAdd(new CookieAckChunk());
            byte[] bytes = builder.Build(true);
            Assert.IsNull(SctpPacket.Parse(bytes, false));
            Assert.IsNotNull(SctpPacket.Parse(bytes, true));
        }

        [TestMethod]
        public void DcepOpenRoundTrips()
        {
            var open = new DcepOpen { Ordered = false, MaxRetransmits = 3, Label = "chat ✓", Protocol = "json", Priority = 512 };
            DcepOpen parsed = DcepOpen.Parse(open.Serialize());
            Assert.IsFalse(parsed.Ordered);
            Assert.AreEqual(3, parsed.MaxRetransmits);
            Assert.IsNull(parsed.MaxPacketLifeTime);
            Assert.AreEqual("chat ✓", parsed.Label);
            Assert.AreEqual("json", parsed.Protocol);
            Assert.AreEqual((ushort)512, parsed.Priority);

            byte[] timed = new DcepOpen { MaxPacketLifeTime = 1500 }.Serialize();
            Assert.AreEqual((byte)0x02, timed[1]);
            Assert.AreEqual(1500, DcepOpen.Parse(timed).MaxPacketLifeTime);
        }

        [TestMethod]
        public void StateCookieIsSignedAndChecked()
        {
            using (var mac = new System.Security.Cryptography.HMACSHA256(new byte[32]))
            {
                var cookie = new StateCookie { Created = 5, LocalTag = 1, PeerTag = 2, LocalInitialTsn = 3, PeerInitialTsn = 4, PeerOutboundStreams = 10, PeerCapabilities = PeerCapabilities.ReConfig | PeerCapabilities.IData };
                byte[] bytes = cookie.Serialize(mac);
                StateCookie parsed = StateCookie.Deserialize(bytes, mac);
                Assert.AreEqual(2u, parsed.PeerTag);
                Assert.AreEqual(PeerCapabilities.ReConfig | PeerCapabilities.IData, parsed.PeerCapabilities);
                bytes[3] ^= 1;
                Assert.IsNull(StateCookie.Deserialize(bytes, mac));
            }
        }

        [TestMethod]
        public void SerialArithmeticWraps()
        {
            Assert.IsTrue(Serial.Lt(0xFFFFFFFFu, 0u));
            Assert.IsTrue(Serial.Gt(1u, 0xFFFFFFF0u));
            Assert.IsTrue(Serial.Lt((ushort)65535, (ushort)0));
            var set = new System.Collections.Generic.SortedSet<uint>(TsnComparer.Instance) { 2, 0xFFFFFFFE, 0, 0xFFFFFFFF, 1 };
            CollectionAssert.AreEqual(new uint[] { 0xFFFFFFFE, 0xFFFFFFFF, 0, 1, 2 }, set.ToArray());
        }
    }
}
