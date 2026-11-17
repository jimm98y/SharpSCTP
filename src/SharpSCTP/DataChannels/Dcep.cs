// SharpSCTP
// Copyright (C) 2026 Lukas Volf, assisted by Claude Code
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

using System;
using System.Buffers.Binary;
using System.Text;

namespace SharpSCTP.DataChannels
{
    /// <summary>Payload protocol identifiers of WebRTC (RFC 8831 8, RFC 8832 8.1).</summary>
    public static class DataChannelPpid
    {
        public const uint Dcep = 50;
        public const uint String = 51;
        public const uint BinaryPartial = 52; // deprecated
        public const uint Binary = 53;
        public const uint StringPartial = 54; // deprecated
        public const uint StringEmpty = 56;
        public const uint BinaryEmpty = 57;
    }

    /// <summary>The Data Channel Establishment Protocol (RFC 8832): DATA_CHANNEL_OPEN and DATA_CHANNEL_ACK.</summary>
    internal sealed class DcepOpen
    {
        public const byte MessageTypeOpen = 0x03;
        public const byte MessageTypeAck = 0x02;

        // channel types (RFC 8832 5.1)
        private const byte Reliable = 0x00;
        private const byte PartialReliableRexmit = 0x01;
        private const byte PartialReliableTimed = 0x02;
        private const byte UnorderedBit = 0x80;

        public bool Ordered = true;
        public int? MaxRetransmits;
        public int? MaxPacketLifeTime;
        public ushort Priority = 256;
        public string Label = "";
        public string Protocol = "";

        public byte[] Serialize()
        {
            byte[] label = Encoding.UTF8.GetBytes(Label ?? "");
            byte[] protocol = Encoding.UTF8.GetBytes(Protocol ?? "");
            byte[] b = new byte[12 + label.Length + protocol.Length];
            b[0] = MessageTypeOpen;
            byte type = MaxRetransmits.HasValue ? PartialReliableRexmit : MaxPacketLifeTime.HasValue ? PartialReliableTimed : Reliable;
            if (!Ordered)
                type |= UnorderedBit;
            b[1] = type;
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), Priority);
            uint reliability = (uint)(MaxRetransmits ?? MaxPacketLifeTime ?? 0);
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(4), reliability);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(8), (ushort)label.Length);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(10), (ushort)protocol.Length);
            label.CopyTo(b, 12);
            protocol.CopyTo(b, 12 + label.Length);
            return b;
        }

        public static DcepOpen Parse(byte[] b)
        {
            if (b.Length < 12 || b[0] != MessageTypeOpen)
                return null;
            int labelLength = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(8));
            int protocolLength = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(10));
            if (b.Length < 12 + labelLength + protocolLength)
                return null;
            byte type = b[1];
            uint reliability = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(4));
            var open = new DcepOpen
            {
                Ordered = (type & UnorderedBit) == 0,
                Priority = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(2)),
                Label = Encoding.UTF8.GetString(b, 12, labelLength),
                Protocol = Encoding.UTF8.GetString(b, 12 + labelLength, protocolLength),
            };
            int limit = (int)Math.Min(reliability, int.MaxValue);
            switch (type & 0x7F)
            {
                case PartialReliableRexmit:
                    open.MaxRetransmits = limit;
                    break;
                case PartialReliableTimed:
                    open.MaxPacketLifeTime = limit;
                    break;
            }
            return open;
        }
    }
}
