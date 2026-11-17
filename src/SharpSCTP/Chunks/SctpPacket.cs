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
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;

namespace SharpSCTP.Chunks
{
    /// <summary>An SCTP packet: its common header (RFC 9260 3.1) and chunks.</summary>
    internal sealed class SctpPacket
    {
        public const int CommonHeaderLength = 12;

        public ushort SourcePort;
        public ushort DestinationPort;
        public uint VerificationTag;
        public bool ZeroChecksum;
        public List<Chunk> Chunks = new List<Chunk>();

        /// <summary>
        /// The packet in these bytes, or null if it is shorter than its header, has a wrong checksum, or has a chunk of malformed length.
        /// A checksum of zero passes when zero checksums are accepted (RFC 9653), unless the packet carries an INIT.
        /// </summary>
        public static SctpPacket Parse(ReadOnlySpan<byte> data, bool acceptZeroChecksum)
        {
            if (!Verify(data, acceptZeroChecksum, out bool zero))
                return null;

            var packet = new SctpPacket
            {
                SourcePort = BinaryPrimitives.ReadUInt16BigEndian(data),
                DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2)),
                VerificationTag = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(4)),
                ZeroChecksum = zero,
            };
            ReadOnlySpan<byte> rest = data.Slice(CommonHeaderLength);
            while (rest.Length >= 4)
            {
                byte type = rest[0];
                byte flags = rest[1];
                int length = BinaryPrimitives.ReadUInt16BigEndian(rest.Slice(2));
                if (length < 4 || length > rest.Length)
                    return null;
                Chunk chunk = Chunk.Parse(type, flags, rest.Slice(4, length - 4), rest.Slice(0, length));
                if (chunk == null)
                    return null;
                packet.Chunks.Add(chunk);
                rest = rest.Slice(Math.Min(Tlv.Padded(length), rest.Length));
            }
            return packet.Chunks.Count == 0 ? null : packet;
        }

        /// <summary>Whether the bytes are long enough for a packet of one chunk, and of a right checksum, or of zero where accepted.</summary>
        public static bool Verify(ReadOnlySpan<byte> data, bool acceptZeroChecksum, out bool zero)
        {
            zero = false;
            if (data.Length < CommonHeaderLength + 4)
                return false;
            uint stored = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(8));
            zero = stored == 0 && acceptZeroChecksum && data[CommonHeaderLength] != (byte)ChunkType.Init;
            return zero || stored == ComputeChecksum(data);
        }

        /// <summary>The chunks of a packet verified, as where each is: false if a chunk's length is malformed, or there is none.</summary>
        public static bool Scan(ReadOnlySpan<byte> data, List<ChunkRef> chunks)
        {
            chunks.Clear();
            int offset = CommonHeaderLength;
            while (data.Length - offset >= 4)
            {
                int length = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 2));
                if (length < 4 || length > data.Length - offset)
                    return false;
                chunks.Add(new ChunkRef(data[offset], data[offset + 1], offset, length));
                offset += Math.Min(Tlv.Padded(length), data.Length - offset);
            }
            return chunks.Count > 0;
        }

        /// <summary>The CRC32c of a packet, computed with its checksum field taken as zero.</summary>
        public static uint ComputeChecksum(ReadOnlySpan<byte> packet)
        {
            uint crc = Crc32c.Update(0xFFFFFFFF, packet.Slice(0, 8));
            crc = Crc32c.Update(crc, stackalloc byte[4]);
            crc = Crc32c.Update(crc, packet.Slice(12));
            return ~crc;
        }
    }

    /// <summary>Where a chunk is in a packet: its type, flags, offset of its header and length, of no padding.</summary>
    internal readonly struct ChunkRef
    {
        public ChunkRef(byte type, byte flags, int offset, int length)
        {
            Type = type;
            Flags = flags;
            Offset = offset;
            Length = length;
        }

        public readonly byte Type;
        public readonly byte Flags;
        public readonly int Offset;
        public readonly int Length;

        public ReadOnlySpan<byte> Value(ReadOnlySpan<byte> packet) => packet.Slice(Offset + 4, Length - 4);
        public ReadOnlySpan<byte> Raw(ReadOnlySpan<byte> packet) => packet.Slice(Offset, Length);
    }

    /// <summary>
    /// Builds a packet by writing chunks one after another, up to its maximum size, in a buffer of the shared array pool:
    /// <see cref="Detach"/> hands the buffer over, and the next <see cref="Begin"/> rents another.
    /// </summary>
    internal sealed class PacketBuilder
    {
        private readonly int _maxSize;
        private byte[] _buffer;
        private int _length;

        public PacketBuilder(int maxSize)
        {
            _maxSize = maxSize;
        }

        public PacketBuilder(int maxSize, ushort sourcePort, ushort destinationPort, uint verificationTag) : this(maxSize)
        {
            Begin(sourcePort, destinationPort, verificationTag);
        }

        public void Begin(ushort sourcePort, ushort destinationPort, uint verificationTag)
        {
            if (_buffer == null)
                _buffer = ArrayPool<byte>.Shared.Rent(_maxSize);
            BinaryPrimitives.WriteUInt16BigEndian(_buffer, sourcePort);
            BinaryPrimitives.WriteUInt16BigEndian(_buffer.AsSpan(2), destinationPort);
            BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(4), verificationTag);
            _length = SctpPacket.CommonHeaderLength;
            ChunkCount = 0;
        }

        public int Remaining => _maxSize - _length;
        public bool IsEmpty => _length == SctpPacket.CommonHeaderLength;
        public int ChunkCount { get; private set; }

        public bool TryAdd(Chunk chunk)
        {
            int padded = chunk.PaddedLength;
            if (padded > Remaining)
                return false;
            chunk.Write(_buffer.AsSpan(_length, padded));
            _length += padded;
            ChunkCount++;
            return true;
        }

        /// <summary>A copy of the finished packet, with its checksum filled in, or zero when zero checksums are in use (RFC 9653).</summary>
        public byte[] Build(bool zeroChecksum)
        {
            Finish(zeroChecksum);
            return _buffer.AsSpan(0, _length).ToArray();
        }

        /// <summary>The finished packet's pooled buffer, handed over: to be returned to the shared array pool once sent.</summary>
        public byte[] Detach(bool zeroChecksum, out int length)
        {
            Finish(zeroChecksum);
            byte[] buffer = _buffer;
            length = _length;
            _buffer = null;
            return buffer;
        }

        private void Finish(bool zeroChecksum)
        {
            Span<byte> packet = _buffer.AsSpan(0, _length);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.Slice(8), 0);
            uint checksum = zeroChecksum ? 0 : SctpPacket.ComputeChecksum(packet);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.Slice(8), checksum);
        }
    }
}
