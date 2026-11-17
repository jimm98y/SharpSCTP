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
#if NET8_0_OR_GREATER
using System.Buffers.Binary;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;
#endif

namespace SharpSCTP
{
    /// <summary>CRC32c (Castagnoli), the checksum of SCTP packets (RFC 9260 Appendix A).</summary>
    public static class Crc32c
    {
        private const uint Polynomial = 0x82F63B78; // reflected 0x1EDC6F41
        private static readonly uint[] Table = CreateTable();

        private static uint[] CreateTable()
        {
            uint[] table = new uint[256 * 8];
            for (uint i = 0; i < 256; i++)
            {
                uint crc = i;
                for (int j = 0; j < 8; j++)
                    crc = (crc & 1) != 0 ? (crc >> 1) ^ Polynomial : crc >> 1;
                table[i] = crc;
            }
            // slicing by 8
            for (int i = 0; i < 256; i++)
                for (int s = 1; s < 8; s++)
                    table[s * 256 + i] = (table[(s - 1) * 256 + i] >> 8) ^ table[table[(s - 1) * 256 + i] & 0xFF];
            return table;
        }

        /// <summary>The CRC32c of the data, of its initial value and final XOR applied.</summary>
        public static uint Compute(ReadOnlySpan<byte> data) => ~Update(0xFFFFFFFF, data);

        internal static uint Update(uint crc, ReadOnlySpan<byte> data)
        {
#if NET8_0_OR_GREATER
            if (Sse42.X64.IsSupported)
            {
                ulong c = crc;
                while (data.Length >= 8)
                {
                    c = Sse42.X64.Crc32(c, BinaryPrimitives.ReadUInt64LittleEndian(data));
                    data = data.Slice(8);
                }
                crc = (uint)c;
                foreach (byte b in data)
                    crc = Sse42.Crc32(crc, b);
                return crc;
            }
            if (Crc32.Arm64.IsSupported)
            {
                while (data.Length >= 8)
                {
                    crc = Crc32.Arm64.ComputeCrc32C(crc, BinaryPrimitives.ReadUInt64LittleEndian(data));
                    data = data.Slice(8);
                }
                foreach (byte b in data)
                    crc = Crc32.ComputeCrc32C(crc, b);
                return crc;
            }
#endif
            uint[] t = Table;
            while (data.Length >= 8)
            {
                uint one = crc ^ (uint)(data[0] | data[1] << 8 | data[2] << 16 | data[3] << 24);
                uint two = (uint)(data[4] | data[5] << 8 | data[6] << 16 | data[7] << 24);
                crc = t[7 * 256 + (one & 0xFF)] ^ t[6 * 256 + ((one >> 8) & 0xFF)] ^ t[5 * 256 + ((one >> 16) & 0xFF)] ^ t[4 * 256 + (one >> 24)]
                    ^ t[3 * 256 + (two & 0xFF)] ^ t[2 * 256 + ((two >> 8) & 0xFF)] ^ t[1 * 256 + ((two >> 16) & 0xFF)] ^ t[two >> 24];
                data = data.Slice(8);
            }
            foreach (byte b in data)
                crc = (crc >> 8) ^ t[(crc ^ b) & 0xFF];
            return crc;
        }
    }
}
