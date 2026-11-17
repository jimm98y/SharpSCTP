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

using System.Collections.Generic;

namespace SharpSCTP
{
    /// <summary>Serial number arithmetic (RFC 1982) of TSNs (32 bits) and SSNs (16 bits).</summary>
    internal static class Serial
    {
        public static bool Lt(uint a, uint b) => (int)(a - b) < 0;
        public static bool Le(uint a, uint b) => (int)(a - b) <= 0;
        public static bool Gt(uint a, uint b) => (int)(a - b) > 0;
        public static bool Ge(uint a, uint b) => (int)(a - b) >= 0;
        public static uint Max(uint a, uint b) => Gt(a, b) ? a : b;

        public static bool Lt(ushort a, ushort b) => (short)(a - b) < 0;
        public static bool Le(ushort a, ushort b) => (short)(a - b) <= 0;
        public static bool Gt(ushort a, ushort b) => (short)(a - b) > 0;
    }

    /// <summary>Orders TSNs of serial arithmetic: a total order of TSNs that lie in half the number space of one another.</summary>
    internal sealed class TsnComparer : IComparer<uint>
    {
        public static readonly TsnComparer Instance = new TsnComparer();
        public int Compare(uint x, uint y) => (int)(x - y);
    }
}
