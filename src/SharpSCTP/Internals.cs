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
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;

namespace SharpSCTP
{
    /// <summary>What a peer's INIT or INIT ACK says it supports.</summary>
    [Flags]
    internal enum PeerCapabilities : byte
    {
        None = 0,
        ForwardTsn = 1,
        ReConfig = 2,
        ZeroChecksum = 4,
        IData = 8,
        IForwardTsn = 16,
    }

    internal static class Capabilities
    {
        public static PeerCapabilities Of(Chunks.InitChunk init)
        {
            PeerCapabilities c = PeerCapabilities.None;
            if (init.ForwardTsnSupported || init.SupportsExtension(Chunks.ChunkType.ForwardTsn))
                c |= PeerCapabilities.ForwardTsn;
            if (init.SupportsExtension(Chunks.ChunkType.ReConfig))
                c |= PeerCapabilities.ReConfig;
            if (init.ZeroChecksumAcceptable)
                c |= PeerCapabilities.ZeroChecksum;
            if (init.SupportsExtension(Chunks.ChunkType.IData))
                c |= PeerCapabilities.IData;
            if (init.SupportsExtension(Chunks.ChunkType.IForwardTsn))
                c |= PeerCapabilities.IForwardTsn;
            return c;
        }
    }

    internal struct TsnRange
    {
        public uint Start;
        public uint End;

        public TsnRange(uint start, uint end)
        {
            Start = start;
            End = end;
        }
    }

    /// <summary>
    /// The TSNs received above the cumulative TSN, as ranges: sorted, apart and not adjacent, as a SACK's gap ack blocks
    /// are. A list of structs, of no allocation once its capacity is reached.
    /// </summary>
    internal sealed class TsnRanges
    {
        private readonly List<TsnRange> _ranges = new List<TsnRange>(16);

        public int Count => _ranges.Count;
        public TsnRange this[int index] => _ranges[index];
        public uint Highest => _ranges[_ranges.Count - 1].End;

        public void Clear() => _ranges.Clear();

        public bool Contains(uint tsn)
        {
            for (int i = _ranges.Count - 1; i >= 0; i--)
            {
                TsnRange range = _ranges[i];
                if (Serial.Ge(tsn, range.Start))
                    return Serial.Le(tsn, range.End);
            }
            return false;
        }

        public void Add(uint tsn)
        {
            // most TSNs come in order: from the end
            int i = _ranges.Count - 1;
            while (i >= 0 && Serial.Gt(_ranges[i].Start, tsn))
                i--;
            if (i >= 0 && Serial.Le(tsn, _ranges[i].End))
                return;
            bool joinsLeft = i >= 0 && _ranges[i].End + 1 == tsn;
            bool joinsRight = i + 1 < _ranges.Count && _ranges[i + 1].Start == tsn + 1;
            if (joinsLeft && joinsRight)
            {
                _ranges[i] = new TsnRange(_ranges[i].Start, _ranges[i + 1].End);
                _ranges.RemoveAt(i + 1);
            }
            else if (joinsLeft)
                _ranges[i] = new TsnRange(_ranges[i].Start, tsn);
            else if (joinsRight)
                _ranges[i + 1] = new TsnRange(tsn, _ranges[i + 1].End);
            else
                _ranges.Insert(i + 1, new TsnRange(tsn, tsn));
        }

        /// <summary>The cumulative TSN, past the ranges it now reaches; those at or below it dropped.</summary>
        public uint Advance(uint cumulative)
        {
            while (_ranges.Count > 0)
            {
                TsnRange first = _ranges[0];
                if (Serial.Le(first.End, cumulative))
                {
                    _ranges.RemoveAt(0);
                    continue;
                }
                if (Serial.Le(first.Start, cumulative + 1))
                {
                    cumulative = first.End;
                    _ranges.RemoveAt(0);
                    continue;
                }
                break;
            }
            return cumulative;
        }
    }

    internal static class Clock
    {
        private static readonly double MillisecondsPerTick = 1000.0 / Stopwatch.Frequency;

        /// <summary>Monotonic milliseconds.</summary>
        public static long Now => (long)(Stopwatch.GetTimestamp() * MillisecondsPerTick);
    }

    internal static class SecureRandom
    {
        private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

        public static uint UInt32()
        {
            byte[] b = new byte[4];
            lock (Rng)
                Rng.GetBytes(b);
            return BinaryPrimitives.ReadUInt32BigEndian(b);
        }

        public static uint NonZeroUInt32()
        {
            uint value;
            while ((value = UInt32()) == 0) { }
            return value;
        }

        public static byte[] Bytes(int count)
        {
            byte[] b = new byte[count];
            lock (Rng)
                Rng.GetBytes(b);
            return b;
        }
    }

    /// <summary>
    /// A one-shot timer of the association. A fire is only honored if the timer is still running and due:
    /// a callback of a timer stopped or restarted meanwhile does nothing. Started, stopped and consumed under the association's lock.
    /// </summary>
    internal sealed class SctpTimer : IDisposable
    {
        private readonly Timer _timer;
        private long _due;
        // when the Timer is set to fire, of Clock.Now; long.MaxValue of none set. Of the association's lock, as the rest.
        private long _armedFor = long.MaxValue;
        private bool _disposed;

        public SctpTimer(Action<SctpTimer> callback)
        {
            _timer = new Timer(_ => callback(this), null, Timeout.Infinite, Timeout.Infinite);
        }

        public bool IsRunning { get; private set; }

        /// <summary>Times this timer has fired since it was last reset by <see cref="Reset"/>, for its backoff.</summary>
        public int Fired { get; set; }

        /// <remarks>
        /// The Timer is set again only of a time sooner than it is set for: of later, it fires as it is set, and
        /// <see cref="TryConsume"/> sets it again for the rest. T3-rtx is started again of every SACK of new data, and the
        /// SACK timer stopped of every SACK sent: of a Timer.Change of each, the timer queue set its own timer again of
        /// each, of a data channel of 1000 associations most of the CPU of the timers.
        /// </remarks>
        public void Start(long milliseconds)
        {
            if (_disposed)
                return;
            milliseconds = Math.Max(1, milliseconds);
            IsRunning = true;
            long now = Clock.Now;
            _due = now + milliseconds;
            if (_armedFor > _due)
                Arm(now, milliseconds);
        }

        public void StartIfStopped(long milliseconds)
        {
            if (!IsRunning)
                Start(milliseconds);
        }

        /// <summary>Stopped: the Timer left as it is set, its fire then doing nothing (<see cref="TryConsume"/>).</summary>
        public void Stop()
        {
            IsRunning = false;
        }

        public void Reset()
        {
            Stop();
            Fired = 0;
        }

        /// <summary>
        /// Of the Timer's fire: whether the timer is due, and then it stops. Of a timer fired early - started again later
        /// meanwhile - set again for the rest; of one stopped, nothing.
        /// </summary>
        public bool TryConsume()
        {
            _armedFor = long.MaxValue;
            if (!IsRunning || _disposed)
                return false;
            long now = Clock.Now;
            long remaining = _due - now;
            if (remaining > 1)
            {
                Arm(now, remaining);
                return false;
            }
            IsRunning = false;
            Fired++;
            return true;
        }

        private void Arm(long now, long milliseconds)
        {
            _armedFor = now + milliseconds;
            _timer.Change(milliseconds, Timeout.Infinite);
        }

        public void Dispose()
        {
            _disposed = true;
            IsRunning = false;
            _timer.Dispose();
        }
    }

    /// <summary>
    /// The State Cookie (RFC 9260 5.1.3): what the association needs of the INIT it answered, so that it keeps no state
    /// until the COOKIE ECHO, signed by an HMAC of a secret of the association's own.
    /// </summary>
    internal sealed class StateCookie
    {
        private const int Length = 8 + 4 * 7 + 2 * 2 + 1;
        private const int MacLength = 32;

        public long Created;
        public uint LocalTag;
        public uint PeerTag;
        public uint LocalInitialTsn;
        public uint PeerInitialTsn;
        public uint PeerReceiverWindow;
        public uint LocalTieTag;
        public uint PeerTieTag;
        public ushort PeerOutboundStreams;
        public ushort PeerInboundStreams;
        public PeerCapabilities PeerCapabilities;

        public byte[] Serialize(HMAC hmac)
        {
            byte[] b = new byte[Length + MacLength];
            Span<byte> s = b;
            BinaryPrimitives.WriteInt64BigEndian(s, Created);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(8), LocalTag);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(12), PeerTag);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(16), LocalInitialTsn);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(20), PeerInitialTsn);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(24), PeerReceiverWindow);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(28), LocalTieTag);
            BinaryPrimitives.WriteUInt32BigEndian(s.Slice(32), PeerTieTag);
            BinaryPrimitives.WriteUInt16BigEndian(s.Slice(36), PeerOutboundStreams);
            BinaryPrimitives.WriteUInt16BigEndian(s.Slice(38), PeerInboundStreams);
            s[40] = (byte)PeerCapabilities;
            byte[] mac = hmac.ComputeHash(b, 0, Length);
            Buffer.BlockCopy(mac, 0, b, Length, MacLength);
            return b;
        }

        /// <summary>The cookie, or null if it is not one of this association's: of a wrong length or signature.</summary>
        public static StateCookie Deserialize(byte[] b, HMAC hmac)
        {
            if (b == null || b.Length != Length + MacLength)
                return null;
            byte[] mac = hmac.ComputeHash(b, 0, Length);
            int difference = 0;
            for (int i = 0; i < MacLength; i++)
                difference |= mac[i] ^ b[Length + i];
            if (difference != 0)
                return null;
            ReadOnlySpan<byte> s = b;
            return new StateCookie
            {
                Created = BinaryPrimitives.ReadInt64BigEndian(s),
                LocalTag = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(8)),
                PeerTag = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(12)),
                LocalInitialTsn = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(16)),
                PeerInitialTsn = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(20)),
                PeerReceiverWindow = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(24)),
                LocalTieTag = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(28)),
                PeerTieTag = BinaryPrimitives.ReadUInt32BigEndian(s.Slice(32)),
                PeerOutboundStreams = BinaryPrimitives.ReadUInt16BigEndian(s.Slice(36)),
                PeerInboundStreams = BinaryPrimitives.ReadUInt16BigEndian(s.Slice(38)),
                PeerCapabilities = (PeerCapabilities)s[40],
            };
        }
    }
}
