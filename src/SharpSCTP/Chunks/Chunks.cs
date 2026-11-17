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

namespace SharpSCTP.Chunks
{
    internal enum ChunkType : byte
    {
        Data = 0,
        Init = 1,
        InitAck = 2,
        Sack = 3,
        Heartbeat = 4,
        HeartbeatAck = 5,
        Abort = 6,
        Shutdown = 7,
        ShutdownAck = 8,
        Error = 9,
        CookieEcho = 10,
        CookieAck = 11,
        ShutdownComplete = 14,
        IData = 64,
        ReConfig = 130,
        ForwardTsn = 192,
        IForwardTsn = 194,
    }

    internal static class ParameterType
    {
        public const ushort HeartbeatInfo = 1;
        public const ushort IPv4Address = 5;
        public const ushort IPv6Address = 6;
        public const ushort StateCookie = 7;
        public const ushort UnrecognizedParameter = 8;
        public const ushort CookiePreservative = 9;
        public const ushort HostNameAddress = 11;
        public const ushort SupportedAddressTypes = 12;
        public const ushort OutgoingSsnResetRequest = 13;
        public const ushort IncomingSsnResetRequest = 14;
        public const ushort SsnTsnResetRequest = 15;
        public const ushort ReConfigResponse = 16;
        public const ushort AddOutgoingStreamsRequest = 17;
        public const ushort AddIncomingStreamsRequest = 18;
        public const ushort EcnCapable = 0x8000;
        public const ushort ZeroChecksumAcceptable = 0x8001;
        public const ushort Random = 0x8002;
        public const ushort ChunkList = 0x8003;
        public const ushort RequestedHmacAlgorithm = 0x8004;
        public const ushort Padding = 0x8005;
        public const ushort SupportedExtensions = 0x8008;
        public const ushort ForwardTsnSupported = 0xC000;
        public const ushort AdaptationLayerIndication = 0xC006;
    }

    /// <summary>Error cause codes (RFC 9260 3.3.10).</summary>
    internal static class ErrorCauseCode
    {
        public const ushort InvalidStreamIdentifier = 1;
        public const ushort MissingMandatoryParameter = 2;
        public const ushort StaleCookie = 3;
        public const ushort OutOfResource = 4;
        public const ushort UnresolvableAddress = 5;
        public const ushort UnrecognizedChunkType = 6;
        public const ushort InvalidMandatoryParameter = 7;
        public const ushort UnrecognizedParameters = 8;
        public const ushort NoUserData = 9;
        public const ushort CookieReceivedWhileShuttingDown = 10;
        public const ushort RestartWithNewAddresses = 11;
        public const ushort UserInitiatedAbort = 12;
        public const ushort ProtocolViolation = 13;

        public static string Describe(ushort code)
        {
            switch (code)
            {
                case InvalidStreamIdentifier: return "Invalid Stream Identifier";
                case MissingMandatoryParameter: return "Missing Mandatory Parameter";
                case StaleCookie: return "Stale Cookie Error";
                case OutOfResource: return "Out of Resource";
                case UnresolvableAddress: return "Unresolvable Address";
                case UnrecognizedChunkType: return "Unrecognized Chunk Type";
                case InvalidMandatoryParameter: return "Invalid Mandatory Parameter";
                case UnrecognizedParameters: return "Unrecognized Parameters";
                case NoUserData: return "No User Data";
                case CookieReceivedWhileShuttingDown: return "Cookie Received While Shutting Down";
                case RestartWithNewAddresses: return "Restart of an Association with New Addresses";
                case UserInitiatedAbort: return "User-Initiated Abort";
                case ProtocolViolation: return "Protocol Violation";
                default: return "Error cause " + code;
            }
        }
    }

    internal sealed class ErrorCause
    {
        public ushort Code;
        public byte[] Info;

        public ErrorCause(ushort code, byte[] info = null)
        {
            Code = code;
            Info = info ?? Array.Empty<byte>();
        }

        public static ErrorCause Text(ushort code, string text) =>
            new ErrorCause(code, string.IsNullOrEmpty(text) ? null : System.Text.Encoding.UTF8.GetBytes(text));

        public override string ToString()
        {
            string description = ErrorCauseCode.Describe(Code);
            if ((Code == ErrorCauseCode.UserInitiatedAbort || Code == ErrorCauseCode.ProtocolViolation) && Info.Length > 0)
                return description + ": " + System.Text.Encoding.UTF8.GetString(Info);
            return description;
        }
    }

    /// <summary>Type-length-value helpers of parameters and error causes: both a 16-bit type, a 16-bit length of the header, and padding to 4 bytes.</summary>
    internal static class Tlv
    {
        public static int Padded(int length) => (length + 3) & ~3;

        public static int Write(Span<byte> destination, ushort type, ReadOnlySpan<byte> value)
        {
            int length = 4 + value.Length;
            BinaryPrimitives.WriteUInt16BigEndian(destination, type);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2), (ushort)length);
            value.CopyTo(destination.Slice(4));
            int padded = Padded(length);
            destination.Slice(length, padded - length).Clear();
            return padded;
        }

        /// <summary>The parameters of a span, each its type, its value and the whole of it; false if one's length is malformed.</summary>
        public static bool TryRead(ReadOnlySpan<byte> data, List<(ushort Type, byte[] Value, byte[] Raw)> parameters)
        {
            while (data.Length >= 4)
            {
                ushort type = BinaryPrimitives.ReadUInt16BigEndian(data);
                int length = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2));
                if (length < 4 || length > data.Length)
                    return false;
                parameters.Add((type, data.Slice(4, length - 4).ToArray(), data.Slice(0, length).ToArray()));
                data = data.Slice(Math.Min(Padded(length), data.Length));
            }
            return true;
        }

        public static List<ErrorCause> ReadCauses(ReadOnlySpan<byte> data)
        {
            var parameters = new List<(ushort Type, byte[] Value, byte[] Raw)>();
            TryRead(data, parameters);
            var causes = new List<ErrorCause>(parameters.Count);
            foreach (var p in parameters)
                causes.Add(new ErrorCause(p.Type, p.Value));
            return causes;
        }

        public static int CausesLength(List<ErrorCause> causes)
        {
            int length = 0;
            foreach (ErrorCause cause in causes)
                length += Padded(4 + cause.Info.Length);
            return length;
        }

        public static void WriteCauses(Span<byte> destination, List<ErrorCause> causes)
        {
            int offset = 0;
            foreach (ErrorCause cause in causes)
                offset += Write(destination.Slice(offset), cause.Code, cause.Info);
        }
    }

    internal abstract class Chunk
    {
        public abstract byte TypeValue { get; }
        public virtual byte Flags => 0;
        /// <summary>The length of the value, of no padding.</summary>
        public abstract int ValueLength { get; }
        public abstract void WriteValue(Span<byte> destination);

        public int Length => 4 + ValueLength;
        public int PaddedLength => Tlv.Padded(Length);
        public ChunkType Type => (ChunkType)TypeValue;

        public void Write(Span<byte> destination)
        {
            destination[0] = TypeValue;
            destination[1] = Flags;
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2), (ushort)Length);
            WriteValue(destination.Slice(4, ValueLength));
            int padded = PaddedLength;
            destination.Slice(Length, padded - Length).Clear();
        }

        /// <summary>The chunk of a type, its flags and value; null if malformed.</summary>
        public static Chunk Parse(byte type, byte flags, ReadOnlySpan<byte> value, ReadOnlySpan<byte> raw)
        {
            switch ((ChunkType)type)
            {
                case ChunkType.Data: return DataChunk.Parse(flags, value, false);
                case ChunkType.IData: return DataChunk.Parse(flags, value, true);
                case ChunkType.Init: return InitChunk.Parse(false, value);
                case ChunkType.InitAck: return InitChunk.Parse(true, value);
                case ChunkType.Sack: return SackChunk.Parse(value);
                case ChunkType.Heartbeat: return new HeartbeatChunk(false, value.ToArray());
                case ChunkType.HeartbeatAck: return new HeartbeatChunk(true, value.ToArray());
                case ChunkType.Abort: return new AbortChunk((flags & 1) != 0, Tlv.ReadCauses(value));
                case ChunkType.Shutdown: return value.Length < 4 ? null : new ShutdownChunk(BinaryPrimitives.ReadUInt32BigEndian(value));
                case ChunkType.ShutdownAck: return new ShutdownAckChunk();
                case ChunkType.Error: return new ErrorChunk(Tlv.ReadCauses(value));
                case ChunkType.CookieEcho: return new CookieEchoChunk(value.ToArray());
                case ChunkType.CookieAck: return new CookieAckChunk();
                case ChunkType.ShutdownComplete: return new ShutdownCompleteChunk((flags & 1) != 0);
                case ChunkType.ForwardTsn: return ForwardTsnChunk.Parse(value);
                case ChunkType.IForwardTsn: return IForwardTsnChunk.Parse(value);
                case ChunkType.ReConfig: return ReConfigChunk.Parse(value);
                default: return new UnknownChunk(type, flags, value.ToArray(), raw.ToArray());
            }
        }
    }

    /// <summary>
    /// DATA (RFC 9260 3.3.1), or I-DATA (RFC 8260 2.1) when <see cref="IsIData"/>: a message, or a fragment of one.
    /// DATA numbers a stream's ordered messages by SSN and needs a message's fragments in consecutive TSNs; I-DATA numbers
    /// every message of a stream by a 32-bit MID, ordered and unordered apart, and its fragments by FSN, so that fragments of
    /// messages of different streams may interleave.
    /// </summary>
    internal sealed class DataChunk : Chunk
    {
        /// <summary>The bytes of a chunk before its user data: 4 of header, then 12 of DATA or 16 of I-DATA.</summary>
        public static int HeaderLength(bool idata) => idata ? 20 : 16;

        public bool IsIData;
        public uint Tsn;
        public ushort StreamId;
        public ushort Ssn;  // of DATA
        public uint Mid;    // of I-DATA
        public uint Fsn;    // of I-DATA: 0 of the first fragment, whose field holds the PPID instead
        public uint Ppid;   // of I-DATA, only of the first fragment
        public ReadOnlyMemory<byte> UserData;
        /// <summary>Of a chunk received and held for reassembly: the pooled buffer its user data is in.</summary>
        public byte[] Owned;
        public bool Unordered;
        public bool Beginning;
        public bool Ending;
        public bool Immediate;

        public override byte TypeValue => (byte)(IsIData ? ChunkType.IData : ChunkType.Data);
        public override byte Flags => (byte)((Ending ? 1 : 0) | (Beginning ? 2 : 0) | (Unordered ? 4 : 0) | (Immediate ? 8 : 0));
        public override int ValueLength => HeaderLength(IsIData) - 4 + UserData.Length;

        /// <summary>The position of the fragment in its message: of DATA its TSN, of I-DATA its FSN.</summary>
        public uint FragmentKey => IsIData ? Fsn : Tsn;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, Tsn);
            BinaryPrimitives.WriteUInt16BigEndian(d.Slice(4), StreamId);
            if (IsIData)
            {
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(6), 0);
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(8), Mid);
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(12), Beginning ? Ppid : Fsn);
                UserData.Span.CopyTo(d.Slice(16));
            }
            else
            {
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(6), Ssn);
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(8), Ppid);
                UserData.Span.CopyTo(d.Slice(12));
            }
        }

        public static DataChunk Parse(byte flags, ReadOnlySpan<byte> v, bool idata)
        {
            int header = HeaderLength(idata) - 4;
            if (v.Length < header)
                return null;
            var chunk = new DataChunk
            {
                IsIData = idata,
                Tsn = BinaryPrimitives.ReadUInt32BigEndian(v),
                StreamId = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(4)),
                UserData = v.Slice(header).ToArray(),
                Ending = (flags & 1) != 0,
                Beginning = (flags & 2) != 0,
                Unordered = (flags & 4) != 0,
                Immediate = (flags & 8) != 0,
            };
            if (idata)
            {
                chunk.Mid = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(8));
                uint field = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(12));
                if (chunk.Beginning)
                    chunk.Ppid = field;
                else
                    chunk.Fsn = field;
            }
            else
            {
                chunk.Ssn = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(6));
                chunk.Ppid = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(8));
            }
            return chunk;
        }
    }

    /// <summary>INIT and INIT ACK, of the same fields; the parameters of WebRTC's use read, the others reported or skipped of their type.</summary>
    internal sealed class InitChunk : Chunk
    {
        public bool IsAck;
        public uint InitiateTag;
        public uint AdvertisedReceiverWindowCredit;
        public ushort OutboundStreams;
        public ushort InboundStreams;
        public uint InitialTsn;

        public byte[] StateCookie;
        public bool ForwardTsnSupported;
        public byte[] SupportedExtensions = Array.Empty<byte>();
        public bool ZeroChecksumAcceptable;
        /// <summary>Of an INIT ACK sent: the parameters of the INIT not recognized, to be reported.</summary>
        public List<byte[]> UnrecognizedParameters = new List<byte[]>();
        /// <summary>Of a chunk parsed: the parameters of types that ask to be reported if not recognized.</summary>
        public List<byte[]> ParametersToReport = new List<byte[]>();

        public const uint ZeroChecksumEdmidDtls = 1;

        public override byte TypeValue => (byte)(IsAck ? ChunkType.InitAck : ChunkType.Init);

        public bool SupportsExtension(ChunkType type) => Array.IndexOf(SupportedExtensions, (byte)type) >= 0;

        public override int ValueLength
        {
            get
            {
                int length = 16;
                if (StateCookie != null)
                    length += Tlv.Padded(4 + StateCookie.Length);
                if (ForwardTsnSupported)
                    length += 4;
                if (SupportedExtensions.Length > 0)
                    length += Tlv.Padded(4 + SupportedExtensions.Length);
                if (ZeroChecksumAcceptable)
                    length += 8;
                foreach (byte[] p in UnrecognizedParameters)
                    length += Tlv.Padded(4 + p.Length);
                // each parameter padded, the last too: the chunk then of no padding of its own
                return length;
            }
        }

        public override void WriteValue(Span<byte> d)
        {
            Span<byte> b = d;
            BinaryPrimitives.WriteUInt32BigEndian(b, InitiateTag);
            BinaryPrimitives.WriteUInt32BigEndian(b.Slice(4), AdvertisedReceiverWindowCredit);
            BinaryPrimitives.WriteUInt16BigEndian(b.Slice(8), OutboundStreams);
            BinaryPrimitives.WriteUInt16BigEndian(b.Slice(10), InboundStreams);
            BinaryPrimitives.WriteUInt32BigEndian(b.Slice(12), InitialTsn);
            int offset = 16;
            if (StateCookie != null)
                offset += Tlv.Write(b.Slice(offset), ParameterType.StateCookie, StateCookie);
            if (ForwardTsnSupported)
                offset += Tlv.Write(b.Slice(offset), ParameterType.ForwardTsnSupported, ReadOnlySpan<byte>.Empty);
            if (SupportedExtensions.Length > 0)
                offset += Tlv.Write(b.Slice(offset), ParameterType.SupportedExtensions, SupportedExtensions);
            if (ZeroChecksumAcceptable)
            {
                Span<byte> edmid = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(edmid, ZeroChecksumEdmidDtls);
                offset += Tlv.Write(b.Slice(offset), ParameterType.ZeroChecksumAcceptable, edmid);
            }
            foreach (byte[] p in UnrecognizedParameters)
                offset += Tlv.Write(b.Slice(offset), ParameterType.UnrecognizedParameter, p);
        }

        public static InitChunk Parse(bool isAck, ReadOnlySpan<byte> v)
        {
            if (v.Length < 16)
                return null;
            var chunk = new InitChunk
            {
                IsAck = isAck,
                InitiateTag = BinaryPrimitives.ReadUInt32BigEndian(v),
                AdvertisedReceiverWindowCredit = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(4)),
                OutboundStreams = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(8)),
                InboundStreams = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(10)),
                InitialTsn = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(12)),
            };
            var parameters = new List<(ushort Type, byte[] Value, byte[] Raw)>();
            if (!Tlv.TryRead(v.Slice(16), parameters))
                return null;
            foreach (var p in parameters)
            {
                switch (p.Type)
                {
                    case ParameterType.StateCookie:
                        chunk.StateCookie = p.Value;
                        break;
                    case ParameterType.ForwardTsnSupported:
                        chunk.ForwardTsnSupported = true;
                        break;
                    case ParameterType.SupportedExtensions:
                        chunk.SupportedExtensions = p.Value;
                        break;
                    case ParameterType.ZeroChecksumAcceptable:
                        chunk.ZeroChecksumAcceptable = p.Value.Length >= 4 && BinaryPrimitives.ReadUInt32BigEndian(p.Value) == ZeroChecksumEdmidDtls;
                        break;
                    case ParameterType.IPv4Address:
                    case ParameterType.IPv6Address:
                    case ParameterType.CookiePreservative:
                    case ParameterType.HostNameAddress:
                    case ParameterType.SupportedAddressTypes:
                    case ParameterType.EcnCapable:
                    case ParameterType.Random:
                    case ParameterType.ChunkList:
                    case ParameterType.RequestedHmacAlgorithm:
                    case ParameterType.Padding:
                    case ParameterType.AdaptationLayerIndication:
                    case ParameterType.UnrecognizedParameter:
                        // known, and of no use to an association over one transport of no AUTH, ECN or addresses
                        break;
                    default:
                        // RFC 9260 3.2.1: the upper two bits of the type say what to do of a parameter unrecognized
                        int action = p.Type >> 14;
                        if (action == 1 || action == 3)
                            chunk.ParametersToReport.Add(p.Raw);
                        if (action == 0 || action == 1)
                            return chunk;
                        break;
                }
            }
            return chunk;
        }
    }

    internal struct GapAckBlock
    {
        public ushort Start;
        public ushort End;

        public GapAckBlock(ushort start, ushort end)
        {
            Start = start;
            End = end;
        }
    }

    internal sealed class SackChunk : Chunk
    {
        public uint CumulativeTsnAck;
        public uint AdvertisedReceiverWindowCredit;
        public List<GapAckBlock> GapAckBlocks = new List<GapAckBlock>();
        public List<uint> DuplicateTsns = new List<uint>();

        public override byte TypeValue => (byte)ChunkType.Sack;
        public override int ValueLength => 12 + GapAckBlocks.Count * 4 + DuplicateTsns.Count * 4;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, CumulativeTsnAck);
            BinaryPrimitives.WriteUInt32BigEndian(d.Slice(4), AdvertisedReceiverWindowCredit);
            BinaryPrimitives.WriteUInt16BigEndian(d.Slice(8), (ushort)GapAckBlocks.Count);
            BinaryPrimitives.WriteUInt16BigEndian(d.Slice(10), (ushort)DuplicateTsns.Count);
            int offset = 12;
            foreach (GapAckBlock block in GapAckBlocks)
            {
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset), block.Start);
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset + 2), block.End);
                offset += 4;
            }
            foreach (uint tsn in DuplicateTsns)
            {
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(offset), tsn);
                offset += 4;
            }
        }

        public static SackChunk Parse(ReadOnlySpan<byte> v)
        {
            var chunk = new SackChunk();
            return ParseInto(v, chunk) ? chunk : null;
        }

        /// <summary>Parses into a chunk reused, of its lists cleared first; false if malformed.</summary>
        public static bool ParseInto(ReadOnlySpan<byte> v, SackChunk chunk)
        {
            chunk.GapAckBlocks.Clear();
            chunk.DuplicateTsns.Clear();
            if (v.Length < 12)
                return false;
            int gaps = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(8));
            int dups = BinaryPrimitives.ReadUInt16BigEndian(v.Slice(10));
            if (v.Length < 12 + gaps * 4 + dups * 4)
                return false;
            chunk.CumulativeTsnAck = BinaryPrimitives.ReadUInt32BigEndian(v);
            chunk.AdvertisedReceiverWindowCredit = BinaryPrimitives.ReadUInt32BigEndian(v.Slice(4));
            int offset = 12;
            for (int i = 0; i < gaps; i++, offset += 4)
                chunk.GapAckBlocks.Add(new GapAckBlock(BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset)), BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset + 2))));
            for (int i = 0; i < dups; i++, offset += 4)
                chunk.DuplicateTsns.Add(BinaryPrimitives.ReadUInt32BigEndian(v.Slice(offset)));
            return true;
        }
    }

    /// <summary>HEARTBEAT and HEARTBEAT ACK: the value is the Heartbeat Info parameter, echoed as it came.</summary>
    internal sealed class HeartbeatChunk : Chunk
    {
        public bool IsAck;
        public byte[] Value;

        public HeartbeatChunk(bool isAck, byte[] value)
        {
            IsAck = isAck;
            Value = value;
        }

        public static HeartbeatChunk Create(ReadOnlySpan<byte> info)
        {
            byte[] value = new byte[Tlv.Padded(4 + info.Length)];
            Tlv.Write(value, ParameterType.HeartbeatInfo, info);
            Array.Resize(ref value, 4 + info.Length);
            return new HeartbeatChunk(false, value);
        }

        /// <summary>The info of the Heartbeat Info parameter, or null.</summary>
        public byte[] Info
        {
            get
            {
                if (Value.Length < 4 || BinaryPrimitives.ReadUInt16BigEndian(Value) != ParameterType.HeartbeatInfo)
                    return null;
                int length = BinaryPrimitives.ReadUInt16BigEndian(Value.AsSpan(2));
                if (length < 4 || length > Value.Length)
                    return null;
                return Value.AsSpan(4, length - 4).ToArray();
            }
        }

        public override byte TypeValue => (byte)(IsAck ? ChunkType.HeartbeatAck : ChunkType.Heartbeat);
        public override int ValueLength => Value.Length;
        public override void WriteValue(Span<byte> d) => Value.CopyTo(d);
    }

    internal sealed class AbortChunk : Chunk
    {
        public bool TagReflected;
        public List<ErrorCause> Causes;

        public AbortChunk(bool tagReflected, List<ErrorCause> causes)
        {
            TagReflected = tagReflected;
            Causes = causes ?? new List<ErrorCause>();
        }

        public override byte TypeValue => (byte)ChunkType.Abort;
        public override byte Flags => (byte)(TagReflected ? 1 : 0);
        public override int ValueLength => Tlv.CausesLength(Causes);
        public override void WriteValue(Span<byte> d) => Tlv.WriteCauses(d, Causes);
    }

    internal sealed class ErrorChunk : Chunk
    {
        public List<ErrorCause> Causes;

        public ErrorChunk(List<ErrorCause> causes)
        {
            Causes = causes;
        }

        public override byte TypeValue => (byte)ChunkType.Error;
        public override int ValueLength => Tlv.CausesLength(Causes);
        public override void WriteValue(Span<byte> d) => Tlv.WriteCauses(d, Causes);
    }

    internal sealed class ShutdownChunk : Chunk
    {
        public uint CumulativeTsnAck;

        public ShutdownChunk(uint cumulativeTsnAck)
        {
            CumulativeTsnAck = cumulativeTsnAck;
        }

        public override byte TypeValue => (byte)ChunkType.Shutdown;
        public override int ValueLength => 4;
        public override void WriteValue(Span<byte> d) => BinaryPrimitives.WriteUInt32BigEndian(d, CumulativeTsnAck);
    }

    internal sealed class ShutdownAckChunk : Chunk
    {
        public override byte TypeValue => (byte)ChunkType.ShutdownAck;
        public override int ValueLength => 0;
        public override void WriteValue(Span<byte> d) { }
    }

    internal sealed class ShutdownCompleteChunk : Chunk
    {
        public bool TagReflected;

        public ShutdownCompleteChunk(bool tagReflected)
        {
            TagReflected = tagReflected;
        }

        public override byte TypeValue => (byte)ChunkType.ShutdownComplete;
        public override byte Flags => (byte)(TagReflected ? 1 : 0);
        public override int ValueLength => 0;
        public override void WriteValue(Span<byte> d) { }
    }

    internal sealed class CookieEchoChunk : Chunk
    {
        public byte[] Cookie;

        public CookieEchoChunk(byte[] cookie)
        {
            Cookie = cookie;
        }

        public override byte TypeValue => (byte)ChunkType.CookieEcho;
        public override int ValueLength => Cookie.Length;
        public override void WriteValue(Span<byte> d) => Cookie.CopyTo(d);
    }

    internal sealed class CookieAckChunk : Chunk
    {
        public override byte TypeValue => (byte)ChunkType.CookieAck;
        public override int ValueLength => 0;
        public override void WriteValue(Span<byte> d) { }
    }

    /// <summary>FORWARD TSN (RFC 3758 3.2).</summary>
    internal sealed class ForwardTsnChunk : Chunk
    {
        public uint NewCumulativeTsn;
        public List<(ushort StreamId, ushort Ssn)> Streams = new List<(ushort, ushort)>();

        public override byte TypeValue => (byte)ChunkType.ForwardTsn;
        public override int ValueLength => 4 + Streams.Count * 4;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, NewCumulativeTsn);
            int offset = 4;
            foreach (var s in Streams)
            {
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset), s.StreamId);
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset + 2), s.Ssn);
                offset += 4;
            }
        }

        public static ForwardTsnChunk Parse(ReadOnlySpan<byte> v)
        {
            var chunk = new ForwardTsnChunk();
            return ParseInto(v, chunk) ? chunk : null;
        }

        public static bool ParseInto(ReadOnlySpan<byte> v, ForwardTsnChunk chunk)
        {
            chunk.Streams.Clear();
            if (v.Length < 4)
                return false;
            chunk.NewCumulativeTsn = BinaryPrimitives.ReadUInt32BigEndian(v);
            for (int offset = 4; offset + 4 <= v.Length; offset += 4)
                chunk.Streams.Add((BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset)), BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset + 2))));
            return true;
        }
    }

    /// <summary>I-FORWARD TSN (RFC 8260 2.3.1): the messages skipped of each stream by their MID, ordered and unordered apart.</summary>
    internal sealed class IForwardTsnChunk : Chunk
    {
        public uint NewCumulativeTsn;
        public List<(ushort StreamId, bool Unordered, uint Mid)> Streams = new List<(ushort, bool, uint)>();

        public override byte TypeValue => (byte)ChunkType.IForwardTsn;
        public override int ValueLength => 4 + Streams.Count * 8;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, NewCumulativeTsn);
            int offset = 4;
            foreach (var s in Streams)
            {
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset), s.StreamId);
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset + 2), (ushort)(s.Unordered ? 1 : 0));
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(offset + 4), s.Mid);
                offset += 8;
            }
        }

        public static IForwardTsnChunk Parse(ReadOnlySpan<byte> v)
        {
            var chunk = new IForwardTsnChunk();
            return ParseInto(v, chunk) ? chunk : null;
        }

        public static bool ParseInto(ReadOnlySpan<byte> v, IForwardTsnChunk chunk)
        {
            chunk.Streams.Clear();
            if (v.Length < 4)
                return false;
            chunk.NewCumulativeTsn = BinaryPrimitives.ReadUInt32BigEndian(v);
            for (int offset = 4; offset + 8 <= v.Length; offset += 8)
                chunk.Streams.Add((BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset)),
                    (BinaryPrimitives.ReadUInt16BigEndian(v.Slice(offset + 2)) & 1) != 0,
                    BinaryPrimitives.ReadUInt32BigEndian(v.Slice(offset + 4))));
            return true;
        }
    }

    internal sealed class UnknownChunk : Chunk
    {
        private readonly byte _type;
        private readonly byte _flags;
        public byte[] Value;
        /// <summary>The whole chunk as it came, for an Unrecognized Chunk Type error.</summary>
        public byte[] Raw;

        public UnknownChunk(byte type, byte flags, byte[] value, byte[] raw)
        {
            _type = type;
            _flags = flags;
            Value = value;
            Raw = raw;
        }

        public override byte TypeValue => _type;
        public override byte Flags => _flags;
        public override int ValueLength => Value.Length;
        public override void WriteValue(Span<byte> d) => Value.CopyTo(d);
    }
}
