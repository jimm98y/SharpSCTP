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
    /// <summary>Results of a Re-configuration Response (RFC 6525 4.4).</summary>
    internal enum ReConfigResult : uint
    {
        SuccessNothingToDo = 0,
        SuccessPerformed = 1,
        Denied = 2,
        ErrorWrongSsn = 3,
        ErrorRequestAlreadyInProgress = 4,
        ErrorBadSequenceNumber = 5,
        InProgress = 6,
    }

    internal abstract class ReConfigParameter
    {
        public abstract ushort Type { get; }
        public abstract int ValueLength { get; }
        public abstract void WriteValue(Span<byte> d);
    }

    /// <summary>Outgoing SSN Reset Request (RFC 6525 4.1).</summary>
    internal sealed class OutgoingResetRequest : ReConfigParameter
    {
        public uint RequestSequenceNumber;
        public uint ResponseSequenceNumber;
        public uint SendersLastAssignedTsn;
        public ushort[] Streams = Array.Empty<ushort>();

        public override ushort Type => ParameterType.OutgoingSsnResetRequest;
        public override int ValueLength => 12 + Streams.Length * 2;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, RequestSequenceNumber);
            BinaryPrimitives.WriteUInt32BigEndian(d.Slice(4), ResponseSequenceNumber);
            BinaryPrimitives.WriteUInt32BigEndian(d.Slice(8), SendersLastAssignedTsn);
            for (int i = 0; i < Streams.Length; i++)
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(12 + i * 2), Streams[i]);
        }
    }

    /// <summary>Incoming SSN Reset Request (RFC 6525 4.2), and SSN/TSN Reset Request (4.3), which has no streams.</summary>
    internal sealed class IncomingResetRequest : ReConfigParameter
    {
        public bool IsSsnTsnReset;
        public uint RequestSequenceNumber;
        public ushort[] Streams = Array.Empty<ushort>();

        public override ushort Type => IsSsnTsnReset ? ParameterType.SsnTsnResetRequest : ParameterType.IncomingSsnResetRequest;
        public override int ValueLength => 4 + Streams.Length * 2;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, RequestSequenceNumber);
            for (int i = 0; i < Streams.Length; i++)
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(4 + i * 2), Streams[i]);
        }
    }

    /// <summary>Re-configuration Response (RFC 6525 4.4).</summary>
    internal sealed class ReConfigResponse : ReConfigParameter
    {
        public uint ResponseSequenceNumber;
        public ReConfigResult Result;
        public bool HasTsns;
        public uint SendersNextTsn;
        public uint ReceiversNextTsn;

        public override ushort Type => ParameterType.ReConfigResponse;
        public override int ValueLength => HasTsns ? 16 : 8;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, ResponseSequenceNumber);
            BinaryPrimitives.WriteUInt32BigEndian(d.Slice(4), (uint)Result);
            if (HasTsns)
            {
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(8), SendersNextTsn);
                BinaryPrimitives.WriteUInt32BigEndian(d.Slice(12), ReceiversNextTsn);
            }
        }
    }

    /// <summary>Add Outgoing Streams Request and Add Incoming Streams Request (RFC 6525 4.5, 4.6).</summary>
    internal sealed class AddStreamsRequest : ReConfigParameter
    {
        public bool Incoming;
        public uint RequestSequenceNumber;
        public ushort NumberOfNewStreams;

        public override ushort Type => Incoming ? ParameterType.AddIncomingStreamsRequest : ParameterType.AddOutgoingStreamsRequest;
        public override int ValueLength => 8;

        public override void WriteValue(Span<byte> d)
        {
            BinaryPrimitives.WriteUInt32BigEndian(d, RequestSequenceNumber);
            BinaryPrimitives.WriteUInt16BigEndian(d.Slice(4), NumberOfNewStreams);
            BinaryPrimitives.WriteUInt16BigEndian(d.Slice(6), 0);
        }
    }

    /// <summary>RE-CONFIG (RFC 6525 3.1): one or two parameters, each a request or a response.</summary>
    internal sealed class ReConfigChunk : Chunk
    {
        public List<ReConfigParameter> Parameters = new List<ReConfigParameter>();

        public override byte TypeValue => (byte)ChunkType.ReConfig;

        public override int ValueLength
        {
            get
            {
                int length = 0;
                foreach (ReConfigParameter p in Parameters)
                    length += Tlv.Padded(4 + p.ValueLength);
                return length;
            }
        }

        public override void WriteValue(Span<byte> d)
        {
            int offset = 0;
            foreach (ReConfigParameter p in Parameters)
            {
                int length = 4 + p.ValueLength;
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset), p.Type);
                BinaryPrimitives.WriteUInt16BigEndian(d.Slice(offset + 2), (ushort)length);
                p.WriteValue(d.Slice(offset + 4, p.ValueLength));
                int padded = Tlv.Padded(length);
                d.Slice(offset + length, padded - length).Clear();
                offset += padded;
            }
        }

        public static ReConfigChunk Parse(ReadOnlySpan<byte> v)
        {
            var raw = new List<(ushort Type, byte[] Value, byte[] Raw)>();
            if (!Tlv.TryRead(v, raw))
                return null;
            var chunk = new ReConfigChunk();
            foreach (var p in raw)
            {
                byte[] b = p.Value;
                switch (p.Type)
                {
                    case ParameterType.OutgoingSsnResetRequest:
                        if (b.Length < 12)
                            return null;
                        chunk.Parameters.Add(new OutgoingResetRequest
                        {
                            RequestSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(b),
                            ResponseSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(4)),
                            SendersLastAssignedTsn = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(8)),
                            Streams = ReadStreams(b, 12),
                        });
                        break;
                    case ParameterType.IncomingSsnResetRequest:
                    case ParameterType.SsnTsnResetRequest:
                        if (b.Length < 4)
                            return null;
                        chunk.Parameters.Add(new IncomingResetRequest
                        {
                            IsSsnTsnReset = p.Type == ParameterType.SsnTsnResetRequest,
                            RequestSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(b),
                            Streams = ReadStreams(b, 4),
                        });
                        break;
                    case ParameterType.ReConfigResponse:
                        if (b.Length < 8)
                            return null;
                        var response = new ReConfigResponse
                        {
                            ResponseSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(b),
                            Result = (ReConfigResult)BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(4)),
                        };
                        if (b.Length >= 16)
                        {
                            response.HasTsns = true;
                            response.SendersNextTsn = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(8));
                            response.ReceiversNextTsn = BinaryPrimitives.ReadUInt32BigEndian(b.AsSpan(12));
                        }
                        chunk.Parameters.Add(response);
                        break;
                    case ParameterType.AddOutgoingStreamsRequest:
                    case ParameterType.AddIncomingStreamsRequest:
                        if (b.Length < 8)
                            return null;
                        chunk.Parameters.Add(new AddStreamsRequest
                        {
                            Incoming = p.Type == ParameterType.AddIncomingStreamsRequest,
                            RequestSequenceNumber = BinaryPrimitives.ReadUInt32BigEndian(b),
                            NumberOfNewStreams = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(4)),
                        });
                        break;
                }
            }
            return chunk;
        }

        private static ushort[] ReadStreams(byte[] b, int offset)
        {
            ushort[] streams = new ushort[(b.Length - offset) / 2];
            for (int i = 0; i < streams.Length; i++)
                streams[i] = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(offset + i * 2));
            return streams;
        }
    }
}
