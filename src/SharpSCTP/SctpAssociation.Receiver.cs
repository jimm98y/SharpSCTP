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

using SharpSCTP.Chunks;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;

namespace SharpSCTP
{
    public sealed partial class SctpAssociation
    {
        private sealed class InboundStream
        {
            /// <summary>The SSN (DATA) or MID (I-DATA) of the ordered message delivered next.</summary>
            public uint NextOrdered;
            /// <summary>Ordered fragments by their message's SSN or MID, each list in fragment order.</summary>
            public readonly Dictionary<uint, List<DataChunk>> Ordered = new Dictionary<uint, List<DataChunk>>();
            /// <summary>Unordered DATA fragments, in TSN order.</summary>
            public readonly List<DataChunk> Unordered = new List<DataChunk>();
            /// <summary>Unordered I-DATA fragments by their message's MID, each list in FSN order.</summary>
            public readonly Dictionary<uint, List<DataChunk>> UnorderedByMid = new Dictionary<uint, List<DataChunk>>();
        }

        private const int MaxDuplicatesReported = 32;

        private uint _cumulativeTsnReceived;
        private readonly TsnRanges _receivedOutOfOrder = new TsnRanges();
        private readonly List<uint> _duplicates = new List<uint>();
        private readonly Dictionary<ushort, InboundStream> _inStreams = new Dictionary<ushort, InboundStream>();
        private long _receiveBuffered;
        private bool _sackDue;
        private int _dataPacketsSinceSack;

        // Fragments held for reassembly are pooled, their user data in buffers of the shared array pool.
        private readonly Stack<DataChunk> _fragmentPool = new Stack<DataChunk>();
        private readonly Stack<List<DataChunk>> _fragmentListPool = new Stack<List<DataChunk>>();
        private readonly List<uint> _keys = new List<uint>();
        private readonly SackChunk _sackOut = new SackChunk();

        private void InitializeReceiveSide(uint peerInitialTsn)
        {
            _cumulativeTsnReceived = peerInitialTsn - 1;
            _receivedOutOfOrder.Clear();
            _duplicates.Clear();
            _inStreams.Clear();
            _receiveBuffered = 0;
            _sackDue = false;
            _dataPacketsSinceSack = 0;
            InitializeIncomingReconfig(peerInitialTsn);
        }

        private uint HighestTsnReceived => _receivedOutOfOrder.Count > 0 ? _receivedOutOfOrder.Highest : _cumulativeTsnReceived;

        /// <summary>A DATA or I-DATA chunk, read where it is: true if a SACK is due at once of it (RFC 9260 6.2: a duplicate, a gap, or the I bit).</summary>
        private bool HandleData(byte flags, ReadOnlySpan<byte> value, bool idata)
        {
            int header = DataChunk.HeaderLength(idata) - 4;
            if (value.Length < header)
                return false;
            uint tsn = BinaryPrimitives.ReadUInt32BigEndian(value);
            ushort streamId = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(4));
            bool ending = (flags & 1) != 0;
            bool beginning = (flags & 2) != 0;
            bool unordered = (flags & 4) != 0;
            bool immediate = (flags & 8) != 0;
            ReadOnlySpan<byte> payload = value.Slice(header);

            if (Serial.Le(tsn, _cumulativeTsnReceived) || _receivedOutOfOrder.Contains(tsn))
            {
                if (_duplicates.Count < MaxDuplicatesReported)
                    _duplicates.Add(tsn);
                return true;
            }
            if (Serial.Gt(tsn, _cumulativeTsnReceived + (uint)_options.ReceiveWindow + 65536))
                return true; // far beyond any window: of a peer confused, not acknowledged

            // RFC 9260 6.2: of no room, a chunk beyond all received is dropped; the next in sequence is taken, and aborts below if it cannot be held
            if (_receiveBuffered + payload.Length > _options.ReceiveWindow && tsn != _cumulativeTsnReceived + 1 && Serial.Gt(tsn, HighestTsnReceived))
            {
                if (Logging)
                    Log("receive window full: dropped TSN " + tsn);
                return true;
            }

            bool gapBefore = _receivedOutOfOrder.Count > 0;
            MarkReceived(tsn);

            if (streamId >= _inboundStreamCount)
            {
                // RFC 9260 6.4: acknowledged, dropped, reported
                byte[] info = new byte[4];
                BinaryPrimitives.WriteUInt16BigEndian(info, streamId);
                QueueControl(new ErrorChunk(new List<ErrorCause> { new ErrorCause(ErrorCauseCode.InvalidStreamIdentifier, info) }));
                return true;
            }
            if (payload.Length == 0)
            {
                // RFC 9260 6.2: a DATA chunk of no user data is a protocol error
                AbortLocally("a DATA chunk of no user data", SctpCloseReason.ProtocolViolation);
                return true;
            }

            uint key, ppid, fsn = 0;
            if (idata)
            {
                key = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(8));
                uint field = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(12));
                ppid = beginning ? field : 0;
                fsn = beginning ? 0 : field;
            }
            else
            {
                key = BinaryPrimitives.ReadUInt16BigEndian(value.Slice(6));
                ppid = BinaryPrimitives.ReadUInt32BigEndian(value.Slice(8));
            }

            InboundStream stream = GetInStream(streamId);
            if (beginning && ending && (unordered || key == stream.NextOrdered && !stream.Ordered.ContainsKey(key)))
            {
                // a whole message, deliverable now: straight from the packet, of no reassembly
                DeliverCopy(streamId, ppid, payload, unordered);
                if (!unordered)
                {
                    stream.NextOrdered = NextSequence(key);
                    DeliverOrdered(stream);
                }
            }
            else
            {
                // As dcsctp: a message larger than the window would never complete, as nothing of it is deliverable to make
                // room. Of that message alone, not of all that is held: a chunk lost of an ordered stream holds every message
                // after it, and of a window full of them the chunk that fills the gap - the next in sequence, or a gap's of
                // a fast retransmit - is the one that lets them all be delivered. It aborted the association instead, of a
                // window of 1 MB and messages of 64 KB, of loss on a data channel at a few hundred Mbit/s.
                if (_receiveBuffered + payload.Length > _options.ReceiveWindow
                    && HeldOfMessage(stream, unordered, idata, key) + payload.Length > _options.ReceiveWindow)
                {
                    AbortLocally("a message larger than the receive window, " + _options.ReceiveWindow + " bytes", cause: ErrorCauseCode.OutOfResource);
                    return true;
                }
                DataChunk fragment = _fragmentPool.Count > 0 ? _fragmentPool.Pop() : new DataChunk();
                fragment.IsIData = idata;
                fragment.Tsn = tsn;
                fragment.StreamId = streamId;
                fragment.Ssn = idata ? (ushort)0 : (ushort)key;
                fragment.Mid = idata ? key : 0;
                fragment.Fsn = fsn;
                fragment.Ppid = ppid;
                fragment.Beginning = beginning;
                fragment.Ending = ending;
                fragment.Unordered = unordered;
                fragment.Owned = ArrayPool<byte>.Shared.Rent(payload.Length);
                payload.CopyTo(fragment.Owned);
                fragment.UserData = new ReadOnlyMemory<byte>(fragment.Owned, 0, payload.Length);
                _receiveBuffered += payload.Length;
                if (unordered)
                    AddUnordered(stream, fragment);
                else
                    AddOrdered(stream, fragment);
            }

            return gapBefore || _receivedOutOfOrder.Count > 0 || immediate;
        }

        private void MarkReceived(uint tsn)
        {
            if (tsn == _cumulativeTsnReceived + 1)
            {
                _cumulativeTsnReceived = tsn;
                AdvanceCumulativeTsn();
            }
            else
            {
                _receivedOutOfOrder.Add(tsn);
            }
        }

        private void AdvanceCumulativeTsn() => _cumulativeTsnReceived = _receivedOutOfOrder.Advance(_cumulativeTsnReceived);

        /// <summary>After the DATA of a packet: a SACK at once, or delayed (RFC 9260 6.2: every second packet, or of the delay).</summary>
        private void AfterData(bool sackNow)
        {
            _dataPacketsSinceSack++;
            if (_state == SctpState.ShutdownSent)
            {
                // RFC 9260 9.2: each packet of DATA answered of a SHUTDOWN, and T2 restarted
                SendShutdownChunk();
                _sackDue = true;
                _t2.Start(_rto);
            }
            else if (sackNow || _dataPacketsSinceSack >= 2 || _options.SackDelay <= TimeSpan.Zero)
                _sackDue = true;
            else
                _sackTimer.StartIfStopped((long)_options.SackDelay.TotalMilliseconds);
            CheckDeferredReset();
        }

        private void OnSackTimer()
        {
            if (!HasTcb)
                return;
            _sackDue = true;
            Transmit();
        }

        /// <summary>The SACK, in an object reused: it is written into a packet at once.</summary>
        private SackChunk CreateSack(int room)
        {
            SackChunk sack = _sackOut;
            sack.CumulativeTsnAck = _cumulativeTsnReceived;
            sack.AdvertisedReceiverWindowCredit = (uint)Math.Max(0, _options.ReceiveWindow - _receiveBuffered);
            sack.GapAckBlocks.Clear();
            sack.DuplicateTsns.Clear();
            int maxEntries = (room - 16) / 4;
            int dups = Math.Min(_duplicates.Count, Math.Max(0, maxEntries / 4));
            for (int i = 0; i < dups; i++)
                sack.DuplicateTsns.Add(_duplicates[i]);
            _duplicates.Clear();
            int maxBlocks = maxEntries - dups;
            for (int i = 0; i < _receivedOutOfOrder.Count && sack.GapAckBlocks.Count < maxBlocks; i++)
            {
                TsnRange range = _receivedOutOfOrder[i];
                uint start = range.Start - _cumulativeTsnReceived;
                if (start > ushort.MaxValue)
                    break;
                uint end = Math.Min(range.End - _cumulativeTsnReceived, ushort.MaxValue);
                sack.GapAckBlocks.Add(new GapAckBlock((ushort)start, (ushort)end));
            }
            return sack;
        }

        private InboundStream GetInStream(ushort streamId)
        {
            if (!_inStreams.TryGetValue(streamId, out InboundStream stream))
                _inStreams[streamId] = stream = new InboundStream();
            return stream;
        }

        // ---- reassembly (RFC 9260 6.5, 6.6, 6.9; RFC 8260 2.1) ----

        // A stream's ordered messages are numbered by a 16-bit SSN of DATA, or a 32-bit MID of I-DATA.
        private uint NextSequence(uint sequence) => _interleaving ? sequence + 1 : (ushort)(sequence + 1);

        /// <summary>How far a sequence number is past another, in the number space in use.</summary>
        private uint SequenceDistance(uint from, uint to) => _interleaving ? to - from : (ushort)(to - from);

        private List<DataChunk> RentFragmentList() => _fragmentListPool.Count > 0 ? _fragmentListPool.Pop() : new List<DataChunk>(4);

        /// <summary>The list back to its pool, and its fragments, their buffers returned unless taken.</summary>
        private void ReleaseFragments(List<DataChunk> fragments)
        {
            foreach (DataChunk fragment in fragments)
            {
                if (fragment.Owned != null)
                    ArrayPool<byte>.Shared.Return(fragment.Owned);
                fragment.Owned = null;
                fragment.UserData = default;
                _fragmentPool.Push(fragment);
            }
            fragments.Clear();
            _fragmentListPool.Push(fragments);
        }

        /// <summary>Inserts a fragment in its message: of DATA by TSN, of I-DATA by FSN.</summary>
        private static void InsertFragment(List<DataChunk> list, DataChunk data)
        {
            int i = list.Count;
            while (i > 0 && Serial.Gt(list[i - 1].FragmentKey, data.FragmentKey))
                i--;
            list.Insert(i, data);
        }

        /// <summary>
        /// The bytes held of the message a fragment is of: an ordered message's of its SSN or MID, an unordered I-DATA
        /// message's of its MID. Unordered DATA has no key of its message, only runs of TSNs: of it, all its stream holds.
        /// </summary>
        private static long HeldOfMessage(InboundStream stream, bool unordered, bool idata, uint key)
        {
            List<DataChunk> fragments;
            if (!unordered)
                stream.Ordered.TryGetValue(key, out fragments);
            else if (idata)
                stream.UnorderedByMid.TryGetValue(key, out fragments);
            else
                fragments = stream.Unordered;
            long held = 0;
            if (fragments != null)
                foreach (DataChunk fragment in fragments)
                    held += fragment.UserData.Length;
            return held;
        }

        private void AddOrdered(InboundStream stream, DataChunk data)
        {
            uint key = data.IsIData ? data.Mid : data.Ssn;
            if (!stream.Ordered.TryGetValue(key, out List<DataChunk> fragments))
                stream.Ordered[key] = fragments = RentFragmentList();
            InsertFragment(fragments, data);
            DeliverOrdered(stream);
        }

        private void DeliverOrdered(InboundStream stream)
        {
            while (stream.Ordered.TryGetValue(stream.NextOrdered, out List<DataChunk> fragments) && IsComplete(fragments))
            {
                stream.Ordered.Remove(stream.NextOrdered);
                stream.NextOrdered = NextSequence(stream.NextOrdered);
                Deliver(fragments, 0, fragments.Count);
                ReleaseFragments(fragments);
            }
        }

        /// <summary>Whether the fragments make a whole message: from its first to its last, of none between missing.</summary>
        private static bool IsComplete(List<DataChunk> fragments)
        {
            int count = fragments.Count;
            if (count == 0 || !fragments[0].Beginning || !fragments[count - 1].Ending)
                return false;
            uint first = fragments[0].FragmentKey;
            for (int i = 1; i < count; i++)
                if (fragments[i].FragmentKey != first + (uint)i)
                    return false;
            return true;
        }

        private void AddUnordered(InboundStream stream, DataChunk data)
        {
            if (data.IsIData)
            {
                // RFC 8260: an unordered message's fragments are its MID's, of any TSNs
                if (!stream.UnorderedByMid.TryGetValue(data.Mid, out List<DataChunk> fragments))
                    stream.UnorderedByMid[data.Mid] = fragments = RentFragmentList();
                InsertFragment(fragments, data);
                if (IsComplete(fragments))
                {
                    stream.UnorderedByMid.Remove(data.Mid);
                    Deliver(fragments, 0, fragments.Count);
                    ReleaseFragments(fragments);
                }
                return;
            }
            // DATA: a message is the run of consecutive TSNs from a B to an E
            List<DataChunk> list = stream.Unordered;
            InsertFragment(list, data);
            int index = list.IndexOf(data);
            int start = index;
            while (!list[start].Beginning && start > 0 && list[start - 1].Tsn == list[start].Tsn - 1)
                start--;
            if (!list[start].Beginning)
                return;
            int end = index;
            while (!list[end].Ending && end + 1 < list.Count && list[end + 1].Tsn == list[end].Tsn + 1)
                end++;
            if (!list[end].Ending)
                return;
            List<DataChunk> run = RentFragmentList();
            for (int i = start; i <= end; i++)
                run.Add(list[i]);
            list.RemoveRange(start, end - start + 1);
            Deliver(run, 0, run.Count);
            ReleaseFragments(run);
        }

        /// <summary>A whole message raised; of one fragment, its buffer handed over as it is, else the fragments copied into one.</summary>
        private void Deliver(List<DataChunk> fragments, int start, int count)
        {
            DataChunk first = fragments[start];
            if (count == 1)
            {
                int single = first.UserData.Length;
                _receiveBuffered -= single;
                byte[] owned = first.Owned;
                first.Owned = null;
                RaiseMessage(first.StreamId, first.Ppid, owned, single, first.Unordered);
                return;
            }
            int length = 0;
            for (int i = start; i < start + count; i++)
                length += fragments[i].UserData.Length;
            byte[] message = ArrayPool<byte>.Shared.Rent(length);
            int offset = 0;
            for (int i = start; i < start + count; i++)
            {
                fragments[i].UserData.Span.CopyTo(message.AsSpan(offset));
                offset += fragments[i].UserData.Length;
            }
            _receiveBuffered -= length;
            RaiseMessage(first.StreamId, first.Ppid, message, length, first.Unordered);
        }

        private void DeliverCopy(ushort streamId, uint ppid, ReadOnlySpan<byte> payload, bool unordered)
        {
            byte[] message = ArrayPool<byte>.Shared.Rent(payload.Length);
            payload.CopyTo(message);
            RaiseMessage(streamId, ppid, message, payload.Length, unordered);
        }

        private void Discard(List<DataChunk> fragments)
        {
            foreach (DataChunk fragment in fragments)
                _receiveBuffered -= fragment.UserData.Length;
            ReleaseFragments(fragments);
        }

        // ---- FORWARD TSN (RFC 3758 3.6) and I-FORWARD TSN (RFC 8260 2.3) ----

        /// <summary>The new cumulative TSN of a FORWARD TSN or I-FORWARD TSN: false if it is not ahead of this side's.</summary>
        private bool ForwardCumulativeTsn(uint newCumulative)
        {
            if (Serial.Le(newCumulative, _cumulativeTsnReceived))
                return false; // the SACK due tells the peer where this side is
            if (Serial.Gt(newCumulative, _cumulativeTsnReceived + (uint)_options.ReceiveWindow + 65536))
                return false;
            _cumulativeTsnReceived = newCumulative;
            AdvanceCumulativeTsn();
            return true;
        }

        private void HandleForwardTsn(ForwardTsnChunk forward)
        {
            uint newCumulative = forward.NewCumulativeTsn;
            if (!ForwardCumulativeTsn(newCumulative))
                return;

            // unordered fragments of messages given up: of DATA a message's TSNs are consecutive, so all at or below the new cumulative TSN
            foreach (InboundStream stream in _inStreams.Values)
            {
                List<DataChunk> list = stream.Unordered;
                int skipped = 0;
                while (skipped < list.Count && Serial.Le(list[skipped].Tsn, newCumulative))
                    skipped++;
                if (skipped > 0)
                {
                    List<DataChunk> dropped = RentFragmentList();
                    for (int i = 0; i < skipped; i++)
                        dropped.Add(list[i]);
                    list.RemoveRange(0, skipped);
                    Discard(dropped);
                }
            }
            foreach (var skipped in forward.Streams)
                if (skipped.StreamId < _inboundStreamCount)
                    SkipOrdered(GetInStream(skipped.StreamId), skipped.Ssn);
            CheckDeferredReset();
        }

        private void HandleIForwardTsn(IForwardTsnChunk forward)
        {
            if (!ForwardCumulativeTsn(forward.NewCumulativeTsn))
                return;
            foreach (var skipped in forward.Streams)
            {
                if (skipped.StreamId >= _inboundStreamCount)
                    continue;
                InboundStream stream = GetInStream(skipped.StreamId);
                if (!skipped.Unordered)
                {
                    SkipOrdered(stream, skipped.Mid);
                    continue;
                }
                // unordered messages given up: those of a MID up to the one skipped (a stream's messages go one after another)
                _keys.Clear();
                foreach (var pair in stream.UnorderedByMid)
                    if (Serial.Le(pair.Key, skipped.Mid))
                        _keys.Add(pair.Key);
                foreach (uint mid in _keys)
                {
                    Discard(stream.UnorderedByMid[mid]);
                    stream.UnorderedByMid.Remove(mid);
                }
            }
            CheckDeferredReset();
        }

        /// <summary>An ordered stream's messages up to the sequence number skipped: those whole delivered, in order, the rest given up.</summary>
        private void SkipOrdered(InboundStream stream, uint skipped)
        {
            uint span = SequenceDistance(stream.NextOrdered, skipped);
            if (span >= (_interleaving ? 0x80000000u : 0x8000u))
                return; // behind the stream already
            _keys.Clear();
            foreach (uint key in stream.Ordered.Keys)
                if (SequenceDistance(stream.NextOrdered, key) <= span)
                    _keys.Add(key);
            // in order of their distance from the next expected: a few keys, sorted by insertion
            uint next = stream.NextOrdered;
            for (int i = 1; i < _keys.Count; i++)
            {
                uint key = _keys[i];
                int j = i - 1;
                while (j >= 0 && SequenceDistance(next, _keys[j]) > SequenceDistance(next, key))
                {
                    _keys[j + 1] = _keys[j];
                    j--;
                }
                _keys[j + 1] = key;
            }
            foreach (uint key in _keys)
            {
                List<DataChunk> fragments = stream.Ordered[key];
                stream.Ordered.Remove(key);
                if (IsComplete(fragments))
                {
                    Deliver(fragments, 0, fragments.Count);
                    ReleaseFragments(fragments);
                }
                else
                {
                    Discard(fragments);
                }
            }
            stream.NextOrdered = NextSequence(skipped);
            DeliverOrdered(stream);
        }
    }
}
