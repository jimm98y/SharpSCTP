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
using System.Collections.Generic;

namespace SharpSCTP
{
    public sealed partial class SctpAssociation
    {
        // of this side's requests
        private uint _nextReconfigRequestSeq;
        private readonly SortedSet<ushort> _pendingResets = new SortedSet<ushort>();
        private OutgoingResetRequest _reconfigInFlight;

        // of the peer's requests
        private uint _peerNextRequestSeq;
        private ReConfigResponse _lastResponse;
        private OutgoingResetRequest _deferredReset;

        private void InitializeReconfig(uint localInitialTsn)
        {
            // RFC 6525 3.1: request sequence numbers start at the initial TSN
            _nextReconfigRequestSeq = localInitialTsn;
            _pendingResets.Clear();
            _reconfigInFlight = null;
            _reconfigTimer.Reset();
        }

        private void InitializeIncomingReconfig(uint peerInitialTsn)
        {
            _peerNextRequestSeq = peerInitialTsn;
            _lastResponse = null;
            _deferredReset = null;
        }

        private void RequestReset(ushort[] streamIds)
        {
            ThrowIfDisposed();
            if (streamIds == null)
                throw new ArgumentNullException(nameof(streamIds));
            if (_state != SctpState.Established)
                throw new InvalidOperationException("The association is not established.");
            if (!_options.StreamReset || !_peerReConfig)
                throw new NotSupportedException("The peer does not support stream reset (RFC 6525).");
            foreach (ushort id in streamIds)
                if (id >= _outboundStreamCount)
                    throw new ArgumentOutOfRangeException(nameof(streamIds), "Stream " + id + " is not one of the " + _outboundStreamCount + " negotiated.");
            foreach (ushort id in streamIds)
            {
                OutboundStream stream = GetOutStream(id);
                if (stream.Resetting)
                    continue;
                stream.Resetting = true;
                _pendingResets.Add(id);
            }
            Transmit();
        }

        /// <summary>
        /// The request of the streams waiting to be reset whose messages all have their TSNs, if none is outstanding
        /// (RFC 6525 5.1.2: one at a time). True if one was queued.
        /// </summary>
        private bool TryStartReconfig()
        {
            if (_reconfigInFlight != null || _pendingResets.Count == 0)
                return false;
            if (_state != SctpState.Established && _state != SctpState.ShutdownPending)
                return false;
            var ready = new List<ushort>();
            foreach (ushort id in _pendingResets)
                if (GetOutStream(id).Queue.Count == 0)
                    ready.Add(id);
            if (ready.Count == 0)
                return false;
            foreach (ushort id in ready)
                _pendingResets.Remove(id);

            _reconfigInFlight = new OutgoingResetRequest
            {
                RequestSequenceNumber = _nextReconfigRequestSeq++,
                ResponseSequenceNumber = _peerNextRequestSeq - 1,
                SendersLastAssignedTsn = _nextTsn - 1,
                Streams = ready.ToArray(),
            };
            QueueReconfig(_reconfigInFlight);
            _reconfigTimer.Reset();
            _reconfigTimer.Start(_rto);
            return true;
        }

        private void QueueReconfig(ReConfigParameter parameter)
        {
            var chunk = new ReConfigChunk();
            chunk.Parameters.Add(parameter);
            QueueControl(chunk);
        }

        private void OnReconfigTimer()
        {
            if (_reconfigInFlight == null || !HasTcb)
                return;
            if (!CountError("the peer did not answer a stream reset"))
                return;
            BackOffRto();
            QueueReconfig(_reconfigInFlight);
            _reconfigTimer.Start(_rto);
            Transmit();
        }

        private void HandleReConfig(ReConfigChunk chunk)
        {
            foreach (ReConfigParameter parameter in chunk.Parameters)
            {
                switch (parameter)
                {
                    case OutgoingResetRequest request:
                        HandleOutgoingResetRequest(request);
                        break;
                    case IncomingResetRequest request:
                        // of no use to WebRTC: denied
                        if (AcceptRequestSeq(request.RequestSequenceNumber))
                            Respond(request.RequestSequenceNumber, ReConfigResult.Denied);
                        break;
                    case AddStreamsRequest request:
                        if (AcceptRequestSeq(request.RequestSequenceNumber))
                        {
                            if (!request.Incoming)
                            {
                                // the peer's outgoing streams, this side's incoming, added
                                _inboundStreamCount = (ushort)Math.Min(ushort.MaxValue, _inboundStreamCount + request.NumberOfNewStreams);
                                Respond(request.RequestSequenceNumber, ReConfigResult.SuccessPerformed);
                            }
                            else
                            {
                                Respond(request.RequestSequenceNumber, ReConfigResult.Denied);
                            }
                        }
                        break;
                    case ReConfigResponse response:
                        HandleReconfigResponse(response);
                        break;
                }
            }
        }

        /// <summary>
        /// Whether a request is new, of the sequence number next (RFC 6525 5.2.1): then it is processed. A retransmission of the
        /// last one is answered of its response again; any other is a bad sequence number.
        /// </summary>
        private bool AcceptRequestSeq(uint seq)
        {
            if (seq == _peerNextRequestSeq)
                return true;
            if (seq == _peerNextRequestSeq - 1 && _lastResponse != null)
                QueueReconfig(_lastResponse);
            else
                QueueReconfig(new ReConfigResponse { ResponseSequenceNumber = seq, Result = ReConfigResult.ErrorBadSequenceNumber });
            return false;
        }

        private void Respond(uint seq, ReConfigResult result)
        {
            var response = new ReConfigResponse { ResponseSequenceNumber = seq, Result = result };
            if (result != ReConfigResult.InProgress)
            {
                _lastResponse = response;
                _peerNextRequestSeq = seq + 1;
            }
            QueueReconfig(response);
        }

        /// <summary>The peer resets its outgoing streams: this side's incoming, once all it sent before is received (RFC 6525 5.2.2).</summary>
        private void HandleOutgoingResetRequest(OutgoingResetRequest request)
        {
            if (!AcceptRequestSeq(request.RequestSequenceNumber))
                return;
            if (Serial.Le(request.SendersLastAssignedTsn, _cumulativeTsnReceived))
            {
                _deferredReset = null;
                PerformIncomingReset(request);
            }
            else
            {
                // later, once its TSNs are in: answered then, and of its retransmissions meanwhile
                _deferredReset = request;
                Respond(request.RequestSequenceNumber, ReConfigResult.InProgress);
            }
        }

        private void CheckDeferredReset()
        {
            OutgoingResetRequest request = _deferredReset;
            if (request != null && Serial.Le(request.SendersLastAssignedTsn, _cumulativeTsnReceived))
            {
                _deferredReset = null;
                PerformIncomingReset(request);
            }
        }

        private void PerformIncomingReset(OutgoingResetRequest request)
        {
            var streams = new List<ushort>();
            if (request.Streams.Length == 0)
            {
                foreach (var pair in _inStreams)
                    streams.Add(pair.Key);
            }
            else
            {
                streams.AddRange(request.Streams);
            }
            foreach (ushort id in streams)
            {
                if (id >= _inboundStreamCount)
                    continue;
                InboundStream stream = GetInStream(id);
                stream.NextOrdered = 0;
                // what came in the stream's new numbering before the request, delivered now
                DeliverOrdered(stream);
            }
            Respond(request.RequestSequenceNumber, ReConfigResult.SuccessPerformed);
            IReadOnlyList<ushort> reset = request.Streams.Length == 0 ? (IReadOnlyList<ushort>)streams.ToArray() : request.Streams;
            if (Logging)
                Log("the peer reset its streams " + string.Join(",", reset));
            Raise(() => StreamsReset?.Invoke(this, new SctpStreamsResetEventArgs(reset, true)));
        }

        private void HandleReconfigResponse(ReConfigResponse response)
        {
            OutgoingResetRequest request = _reconfigInFlight;
            if (request == null || response.ResponseSequenceNumber != request.RequestSequenceNumber)
                return;
            switch (response.Result)
            {
                case ReConfigResult.SuccessPerformed:
                case ReConfigResult.SuccessNothingToDo:
                    _reconfigInFlight = null;
                    _reconfigTimer.Reset();
                    foreach (ushort id in request.Streams)
                    {
                        OutboundStream stream = GetOutStream(id);
                        stream.NextSsn = 0;
                        stream.NextOrderedMid = 0;
                        stream.NextUnorderedMid = 0;
                        stream.Resetting = false;
                    }
                    ushort[] streams = request.Streams;
                    Raise(() => StreamsReset?.Invoke(this, new SctpStreamsResetEventArgs(streams, false)));
                    break;
                case ReConfigResult.InProgress:
                case ReConfigResult.ErrorRequestAlreadyInProgress:
                    // asked again once the timer expires
                    _reconfigTimer.Start(_rto);
                    break;
                default:
                    Log("the peer refused to reset streams " + string.Join(",", request.Streams) + ": " + response.Result);
                    _reconfigInFlight = null;
                    _reconfigTimer.Reset();
                    break;
            }
        }
    }
}
