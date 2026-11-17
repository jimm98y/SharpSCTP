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
using System.Threading.Tasks;

namespace SharpSCTP
{
    public sealed partial class SctpAssociation
    {
        // ---- the handshake (RFC 9260 5) ----

        private InitChunk CreateInit(bool ack, uint tag, uint initialTsn)
        {
            var extensions = new List<byte>();
            if (_options.StreamReset)
                extensions.Add((byte)ChunkType.ReConfig);
            if (_options.PartialReliability)
                extensions.Add((byte)ChunkType.ForwardTsn);
            if (_options.MessageInterleaving)
            {
                extensions.Add((byte)ChunkType.IData);
                if (_options.PartialReliability)
                    extensions.Add((byte)ChunkType.IForwardTsn);
            }
            return new InitChunk
            {
                IsAck = ack,
                InitiateTag = tag,
                AdvertisedReceiverWindowCredit = (uint)_options.ReceiveWindow,
                OutboundStreams = _options.OutboundStreams,
                InboundStreams = _options.InboundStreams,
                InitialTsn = initialTsn,
                ForwardTsnSupported = _options.PartialReliability,
                SupportedExtensions = extensions.ToArray(),
                ZeroChecksumAcceptable = _options.ZeroChecksum,
            };
        }

        private void StartHandshake()
        {
            _localTag = SecureRandom.NonZeroUInt32();
            _localInitialTsn = SecureRandom.UInt32();
            InitializeSendSide(_localInitialTsn);
            _init = CreateInit(false, _localTag, _localInitialTsn);
            _t1Rto = (long)_options.RtoInitial.TotalMilliseconds;
            _t1.Reset();
            SetState(SctpState.CookieWait);
            SendHandshakePacket(0, _init);
            _t1.Start(_t1Rto);
        }

        private void SendHandshakePacket(uint verificationTag, params Chunk[] chunks)
        {
            PacketBuilder builder = BeginPacket(verificationTag);
            foreach (Chunk chunk in chunks)
                builder.TryAdd(chunk);
            EmitPacket(false);
        }

        private void OnT1()
        {
            if (_state != SctpState.CookieWait && _state != SctpState.CookieEchoed)
                return;
            if (_t1.Fired > _options.MaxInitRetransmissions)
            {
                Terminate(SctpCloseReason.Timeout, "the peer did not answer the " + (_state == SctpState.CookieWait ? "INIT" : "COOKIE ECHO"));
                return;
            }
            _t1Rto = ClampRto(_t1Rto * 2);
            if (_state == SctpState.CookieWait)
                SendHandshakePacket(0, _init);
            else
                SendHandshakePacket(_peerTag, _cookieEcho);
            _t1.Start(_t1Rto);
        }

        private static bool ValidInit(InitChunk init) =>
            init.InitiateTag != 0 && init.OutboundStreams != 0 && init.InboundStreams != 0;

        private void HandleInit(InitChunk init)
        {
            if (_terminated)
                return;
            if (!ValidInit(init))
            {
                // RFC 9260 5.1: an INIT of an Initiate Tag of zero, or of no streams, is aborted
                var abort = new AbortChunk(false, new List<ErrorCause> { new ErrorCause(ErrorCauseCode.InvalidMandatoryParameter) });
                SendOutOfTheBlue(abort, init.InitiateTag);
                return;
            }

            uint localTag, localTsn, localTie = 0, peerTie = 0;
            switch (_state)
            {
                case SctpState.Closed:
                    // RFC 9260 5.1: stateless until the COOKIE ECHO
                    localTag = SecureRandom.NonZeroUInt32();
                    localTsn = SecureRandom.UInt32();
                    break;
                case SctpState.CookieWait:
                case SctpState.CookieEchoed:
                    // RFC 9260 5.2.1: INITs crossing, answered of the parameters of this side's own INIT
                    localTag = _localTag;
                    localTsn = _localInitialTsn;
                    localTie = _localTag;
                    peerTie = _peerTag;
                    break;
                case SctpState.ShutdownAckSent:
                    // RFC 9260 9.2: the SHUTDOWN ACK again
                    QueueControl(new ShutdownAckChunk());
                    Transmit();
                    return;
                default:
                    // RFC 9260 5.2.2: an INIT of an association established, maybe of a peer that restarted
                    localTag = SecureRandom.NonZeroUInt32();
                    localTsn = SecureRandom.UInt32();
                    localTie = _localTag;
                    peerTie = _peerTag;
                    break;
            }

            var cookie = new StateCookie
            {
                Created = Clock.Now,
                LocalTag = localTag,
                PeerTag = init.InitiateTag,
                LocalInitialTsn = localTsn,
                PeerInitialTsn = init.InitialTsn,
                PeerReceiverWindow = init.AdvertisedReceiverWindowCredit,
                LocalTieTag = localTie,
                PeerTieTag = peerTie,
                PeerOutboundStreams = init.OutboundStreams,
                PeerInboundStreams = init.InboundStreams,
                PeerCapabilities = Capabilities.Of(init),
            };
            InitChunk initAck = CreateInit(true, localTag, localTsn);
            initAck.StateCookie = cookie.Serialize(_cookieMac);
            initAck.UnrecognizedParameters = init.ParametersToReport;
            SendHandshakePacket(init.InitiateTag, initAck);
        }

        private void HandleInitAck(InitChunk initAck)
        {
            if (_state != SctpState.CookieWait)
                return;
            if (!ValidInit(initAck) || initAck.StateCookie == null)
            {
                ushort code = initAck.StateCookie == null ? ErrorCauseCode.MissingMandatoryParameter : ErrorCauseCode.InvalidMandatoryParameter;
                _peerTag = initAck.InitiateTag;
                BeginPacket(_peerTag).TryAdd(new AbortChunk(false, new List<ErrorCause> { new ErrorCause(code) }));
                EmitPacket(false);
                Terminate(SctpCloseReason.ProtocolViolation, "an invalid INIT ACK");
                return;
            }
            AdoptPeer(initAck.InitiateTag, initAck.InitialTsn, initAck.AdvertisedReceiverWindowCredit, initAck.OutboundStreams, initAck.InboundStreams,
                Capabilities.Of(initAck));

            _cookieEcho = new CookieEchoChunk(initAck.StateCookie);
            SetState(SctpState.CookieEchoed);
            if (initAck.ParametersToReport.Count > 0)
            {
                var causes = new List<ErrorCause>();
                foreach (byte[] parameter in initAck.ParametersToReport)
                    causes.Add(new ErrorCause(ErrorCauseCode.UnrecognizedParameters, parameter));
                SendHandshakePacket(_peerTag, _cookieEcho, new ErrorChunk(causes));
            }
            else
            {
                SendHandshakePacket(_peerTag, _cookieEcho);
            }
            _t1Rto = (long)_options.RtoInitial.TotalMilliseconds;
            _t1.Reset();
            _t1.Start(_t1Rto);
        }

        /// <summary>What the peer's INIT or INIT ACK said: its tag, TSN, window and streams, and what it supports.</summary>
        private void AdoptPeer(uint tag, uint initialTsn, uint receiverWindow, ushort peerOutbound, ushort peerInbound, PeerCapabilities capabilities)
        {
            _peerTag = tag;
            _peerInitialTsn = initialTsn;
            _peerRwnd = receiverWindow;
            _ssthresh = (int)Math.Min(receiverWindow, int.MaxValue);
            _outboundStreamCount = Math.Min(_options.OutboundStreams, peerInbound);
            _inboundStreamCount = Math.Min(_options.InboundStreams, peerOutbound);
            // RFC 8260 2.2: I-DATA once both list it, and then I-FORWARD TSN, not FORWARD TSN, for partial reliability
            _interleaving = _options.MessageInterleaving && (capabilities & PeerCapabilities.IData) != 0;
            _peerForwardTsn = (capabilities & (_interleaving ? PeerCapabilities.IForwardTsn : PeerCapabilities.ForwardTsn)) != 0;
            _peerReConfig = (capabilities & PeerCapabilities.ReConfig) != 0;
            _peerZeroChecksum = (capabilities & PeerCapabilities.ZeroChecksum) != 0;
            InitializeReceiveSide(initialTsn);
        }

        private void AdoptCookie(StateCookie cookie) =>
            AdoptPeer(cookie.PeerTag, cookie.PeerInitialTsn, cookie.PeerReceiverWindow, cookie.PeerOutboundStreams, cookie.PeerInboundStreams,
                cookie.PeerCapabilities);

        /// <summary>RFC 9260 5.1.5 and 5.2.4. False if the packet is dropped, true if its chunks after the COOKIE ECHO are to be processed.</summary>
        private bool HandleCookieEcho(uint verificationTag, CookieEchoChunk echo)
        {
            if (_terminated)
                return false;
            StateCookie cookie = StateCookie.Deserialize(echo.Cookie, _cookieMac);
            if (cookie == null || verificationTag != cookie.LocalTag)
            {
                Log("dropped a COOKIE ECHO of a cookie not ours");
                return false;
            }

            if (!HasTcb)
            {
                if (Clock.Now - cookie.Created > (long)_options.CookieLifetime.TotalMilliseconds)
                {
                    SendOutOfTheBlue(new ErrorChunk(new List<ErrorCause> { new ErrorCause(ErrorCauseCode.StaleCookie, new byte[4]) }), cookie.PeerTag);
                    return false;
                }
                _localTag = cookie.LocalTag;
                _localInitialTsn = cookie.LocalInitialTsn;
                InitializeSendSide(_localInitialTsn);
                AdoptCookie(cookie);
                EnterEstablished();
                QueueControl(new CookieAckChunk());
                return true;
            }

            bool localMatch = cookie.LocalTag == _localTag;
            bool peerMatch = cookie.PeerTag == _peerTag;
            if (!localMatch && !peerMatch && cookie.LocalTieTag == _localTag && cookie.PeerTieTag == _peerTag)
            {
                // A: the peer restarted
                if (_state == SctpState.ShutdownAckSent)
                {
                    QueueControl(new ShutdownAckChunk());
                    QueueControl(new ErrorChunk(new List<ErrorCause> { new ErrorCause(ErrorCauseCode.CookieReceivedWhileShuttingDown) }));
                    Transmit();
                    return false;
                }
                Log("the peer restarted the association");
                ClearSendState();
                _localTag = cookie.LocalTag;
                _localInitialTsn = cookie.LocalInitialTsn;
                InitializeSendSide(_localInitialTsn);
                AdoptCookie(cookie);
                _errorCount = 0;
                Raise(() => Restarted?.Invoke(this, EventArgs.Empty));
                if (_state != SctpState.Established)
                    EnterEstablished();
                QueueControl(new CookieAckChunk());
                return true;
            }
            if (localMatch && !peerMatch)
            {
                // B: INITs crossing
                AdoptCookie(cookie);
                if (_state == SctpState.CookieWait || _state == SctpState.CookieEchoed)
                    EnterEstablished();
                QueueControl(new CookieAckChunk());
                return true;
            }
            if (localMatch && peerMatch)
            {
                // D: of this association, maybe again
                if (_state == SctpState.CookieWait || _state == SctpState.CookieEchoed)
                    EnterEstablished();
                QueueControl(new CookieAckChunk());
                return true;
            }
            // C, and all else: dropped
            return false;
        }

        private void EnterEstablished()
        {
            _t1.Reset();
            _init = null;
            _cookieEcho = null;
            _errorCount = 0;
            SetState(SctpState.Established);
            StartHeartbeatTimer();
            TaskCompletionSource<bool> connected = _connected;
            Raise(() =>
            {
                Connected?.Invoke(this, EventArgs.Empty);
                connected.TrySetResult(true);
            });
        }

        // ---- shutdown (RFC 9260 9.2) ----

        private void StartShutdown()
        {
            switch (_state)
            {
                case SctpState.Closed:
                    Terminate(SctpCloseReason.Shutdown, "shut down");
                    break;
                case SctpState.CookieWait:
                case SctpState.CookieEchoed:
                    AbortLocally("shut down before established", SctpCloseReason.Shutdown);
                    break;
                case SctpState.Established:
                    SetState(SctpState.ShutdownPending);
                    Transmit();
                    break;
            }
        }

        /// <summary>Of a shutdown pending or received: the SHUTDOWN or SHUTDOWN ACK, once all that was sent is acknowledged.</summary>
        private bool CheckShutdown()
        {
            if (_state != SctpState.ShutdownPending && _state != SctpState.ShutdownReceived)
                return false;
            if (_outstanding.Count > 0 || _queuedMessages > 0)
                return false;
            _t3.Stop();
            _t2.Reset();
            if (_state == SctpState.ShutdownPending)
            {
                SetState(SctpState.ShutdownSent);
                SendShutdownChunk();
            }
            else
            {
                SetState(SctpState.ShutdownAckSent);
                QueueControl(new ShutdownAckChunk());
            }
            _t2.Start(_rto);
            return true;
        }

        private void SendShutdownChunk()
        {
            _sackDue = false;
            _sackTimer.Stop();
            QueueControl(new ShutdownChunk(_cumulativeTsnReceived));
        }

        private void HandleShutdown(ShutdownChunk shutdown)
        {
            switch (_state)
            {
                case SctpState.Established:
                case SctpState.ShutdownPending:
                    SetState(SctpState.ShutdownReceived);
                    HandleCumulativeAck(shutdown.CumulativeTsnAck);
                    break;
                case SctpState.ShutdownReceived:
                    HandleCumulativeAck(shutdown.CumulativeTsnAck);
                    break;
                case SctpState.ShutdownSent:
                    // both shut down at once
                    _t2.Reset();
                    SetState(SctpState.ShutdownAckSent);
                    QueueControl(new ShutdownAckChunk());
                    _t2.Start(_rto);
                    break;
            }
        }

        private void HandleShutdownAck()
        {
            if (_state != SctpState.ShutdownSent && _state != SctpState.ShutdownAckSent)
                return;
            BeginPacket(_peerTag).TryAdd(new ShutdownCompleteChunk(false));
            EmitPacket(UseZeroChecksum);
            Terminate(SctpCloseReason.Shutdown, "shut down");
        }

        private void OnT2()
        {
            if (_state != SctpState.ShutdownSent && _state != SctpState.ShutdownAckSent)
                return;
            if (!CountError("the peer did not answer the " + (_state == SctpState.ShutdownSent ? "SHUTDOWN" : "SHUTDOWN ACK")))
                return;
            BackOffRto();
            if (_state == SctpState.ShutdownSent)
                SendShutdownChunk();
            else
                QueueControl(new ShutdownAckChunk());
            Transmit();
            _t2.Start(_rto);
        }
    }
}
