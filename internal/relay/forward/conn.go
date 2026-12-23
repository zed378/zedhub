package forward

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

// relayConn owns one client TLS connection from accepted/pre-auth through active
// forwarding to teardown. In pre-auth phase a single goroutine reads and writes.
// In active phase, the same goroutine runs readLoop and owns one writer goroutine
// that exclusively writes to tlsConn so no concurrent writes or lock-held writes occur.
type relayConn struct {
	srv     *Server
	rawConn net.Conn
	tlsConn *tls.Conn
	peerIP  netip.Addr
	queues  *connQueues

	// Guarded by router.mu once registered.
	key      connKey
	identity relaytoken.Identity
	pairs    map[[relayproto.RelayNodePubKeySize]byte]pairEntry

	// Owned exclusively by reader goroutine once active.
	pairAdmitBucket tokenBucket
	ingress         *ingressBucket

	stopOnce    sync.Once
	stopCh      chan struct{}
	closeReason atomic.Uint32 // stored as uint32(CloseReason)+1; 0 means unset
	closeConnMu sync.Once
	active      atomic.Bool

	pingSeq atomic.Uint64
}

func newRelayConn(srv *Server, rawConn net.Conn, tlsConn *tls.Conn, peerIP netip.Addr) *relayConn {
	now := srv.now()
	return &relayConn{
		srv:             srv,
		rawConn:         rawConn,
		tlsConn:         tlsConn,
		peerIP:          peerIP,
		queues:          newConnQueues(&srv.globalQueueBytes, srv.lim.queueBounds()),
		pairAdmitBucket: newTokenBucket(srv.lim.pairAdmitBurstPerConn, now),
		ingress:         newIngressBucket(srv.lim, now),
		stopCh:          make(chan struct{}),
	}
}

func (c *relayConn) closeSocket() {
	c.closeConnMu.Do(func() {
		// Close the underlying net.Conn directly rather than tls.Conn.Close:
		// tls.Conn.Close attempts a close_notify write under its output mutex
		// and would block behind a stalled peer Write until WriteDeadline.
		_ = c.rawConn.Close()
	})
}

func (c *relayConn) requestClose(reason relayproto.CloseReason) {
	c.closeReason.CompareAndSwap(0, uint32(reason)+1)
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	if !c.active.Load() {
		// Pre-auth has no writer goroutine; closing the socket unblocks handshake/reads immediately.
		c.closeSocket()
		return
	}
	c.queues.signal()
}

func (c *relayConn) finalCloseReason() relayproto.CloseReason {
	v := c.closeReason.Load()
	if v == 0 {
		return relayproto.CloseReasonNormal
	}
	return relayproto.CloseReason(v - 1) // #nosec G115 -- stored as CloseReason+1
}

func (c *relayConn) sendPairClosed(dstPub [relayproto.RelayNodePubKeySize]byte, reason relayproto.PairClosedReason) {
	f, err := relayproto.EncodePairClosed(relayproto.PairClosedFrame{
		DestNodePubKey: dstPub,
		Reason:         reason,
	})
	if err != nil {
		return
	}
	if !c.queues.enqueueControl(f) {
		// Section 13.7: full control queue closes stalled connection.
		c.requestClose(relayproto.CloseReasonTimeout)
	}
}

func (c *relayConn) writePreAuthClose(reason relayproto.CloseReason) {
	f, err := relayproto.EncodeClose(relayproto.CloseFrame{Reason: reason})
	if err != nil {
		return
	}
	_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.closeWriteDeadline))
	_ = relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, f)
}

func (c *relayConn) runPreAuthAndActive(hsDeadline time.Time, releaseHS func()) {
	defer releaseHS()
	defer c.closeSocket()
	defer c.queues.close()

	// 1. WAIT_HELLO: accept only CLIENT_HELLO (or CLOSE) within handshake deadline.
	_ = c.tlsConn.SetReadDeadline(hsDeadline)
	helloFrame, err := relayproto.ReadFrameFrom(c.tlsConn, relayproto.PhaseWaitHello, relayproto.DirectionAgentToRelay)
	if err != nil {
		c.handleFrameReadError(err, hsDeadline, true)
		return
	}
	if helloFrame.Type == relayproto.FrameTypeClose {
		return
	}
	ch, err := relayproto.DecodeClientHello(helloFrame.Payload)
	if err != nil {
		c.srv.metrics.rejectedMalformed.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonProtocolError)
		return
	}
	selMajor, selMinor, err := relayproto.NegotiateRelayVersion(ch)
	if err != nil {
		c.srv.metrics.rejectedVersion.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonUnsupportedVersion)
		return
	}

	var serverNonce [relayproto.RelayServerNonceSize]byte
	if _, err := rand.Read(serverNonce[:]); err != nil {
		c.writePreAuthClose(relayproto.CloseReasonProtocolError)
		return
	}
	defer clear(serverNonce[:])

	shFrame, err := relayproto.EncodeServerHello(relayproto.ServerHelloFrame{
		SelectedMajor: selMajor,
		SelectedMinor: selMinor,
		ServerNonce:   serverNonce,
		RelayID:       c.srv.relayID,
	})
	if err != nil {
		c.writePreAuthClose(relayproto.CloseReasonProtocolError)
		return
	}
	_ = c.tlsConn.SetWriteDeadline(hsDeadline)
	if err := relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, shFrame); err != nil {
		return
	}

	// Export TLS 1.3 EKM after handshake (session tickets are disabled; DidResume rejected in server.go).
	ekm, err := relayproto.ExportRelayEKM(c.tlsConn.ConnectionState())
	if err != nil {
		c.srv.metrics.rejectedTLS.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonAuthFailed)
		return
	}
	defer clear(ekm[:])

	// 2. WAIT_AUTH: accept only CLIENT_AUTH (or CLOSE) within the same handshake deadline.
	_ = c.tlsConn.SetReadDeadline(hsDeadline)
	authFrame, err := relayproto.ReadFrameFrom(c.tlsConn, relayproto.PhaseWaitAuth, relayproto.DirectionAgentToRelay)
	if err != nil {
		c.handleFrameReadError(err, hsDeadline, true)
		return
	}
	defer clear(authFrame.Payload)
	if authFrame.Type == relayproto.FrameTypeClose {
		return
	}

	// Check AuthRate before Ed25519 verification work (section 13.7, AB-05).
	if !c.srv.limiter.allowAuth(c.peerIP) {
		c.srv.metrics.rejectedRate.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonRateLimited)
		return
	}

	authMsg, err := relayproto.DecodeClientAuth(authFrame.Payload)
	if err != nil {
		c.srv.metrics.rejectedMalformed.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonProtocolError)
		return
	}
	defer clear(authMsg.TokenWire)
	defer clear(authMsg.ProofSig[:])

	tokenSum := sha256.Sum256(authMsg.TokenWire)
	defer clear(tokenSum[:])

	// Section 13.6: without a fresh state no token is acceptable, so this answer
	// says nothing about the token. The agent can then choose another relay.
	if !c.srv.verifier.StateFresh() {
		c.srv.metrics.rejectedStateStale.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonStateStale)
		return
	}

	// Section 13.4 validation order: AdmitWithProof runs VerifyProof only after
	// token, freshness, key, signature, audience, times, and revocation pass.
	// A failed proof never consumes token_id (SC-P205-04). All token refusals
	// emit the identical CLOSE(auth_failed) frame on the wire.
	var proofFailed bool
	adm, err := c.srv.verifier.AdmitWithProof(authMsg.TokenWire, c.srv.now(), func(claims relaytoken.Claims) error {
		params := relayproto.ProofTranscriptParams{
			SelectedMajor: selMajor,
			SelectedMinor: selMinor,
			EKM:           ekm,
			ServerNonce:   serverNonce,
			RelayID:       c.srv.relayID,
			NetworkID:     claims.NetworkID,
			SourceNodeID:  claims.SourceNodeID,
			TokenSHA256:   tokenSum,
		}
		if verr := relayproto.VerifyProof(claims.SourceMachinePubKey, params, authMsg.ProofSig); verr != nil {
			proofFailed = true
			return verr
		}
		return nil
	})
	if err != nil {
		if proofFailed {
			c.srv.metrics.rejectedProof.Add(1)
		} else {
			c.srv.metrics.rejectedAuth.Add(1)
		}
		c.writePreAuthClose(relayproto.CloseReasonAuthFailed)
		return
	}

	// The router can end this connection as soon as it is registered. From here on
	// requestClose must leave the socket open, so that the writer started below can
	// still send the pending PAIR_CLOSED and CLOSE frames.
	c.active.Store(true)

	// Register authenticated connection (replacing any old connection of the same identity).
	if err := c.srv.router.registerOrReplace(c, adm); err != nil {
		c.srv.metrics.rejectedCapacity.Add(1)
		c.writePreAuthClose(relayproto.CloseReasonRateLimited)
		return
	}
	defer c.srv.router.unregister(c)

	// Send SERVER_AUTH_OK before transitioning to dual-goroutine active phase.
	okFrame, err := relayproto.EncodeServerAuthOK(relayproto.ServerAuthOKFrame{
		DestNodePubKey: adm.DestNodePubKey,
		SessionMaxUnix: adm.SessionMax,
	})
	if err != nil {
		c.writePreAuthClose(relayproto.CloseReasonProtocolError)
		return
	}
	_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.writeDeadline))
	if err := relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, okFrame); err != nil {
		return
	}

	// Section 13.7: handshake slot is held until CLIENT_AUTH succeeds or closes.
	releaseHS()

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		c.writeLoop()
	}()

	c.readLoop()

	// Ensure stop signal is set and socket is unblocked before joining writer.
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	c.queues.signal()
	<-writerDone
}

func (c *relayConn) handleFrameReadError(err error, deadline time.Time, preAuth bool) {
	if errors.Is(err, io.EOF) {
		return
	}
	var reason relayproto.CloseReason
	switch {
	case errors.Is(err, relayproto.ErrFrameUnsupportedVersion):
		c.srv.metrics.rejectedVersion.Add(1)
		reason = relayproto.CloseReasonUnsupportedVersion
	case errors.Is(err, relayproto.ErrFrameInvalidLength):
		c.srv.metrics.rejectedOversized.Add(1)
		reason = relayproto.CloseReasonProtocolError
	case errors.Is(err, relayproto.ErrFrameRead) && !time.Now().Before(deadline):
		c.srv.metrics.rejectedTimeout.Add(1)
		reason = relayproto.CloseReasonTimeout
	default:
		c.srv.metrics.rejectedMalformed.Add(1)
		reason = relayproto.CloseReasonProtocolError
	}
	if preAuth {
		c.writePreAuthClose(reason)
	} else {
		c.requestClose(reason)
	}
}

func (c *relayConn) readLoop() {
	for {
		select {
		case <-c.stopCh:
			return
		default:
		}
		readDeadline := time.Now().Add(c.srv.lim.deadPeerTimeout)
		_ = c.tlsConn.SetReadDeadline(readDeadline)
		frame, err := relayproto.ReadFrameFrom(c.tlsConn, relayproto.PhaseActive, relayproto.DirectionAgentToRelay)
		if err != nil {
			if c.isStopping() {
				return
			}
			c.handleFrameReadError(err, readDeadline, false)
			return
		}
		switch frame.Type {
		case relayproto.FrameTypeDataSend:
			c.handleDataSend(frame.Payload)
			clear(frame.Payload)
		case relayproto.FrameTypePairAdmit:
			c.handlePairAdmit(frame.Payload)
			clear(frame.Payload)
		case relayproto.FrameTypePing:
			pf, err := relayproto.DecodePing(frame.Payload)
			if err != nil {
				c.srv.metrics.rejectedMalformed.Add(1)
				c.requestClose(relayproto.CloseReasonProtocolError)
				return
			}
			pong, err := relayproto.EncodePong(relayproto.PongFrame(pf))
			if err != nil || !c.queues.enqueueControl(pong) {
				c.requestClose(relayproto.CloseReasonTimeout)
				return
			}
		case relayproto.FrameTypePong:
			if _, err := relayproto.DecodePong(frame.Payload); err != nil {
				c.srv.metrics.rejectedMalformed.Add(1)
				c.requestClose(relayproto.CloseReasonProtocolError)
				return
			}
			// Valid frame already resets readDeadline on next loop iteration.
		case relayproto.FrameTypeClose:
			c.requestClose(relayproto.CloseReasonNormal)
			return
		default:
			c.srv.metrics.rejectedMalformed.Add(1)
			c.requestClose(relayproto.CloseReasonProtocolError)
			return
		}
	}
}

func (c *relayConn) handleDataSend(payload []byte) {
	ds, err := relayproto.DecodeDataSend(payload)
	if err != nil {
		c.srv.metrics.rejectedMalformed.Add(1)
		c.requestClose(relayproto.CloseReasonProtocolError)
		return
	}
	defer clear(ds.Ciphertext)

	// Enforce per-node and global ingress FPS and byte limits; keep connection alive.
	switch c.srv.limiter.allowIngress(c.ingress, len(ds.Ciphertext)) {
	case ingressRateNode:
		c.srv.metrics.droppedRateNode.Add(1)
		return
	case ingressRateGlobal:
		c.srv.metrics.droppedRateGlobal.Add(1)
		return
	}
	c.srv.router.forward(c, ds.DestNodePubKey, ds.Ciphertext)
}

func (c *relayConn) handlePairAdmit(payload []byte) {
	req, err := relayproto.DecodePairAdmit(payload)
	if err != nil {
		c.srv.metrics.rejectedMalformed.Add(1)
		c.requestClose(relayproto.CloseReasonProtocolError)
		return
	}
	defer clear(req.TokenWire)

	// These claims are not verified yet. They serve only to end a connection
	// that presents a token of another node (section 13.5) and to name the pair
	// in a refusal, so the agent can match the answer to its request.
	parsed, err := relaytoken.Parse(req.TokenWire)
	if err != nil {
		c.srv.metrics.rejectedMalformed.Add(1)
		c.requestClose(relayproto.CloseReasonProtocolError)
		return
	}
	clear(parsed.Payload)
	claims := parsed.Claims
	if claims.NetworkID != c.identity.NetworkID ||
		claims.SourceNodeID != c.identity.SourceNodeID ||
		claims.SourceMachinePubKey != c.identity.SourceMachinePubKey ||
		claims.SourceNodePubKey != c.identity.SourceNodePubKey {
		c.srv.metrics.rejectedAuth.Add(1)
		c.requestClose(relayproto.CloseReasonAuthFailed)
		return
	}

	// Enforce global and per-conn PAIR_ADMIT limits before Ed25519 verification.
	if !c.srv.limiter.allowPairAdmit(&c.pairAdmitBucket) {
		c.srv.metrics.rejectedRate.Add(1)
		c.srv.metrics.pairClosedRefused.Add(1)
		c.sendPairClosed(claims.DestNodePubKey, relayproto.PairClosedReasonRefused)
		return
	}

	adm, err := c.srv.verifier.AdmitPair(req.TokenWire, c.srv.now(), c.identity)
	if err != nil {
		c.srv.metrics.rejectedAuth.Add(1)
		c.srv.metrics.pairClosedRefused.Add(1)
		c.sendPairClosed(claims.DestNodePubKey, relayproto.PairClosedReasonRefused)
		return
	}
	if _, err := c.srv.router.addOrRenewPair(c, adm); err != nil {
		if errors.Is(err, errPairLimit) {
			c.srv.metrics.rejectedCapacity.Add(1)
			c.srv.metrics.pairClosedPairLimit.Add(1)
			c.sendPairClosed(adm.DestNodePubKey, relayproto.PairClosedReasonPairLimit)
			return
		}
		c.requestClose(relayproto.CloseReasonNormal)
		return
	}
	ack, err := relayproto.EncodePairAdmitted(relayproto.PairAdmittedFrame{
		DestNodePubKey: adm.DestNodePubKey,
		SessionMaxUnix: adm.SessionMax,
	})
	if err != nil || !c.queues.enqueueControl(ack) {
		c.requestClose(relayproto.CloseReasonTimeout)
	}
}

func (c *relayConn) writeLoop() {
	defer c.closeSocket()

	timer := time.NewTimer(c.srv.lim.keepaliveInterval)
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(c.srv.lim.keepaliveInterval)
	}

	for {
		if c.isStopping() {
			// Drain only pending control frames (e.g. PAIR_CLOSED) before emitting
			// the final CLOSE so stale DATA_RECV frames cannot delay shutdown or replacement.
			for {
				f, ok := c.queues.dequeueControl()
				if !ok {
					break
				}
				_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.closeWriteDeadline))
				if err := relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, f); err != nil {
					return
				}
			}
			if closeFrame, err := relayproto.EncodeClose(relayproto.CloseFrame{Reason: c.finalCloseReason()}); err == nil {
				_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.closeWriteDeadline))
				_ = relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, closeFrame)
			}
			return
		}

		if item, ok := c.queues.dequeue(); ok {
			_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.writeDeadline))
			err := relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, item.frame)
			clear(item.frame.Payload)
			if err != nil {
				c.requestClose(relayproto.CloseReasonTimeout)
				return
			}
			resetTimer()
			continue
		}

		select {
		case <-c.stopCh:
			// Loop around to emit any queued control frame and final CLOSE.
		case <-c.queues.notifyCh:
		case <-timer.C:
			var opaque [relayproto.RelayPingOpaqueSize]byte
			binary.BigEndian.PutUint64(opaque[:], c.pingSeq.Add(1))
			pf, err := relayproto.EncodePing(relayproto.PingFrame{Opaque: opaque})
			if err != nil {
				return
			}
			_ = c.tlsConn.SetWriteDeadline(time.Now().Add(c.srv.lim.writeDeadline))
			if err := relayproto.WriteFrameAs(c.tlsConn, relayproto.DirectionRelayToAgent, pf); err != nil {
				c.requestClose(relayproto.CloseReasonTimeout)
				return
			}
			timer.Reset(c.srv.lim.keepaliveInterval)
		}
	}
}

func (c *relayConn) isStopping() bool {
	select {
	case <-c.stopCh:
		return true
	default:
		return false
	}
}
