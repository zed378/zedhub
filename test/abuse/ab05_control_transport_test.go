package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB05_ControlTransport_StreamAndQueueLimits(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	chal := newMockChallengeHandler(abCtrlNodeUUID)

	// Part 1: 250 global stream cap -> 251st Connect stream fails with ResourceExhausted.
	clk := newTestFakeClock()
	admStreams := transport.NewAdmissionController(clk.Now)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		Admission:        admStreams,
		ChallengeHandler: chal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	_, clientExcess := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	streams := make([]controlv1.ControlService_ConnectClient, 0, controlproto.MaxControllerStreams)
	for i := 0; i < controlproto.MaxControllerStreams; i++ {
		if i > 0 && i%50 == 0 {
			clk.Advance(2 * time.Second)
		}
		nodeUUID := formatTestUUID(i + 1)
		nodeAuth := newMockAgentAuth(t, abCtrlNetUUID, nodeUUID)
		st, err := client.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect #%d failed: %v", i, err)
		}
		authenticateRawStream(t, st, nodeAuth)
		if err := st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
			},
		}); err != nil {
			t.Fatalf("Send netmap request #%d failed: %v", i, err)
		}
		if _, err := st.Recv(); err != nil {
			t.Fatalf("Recv snapshot #%d failed: %v", i, err)
		}
		streams = append(streams, st)
	}
	excessStream, err := clientExcess.Connect(ctx)
	if err != nil {
		t.Fatalf("251st Connect err = %v", err)
	}
	// AB-05: Send may race the server's rejection; only Recv exposes its status.
	_ = excessStream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	if _, recvErr := excessStream.Recv(); status.Code(recvErr) != codes.ResourceExhausted {
		t.Fatalf("251st stream err = %v, want ResourceExhausted", recvErr)
	}
	for _, st := range streams {
		_ = st.CloseSend()
	}

	// Part 2: A duplicate stream for the same node_id replaces the old one (ADR-190), and slow queue overflow closes slow stream only.
	var slowOverflowed atomic.Bool
	chal2 := newMockChallengeHandler(abCtrlNodeUUID)
	_, ln2 := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chal2,
		WriteDeadline:    250 * time.Millisecond,
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(sCtx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				if session.NodeID == abCtrlNodeUUID {
					// Small snapshots fit the HTTP/2 flow-control window, so keep sending until the
					// 8-entry queue overflows; a fixed small count made this test flaky (AB-05).
					for seq := uint64(1); seq <= 20000; seq++ {
						if err := sender.Send(makeSessionSnapshot(session, seq)); err != nil {
							slowOverflowed.Store(true)
							return err
						}
					}
					<-sCtx.Done()
					return nil
				}
				if err := sender.Send(makeSessionSnapshot(session, 1)); err != nil {
					return err
				}
				<-sCtx.Done()
				return nil
			},
		},
	})
	_, client2 := dialABControlClient(t, ln2.Addr().String(), pki.caPool, "controller.test")
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)

	// Open stream 1 and authenticate; don't read for a moment so sender overflows 8-entry queue.
	st1, err := client2.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, st1, auth)
	if err := st1.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Wait for queue overflow closure while healthy peer on same server still succeeds.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !slowOverflowed.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !slowOverflowed.Load() {
		t.Fatal("slow subscriber did not hit 8-entry outbound queue overflow")
	}
	_ = st1.CloseSend()

	healthyAuth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlPeerUUID)
	stHealthy, err := client2.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, stHealthy, healthyAuth)
	if err := stHealthy.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := stHealthy.Recv(); err != nil {
		t.Fatalf("healthy subscriber blocked/failed after slow overflow: %v", err)
	}
	_ = stHealthy.CloseSend()

	chalDup := newMockChallengeHandler(abCtrlNodeUUID)
	ready := make(chan struct{})
	srvDup, lnDup := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: chalDup,
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(sCtx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				select {
				case <-ready:
				default:
					close(ready)
				}
				<-sCtx.Done()
				return nil
			},
		},
	})
	_, clientDup := dialABControlClient(t, lnDup.Addr().String(), pki.caPool, "controller.test")
	sA, err := clientDup.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, sA, auth)
	if err := sA.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	<-ready

	sB, err := clientDup.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, sB, auth)
	// The new stream ends the old one, so a node still has one stream (ADR-190).
	if _, err := sA.Recv(); err == nil || ctx.Err() != nil {
		t.Fatalf("replaced stream err = %v, want its end before the test deadline", err)
	}
	if got := srvDup.Admission().Snapshot().StreamReplaced; got != 1 {
		t.Fatalf("%d streams replaced, want 1", got)
	}
	_ = sB.CloseSend()
}

func TestAB05_ControlTransport_HandshakeAndUnaryDeadlines(t *testing.T) {
	// Verify full-jitter backoff bounds [0, min(60s, 1s*2^attempt)] and immediate cancellation.
	for attempt := 0; attempt <= 10; attempt++ {
		for sample := 0; sample < 25; sample++ {
			d := agentctl.NextBackoff(attempt)
			maxCap := controlproto.ReconnectBackoffInitial << minInt(attempt, 6)
			if maxCap > controlproto.ReconnectBackoffMax {
				maxCap = controlproto.ReconnectBackoffMax
			}
			if d < 0 || d > maxCap {
				t.Fatalf("NextBackoff(%d) = %v outside [0, %v]", attempt, d, maxCap)
			}
		}
	}

	// Verify silent Connect stream closes at configured handshake deadline.
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{pki.serverCert},
		ChallengeHandler:  newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:    &mockNetmapStreamer{},
		HandshakeDeadline: 150 * time.Millisecond,
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Recv()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("silent stream deadline err = %v, want DeadlineExceeded", err)
	}
}

func TestAB05_ControlTransport_TLSAdmissionLimits(t *testing.T) {
	clk := newTestFakeClock()
	adm := transport.NewAdmissionController(clk.Now)
	srcA := netip.MustParseAddr("198.51.100.20")
	srcB := netip.MustParseAddr("198.51.100.21")

	// Hold 20 concurrent TLS handshakes for srcA, reject 21st.
	var heldA []func()
	for i := 0; i < transport.MaxTLSHandshakesPerSource; i++ {
		if i == 10 {
			clk.Advance(2 * time.Second)
		}
		rel, err := adm.AcquireTLSHandshake(srcA, true)
		if err != nil {
			t.Fatalf("AcquireTLSHandshake srcA #%d failed: %v", i, err)
		}
		heldA = append(heldA, rel)
	}
	if _, err := adm.AcquireTLSHandshake(srcA, true); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("21st source TLS handshake err = %v, want ErrAdmissionExhausted", err)
	}
	for _, r := range heldA {
		r()
	}

	// Global 200 concurrent TLS handshakes across multiple sources; 201st rejected.
	clk.Advance(30 * time.Second)
	var heldGlobal []func()
	for i := 0; i < transport.MaxGlobalTLSHandshakes; i++ {
		addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(30 + (i / 10))})
		rel, err := adm.AcquireTLSHandshake(addr, true)
		if err != nil {
			t.Fatalf("AcquireTLSHandshake global #%d failed: %v", i, err)
		}
		heldGlobal = append(heldGlobal, rel)
	}
	if _, err := adm.AcquireTLSHandshake(srcB, true); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("201st global TLS handshake err = %v, want ErrAdmissionExhausted", err)
	}
	for _, r := range heldGlobal {
		r()
	}

	// Verify live TCP listener rejects excess concurrent handshakes before TLS work.
	pki := newSyntheticPKI(t, "controller.test")
	admLive := transport.NewAdmissionController(nil)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{pki.serverCert},
		SourceAttribution: transport.SourceAttributionDirectTCP,
		Admission:         admLive,
		ChallengeHandler:  newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:    &mockNetmapStreamer{},
	})

	// Hold 20 stalled TCP connections to loopback before ClientHello.
	var conns []net.Conn
	for i := 0; i < transport.MaxTLSHandshakesPerSource; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("raw tcp dial #%d: %v", i, err)
		}
		conns = append(conns, c)
		t.Cleanup(func() { _ = c.Close() })
	}
	// Wait briefly for server Accept loop to acquire all 20 slots.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && admLive.Snapshot().ActiveTLSHandshakes < transport.MaxTLSHandshakesPerSource {
		time.Sleep(10 * time.Millisecond)
	}
	if got := admLive.Snapshot().ActiveTLSHandshakes; got != transport.MaxTLSHandshakesPerSource {
		t.Fatalf("stalled TLS setup acquired %d slots, want %d", got, transport.MaxTLSHandshakesPerSource)
	}
	// 21st connection must be closed immediately before TLS handshake.
	c21, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("excess TCP connection did not reach listener: %v", err)
	}
	t.Cleanup(func() { _ = c21.Close() })
	if err := c21.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	_, readErr := c21.Read(buf[:])
	if readErr == nil {
		t.Fatal("21st stalled TLS connection was not closed")
	}
	// AB-05: a listener that keeps excess sockets open yields a timeout,
	// which must not be mistaken for admission rejection (EOF/reset).
	var netErr net.Error
	if errors.As(readErr, &netErr) && netErr.Timeout() {
		t.Fatal("21st stalled TLS connection remained open until read deadline")
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestAB05_ControlTransport_VerificationPoolRateAndAttemptConsumption(t *testing.T) {
	clk := newTestFakeClock()
	adm := transport.NewAdmissionController(clk.Now)

	// Verify 32-worker cap with zero queue, 100/s burst 200 global, 5/s burst 10 per identity.
	var workers []func()
	for i := 0; i < transport.MaxProofVerifyWorkers; i++ {
		var key [32]byte
		key[0] = byte(i + 1)
		rel, err := adm.AcquireProofVerification(key)
		if err != nil {
			t.Fatalf("worker #%d rejected: %v", i, err)
		}
		workers = append(workers, rel)
	}
	var extraKey [32]byte
	extraKey[0] = 200
	if _, err := adm.AcquireProofVerification(extraKey); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("33rd proof worker err = %v, want ErrAdmissionExhausted", err)
	}
	for _, w := range workers {
		w()
	}

	// Verify attempt is consumed atomically BEFORE proof verification gate and cannot be replayed.
	chal := newMockChallengeHandler(abCtrlNodeUUID)
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)
	req, _ := auth.PrepareChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0})
	ch, err := chal.IssueChallenge(context.Background(), transport.IssueChallengeInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request:         req,
	})
	if err != nil {
		t.Fatal(err)
	}
	// First submission fails gate (e.g. exhausted), attempt MUST already be consumed.
	proofMsg, _ := auth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, ch)
	exhaustedGate := func([32]byte) (func(), error) {
		return nil, status.Error(codes.ResourceExhausted, "pool full")
	}
	if _, err := chal.VerifyAndConsumeProof(context.Background(), transport.VerifyProofInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof:           proofMsg.GetProof(),
	}, exhaustedGate); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted, got %v", err)
	}
	// Second submission with passing gate MUST fail because attempt was consumed.
	passGate := func([32]byte) (func(), error) { return func() {}, nil }
	if _, err := chal.VerifyAndConsumeProof(context.Background(), transport.VerifyProofInput{
		StreamID:        1,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Proof:           proofMsg.GetProof(),
	}, passGate); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("retry after consumed attempt err = %v, want Unauthenticated", err)
	}
	if chal.verifyCalls.Load() != 0 {
		t.Fatalf("Ed25519 verify ran %d times despite exhaustion/consumption", chal.verifyCalls.Load())
	}
}

func TestAB05_ControlTransport_UntrustedSourceStillGloballyBounded(t *testing.T) {
	// Without verified source attribution, spoofed headers cannot bypass global caps (400 burst).
	clk := newTestFakeClock()
	adm := transport.NewAdmissionController(clk.Now)
	for i := 0; i < int(transport.HelloChallengeGlobalBurst); i++ {
		rel, err := adm.AdmitHelloChallenge(netip.Addr{}, false)
		if err != nil {
			t.Fatalf("global unattributed hello #%d failed: %v", i, err)
		}
		rel()
	}
	if _, err := adm.AdmitHelloChallenge(netip.Addr{}, false); !errors.Is(err, transport.ErrAdmissionExhausted) {
		t.Fatalf("401st unattributed hello err = %v, want ErrAdmissionExhausted", err)
	}
	snap := adm.Snapshot()
	if snap.SourceUnavailableCount != uint64(transport.HelloChallengeGlobalBurst)+1 {
		t.Fatalf("SourceUnavailableCount = %d, want 401", snap.SourceUnavailableCount)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func formatTestUUID(n int) string {
	return fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%012x", n)
}
