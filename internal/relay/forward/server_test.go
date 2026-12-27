package forward

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	testRelayID      = "11111111-1111-4111-8111-111111111111"
	testControllerID = "ctrl-test-1"
	testNetA         = "22222222-2222-4222-8222-222222222222"
	testNetB         = "33333333-3333-4333-8333-333333333333"
	testNodeA        = "44444444-4444-4444-8444-444444444444"
	testNodeB        = "55555555-5555-4555-8555-555555555555"
	testNodeC        = "66666666-6666-4666-8666-666666666666"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testNode struct {
	id        string
	networkID string
	machPub   [relaytoken.PublicKeySize]byte
	machPriv  ed25519.PrivateKey
	wgPub     [relayproto.RelayNodePubKeySize]byte
}

func newTestNode(t *testing.T, id, netID string, wgSeed byte) testNode {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var mp [relaytoken.PublicKeySize]byte
	copy(mp[:], pub)
	var wp [relayproto.RelayNodePubKeySize]byte
	wp[0] = wgSeed
	wp[1] = 0x42
	wp[31] = wgSeed ^ 0xA5
	return testNode{id: id, networkID: netID, machPub: mp, machPriv: priv, wgPub: wp}
}

func makeTestCert(t *testing.T, serial int64) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "relay-1.zhlab.test"},
		DNSNames:     []string{"relay-1.zhlab.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, pool
}

type testEnv struct {
	t          *testing.T
	clock      *testClock
	ctrlPub    [relaytoken.PublicKeySize]byte
	ctrlPriv   ed25519.PrivateKey
	verifier   *relaytoken.Verifier
	cert       tls.Certificate
	roots      *x509.CertPool
	srv        *Server
	cancel     context.CancelFunc
	runDone    chan struct{}
	eventsMu   sync.Mutex
	events     []Event
	rev        uint64
	nodeA      testNode
	nodeB      testNode
	nodeC      testNode
	nodeOtherN testNode
}

func newTestEnv(t *testing.T, lim limits, loadState bool) *testEnv {
	t.Helper()
	return newTestEnvOn(t, lim, loadState, nil)
}

// newTestEnvOn uses ln when it is set, or a loopback TCP listener.
func newTestEnvOn(t *testing.T, lim limits, loadState bool, ln net.Listener) *testEnv {
	t.Helper()
	clock := newTestClock()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var cp [relaytoken.PublicKeySize]byte
	copy(cp[:], pub)
	v := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(clock.Now))
	cert, roots := makeTestCert(t, 1)

	env := &testEnv{
		t:          t,
		clock:      clock,
		ctrlPub:    cp,
		ctrlPriv:   priv,
		verifier:   v,
		cert:       cert,
		roots:      roots,
		runDone:    make(chan struct{}),
		nodeA:      newTestNode(t, testNodeA, testNetA, 1),
		nodeB:      newTestNode(t, testNodeB, testNetA, 2),
		nodeC:      newTestNode(t, testNodeC, testNetA, 3),
		nodeOtherN: newTestNode(t, testNodeB, testNetB, 4),
	}

	if loadState {
		env.setState(nil, nil)
	}

	cfg := Config{
		Listener: ln,
		TLSCert:  cert,
		RelayID:  testRelayID,
		Verifier: v,
		Now:      clock.Now,
		OnEvent: func(ev Event) {
			env.eventsMu.Lock()
			env.events = append(env.events, ev)
			env.eventsMu.Unlock()
		},
	}
	if ln == nil {
		cfg.Addrs = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}
	}
	srv, err := openWithLimits(cfg, lim, true)
	if err != nil {
		t.Fatalf("openWithLimits: %v", err)
	}
	env.srv = srv
	ctx, cancel := context.WithCancel(context.Background())
	env.cancel = cancel
	go func() {
		defer close(env.runDone)
		_ = srv.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-env.runDone
	})
	return env
}

func (e *testEnv) setState(blocks []relaytoken.BlockEntry, compromised [][relaytoken.KeyIDSize]byte) {
	e.t.Helper()
	e.rev++
	keys := []relaytoken.VerificationKey{
		{KeyID: relaytoken.KeyID(e.ctrlPub), PublicKey: e.ctrlPub},
	}
	if len(compromised) > 0 {
		// Compromised key must not remain in Keys (Verifier.SetState rejects overlap).
		keys = nil
	}
	err := e.verifier.SetState(relaytoken.State{
		Revision:        e.rev,
		RelayID:         testRelayID,
		ControllerID:    testControllerID,
		Keys:            keys,
		Blocks:          blocks,
		CompromisedKeys: compromised,
	})
	if err != nil {
		e.t.Fatalf("SetState: %v", err)
	}
	if e.srv != nil {
		e.srv.OnStateUpdate()
	}
}

func (e *testEnv) signToken(src, dst testNode, relayID, ctrlID string, ttlSec, sessionSec int64, signer ed25519.PrivateKey) []byte {
	e.t.Helper()
	var tid [relaytoken.TokenIDSize]byte
	if _, err := rand.Read(tid[:]); err != nil {
		e.t.Fatalf("rand token id: %v", err)
	}
	nowUnix := e.clock.Now().UTC().Unix()
	claims := relaytoken.Claims{
		Version:             relaytoken.Version,
		TokenID:             tid,
		ControllerID:        ctrlID,
		RelayID:             relayID,
		NetworkID:           src.networkID,
		SourceNodeID:        src.id,
		SourceMachinePubKey: src.machPub,
		SourceNodePubKey:    src.wgPub,
		DestNodeID:          dst.id,
		DestNodePubKey:      dst.wgPub,
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            nowUnix,
		NotBefore:           nowUnix,
		ExpiresAt:           nowUnix + ttlSec,
		SessionMax:          nowUnix + sessionSec,
	}
	tok, err := claims.Sign(signer)
	if err != nil {
		e.t.Fatalf("claims.Sign: %v", err)
	}
	raw, ok := tok.Bytes()
	if !ok {
		e.t.Fatal("token bytes missing")
	}
	return raw
}

func (e *testEnv) addr() string {
	return e.srv.Addrs()[0].String()
}

func (e *testEnv) dialTLS(alpn []string, maxVer uint16, cache tls.ClientSessionCache) (*tls.Conn, error) {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         maxVer,
		ServerName:         "relay-1.zhlab.test",
		RootCAs:            e.roots,
		NextProtos:         alpn,
		ClientSessionCache: cache,
	}
	d := &net.Dialer{Timeout: 3 * time.Second}
	return tls.DialWithDialer(d, "tcp", e.addr(), cfg)
}

func (e *testEnv) hello(conn *tls.Conn) (relayproto.ServerHelloFrame, [relayproto.RelayEKMSize]byte, error) {
	f, err := relayproto.EncodeClientHello(relayproto.ClientHelloFrame{
		MinMajor: 1, MaxMajor: 1, MinMinor: 0, MaxMinor: 0,
	})
	if err != nil {
		return relayproto.ServerHelloFrame{}, [relayproto.RelayEKMSize]byte{}, err
	}
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, f); err != nil {
		return relayproto.ServerHelloFrame{}, [relayproto.RelayEKMSize]byte{}, err
	}
	rf, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitHello, relayproto.DirectionRelayToAgent)
	if err != nil {
		return relayproto.ServerHelloFrame{}, [relayproto.RelayEKMSize]byte{}, err
	}
	if rf.Type == relayproto.FrameTypeClose {
		return relayproto.ServerHelloFrame{}, [relayproto.RelayEKMSize]byte{}, errors.New("unexpected close")
	}
	sh, err := relayproto.DecodeServerHello(rf.Payload)
	if err != nil {
		return relayproto.ServerHelloFrame{}, [relayproto.RelayEKMSize]byte{}, err
	}
	ekm, err := relayproto.ExportRelayEKM(conn.ConnectionState())
	return sh, ekm, err
}

func (e *testEnv) authConn(src, dst testNode, tokenWire []byte, signer ed25519.PrivateKey) (*tls.Conn, relayproto.Frame, error) {
	conn, err := e.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		return nil, relayproto.Frame{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	sh, ekm, err := e.hello(conn)
	if err != nil {
		_ = conn.Close()
		return nil, relayproto.Frame{}, err
	}
	sig, err := relayproto.SignProof(signer, relayproto.ProofTranscriptParams{
		SelectedMajor: sh.SelectedMajor,
		SelectedMinor: sh.SelectedMinor,
		EKM:           ekm,
		ServerNonce:   sh.ServerNonce,
		RelayID:       testRelayID,
		NetworkID:     src.networkID,
		SourceNodeID:  src.id,
		TokenSHA256:   sha256.Sum256(tokenWire),
	})
	if err != nil {
		_ = conn.Close()
		return nil, relayproto.Frame{}, err
	}
	af, err := relayproto.EncodeClientAuth(relayproto.ClientAuthFrame{TokenWire: tokenWire, ProofSig: sig})
	if err != nil {
		_ = conn.Close()
		return nil, relayproto.Frame{}, err
	}
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionAgentToRelay, af); err != nil {
		_ = conn.Close()
		return nil, relayproto.Frame{}, err
	}
	resp, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
	if err != nil {
		_ = conn.Close()
		return nil, relayproto.Frame{}, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, resp, nil
}

func (e *testEnv) mustAuth(src, dst testNode) *tls.Conn {
	e.t.Helper()
	tok := e.signToken(src, dst, testRelayID, testControllerID, 300, 3600, e.ctrlPriv)
	conn, resp, err := e.authConn(src, dst, tok, src.machPriv)
	if err != nil {
		e.t.Fatalf("authConn failed: %v", err)
	}
	if resp.Type != relayproto.FrameTypeServerAuthOK {
		_ = conn.Close()
		e.t.Fatalf("expected SERVER_AUTH_OK, got type %v", resp.Type)
	}
	e.t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func expectClose(t *testing.T, conn *tls.Conn, phase relayproto.Phase, want relayproto.CloseReason) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := relayproto.ReadFrameFrom(conn, phase, relayproto.DirectionRelayToAgent)
	if err != nil {
		t.Fatalf("expected CLOSE(%d), read err: %v", want, err)
	}
	if f.Type != relayproto.FrameTypeClose {
		t.Fatalf("expected CLOSE(%d), got frame type %v", want, f.Type)
	}
	cf, err := relayproto.DecodeClose(f.Payload)
	if err != nil {
		t.Fatalf("DecodeClose: %v", err)
	}
	if cf.Reason != want {
		t.Fatalf("CLOSE reason = %d, want %d", cf.Reason, want)
	}
}

func TestRelayForward_TLS13ALPNAndNoTickets(t *testing.T) {
	lim := defaultLimits()
	lim.handshakeDeadline = 150 * time.Millisecond
	env := newTestEnv(t, lim, true)

	// TLS 1.2 must be rejected.
	if c, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS12, nil); err == nil {
		_ = c.Close()
		t.Fatal("TLS 1.2 connection unexpectedly succeeded")
	}

	// Wrong ALPN must be rejected.
	if c, err := env.dialTLS([]string{"h2"}, tls.VersionTLS13, nil); err == nil {
		_ = c.Close()
		t.Fatal("wrong ALPN unexpectedly succeeded")
	}

	// Missing ALPN must be rejected (Go server would otherwise allow empty ALPN).
	if c, err := env.dialTLS(nil, tls.VersionTLS13, nil); err == nil {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 1)
		_, rerr := c.Read(buf)
		_ = c.Close()
		if rerr == nil {
			t.Fatal("missing ALPN was not closed by server")
		}
	}

	// Session tickets must be disabled so exporter binding uses a fresh ephemeral session.
	cache := tls.NewLRUClientSessionCache(8)
	c1, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, cache)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = c1.Read(make([]byte, 1))
	_ = c1.Close()

	c2, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, cache)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	if c2.ConnectionState().DidResume {
		_ = c2.Close()
		t.Fatal("TLS 1.3 session resumed; SessionTicketsDisabled must be true")
	}
	// Handshake deadline must close idle pre-auth client.
	expectClose(t, c2, relayproto.PhaseWaitHello, relayproto.CloseReasonTimeout)
	_ = c2.Close()

	// Unsupported CLIENT_HELLO version returns CLOSE(unsupported_version).
	c3, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatalf("dial c3: %v", err)
	}
	badHello, _ := relayproto.EncodeClientHello(relayproto.ClientHelloFrame{MinMajor: 2, MaxMajor: 2, MinMinor: 0, MaxMinor: 0})
	_ = relayproto.WriteFrameAs(c3, relayproto.DirectionAgentToRelay, badHello)
	expectClose(t, c3, relayproto.PhaseWaitHello, relayproto.CloseReasonUnsupportedVersion)
	_ = c3.Close()

	// Pre-auth PING must be rejected (OD-P205-10).
	c4, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatalf("dial c4: %v", err)
	}
	ping, _ := relayproto.EncodePing(relayproto.PingFrame{})
	_ = relayproto.WriteFrameAs(c4, relayproto.DirectionAgentToRelay, ping)
	expectClose(t, c4, relayproto.PhaseWaitHello, relayproto.CloseReasonProtocolError)
	_ = c4.Close()

	// Oversized header must be rejected before body read.
	c5, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatalf("dial c5: %v", err)
	}
	_, _ = c5.Write([]byte{relayproto.RelayFrameVersion, byte(relayproto.FrameTypeDataSend), 0xFF, 0xFF})
	expectClose(t, c5, relayproto.PhaseWaitHello, relayproto.CloseReasonProtocolError)
	_ = c5.Close()
}

func TestRelayForward_HandshakeConcurrencyCap(t *testing.T) {
	lim := defaultLimits()
	lim.maxConcurrentHSPerIP = 2
	lim.maxConcurrentHSGlobal = 2
	lim.handshakeDeadline = 2 * time.Second
	env := newTestEnv(t, lim, true)

	c1, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil)
	if err != nil {
		t.Fatalf("c2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	// 3rd pre-auth connection must be closed before TLS handshake completes.
	if c3, err := env.dialTLS([]string{relayproto.RelayALPN}, tls.VersionTLS13, nil); err == nil {
		_ = c3.Close()
		t.Fatal("3rd concurrent handshake allowed past cap=2")
	}
	if env.srv.Stats().RejectedCapacity == 0 {
		t.Fatal("expected RejectedCapacity > 0")
	}
}

func TestRelayForward_AuthProofAndStaleState(t *testing.T) {
	// Start with NO state loaded: must refuse with CLOSE(state_stale).
	env := newTestEnv(t, defaultLimits(), false)
	tok := env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	conn, resp, err := env.authConn(env.nodeA, env.nodeB, tok, env.nodeA.machPriv)
	if err != nil {
		t.Fatalf("unloaded state authConn err: %v", err)
	}
	_ = conn.Close()
	if resp.Type != relayproto.FrameTypeClose {
		t.Fatalf("expected CLOSE on unloaded state, got %v", resp.Type)
	}
	cf, _ := relayproto.DecodeClose(resp.Payload)
	if cf.Reason != relayproto.CloseReasonStateStale {
		t.Fatalf("unloaded state CLOSE reason = %d, want StateStale", cf.Reason)
	}

	// Load state; bad proof must fail with CLOSE(auth_failed) AND NOT consume token_id.
	env.setState(nil, nil)
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	badConn, badResp, err := env.authConn(env.nodeA, env.nodeB, tok, wrongPriv)
	if err != nil {
		t.Fatalf("bad proof authConn err: %v", err)
	}
	_ = badConn.Close()
	bcf, _ := relayproto.DecodeClose(badResp.Payload)
	if bcf.Reason != relayproto.CloseReasonAuthFailed {
		t.Fatalf("bad proof CLOSE reason = %d, want AuthFailed", bcf.Reason)
	}
	if env.srv.Stats().RejectedProof != 1 {
		t.Fatalf("RejectedProof = %d, want 1", env.srv.Stats().RejectedProof)
	}

	// Same token with legitimate key MUST now succeed (SC-P205-04).
	goodConn, goodResp, err := env.authConn(env.nodeA, env.nodeB, tok, env.nodeA.machPriv)
	if err != nil {
		t.Fatalf("valid proof retry err: %v", err)
	}
	defer func() { _ = goodConn.Close() }()
	if goodResp.Type != relayproto.FrameTypeServerAuthOK {
		t.Fatalf("valid retry expected SERVER_AUTH_OK, got %v", goodResp.Type)
	}

	// Replay of the same token must fail with identical CLOSE(auth_failed).
	replayConn, replayResp, err := env.authConn(env.nodeA, env.nodeB, tok, env.nodeA.machPriv)
	if err != nil {
		t.Fatalf("replay authConn err: %v", err)
	}
	_ = replayConn.Close()
	rcf, _ := relayproto.DecodeClose(replayResp.Payload)
	if rcf.Reason != relayproto.CloseReasonAuthFailed {
		t.Fatalf("replay CLOSE reason = %d, want AuthFailed", rcf.Reason)
	}

	// Wrong signing key, wrong relay ID, wrong controller ID all look identical on wire.
	_, rogueCtrl, _ := ed25519.GenerateKey(rand.Reader)
	refusals := [][]byte{
		env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 3600, rogueCtrl),
		env.signToken(env.nodeA, env.nodeB, "99999999-9999-4999-8999-999999999999", testControllerID, 300, 3600, env.ctrlPriv),
		env.signToken(env.nodeA, env.nodeB, testRelayID, "other-ctrl", 300, 3600, env.ctrlPriv),
	}
	for i, rt := range refusals {
		rc, rr, err := env.authConn(env.nodeA, env.nodeB, rt, env.nodeA.machPriv)
		if err != nil {
			t.Fatalf("refusal %d err: %v", i, err)
		}
		_ = rc.Close()
		f, _ := relayproto.DecodeClose(rr.Payload)
		if f.Reason != relayproto.CloseReasonAuthFailed {
			t.Fatalf("refusal %d reason = %d, want AuthFailed", i, f.Reason)
		}
	}

	// Advance clock past MaxStateAge (5 min); every new auth gets CLOSE(state_stale).
	env.clock.Advance(relaytoken.MaxStateAge + time.Second)
	staleTok := env.signToken(env.nodeB, env.nodeA, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	sc, sr, err := env.authConn(env.nodeB, env.nodeA, staleTok, env.nodeB.machPriv)
	if err != nil {
		t.Fatalf("stale state authConn err: %v", err)
	}
	_ = sc.Close()
	scf, _ := relayproto.DecodeClose(sr.Payload)
	if scf.Reason != relayproto.CloseReasonStateStale {
		t.Fatalf("stale CLOSE reason = %d, want StateStale", scf.Reason)
	}
	if got := env.srv.Stats().RejectedStateStale; got != 2 {
		t.Fatalf("RejectedStateStale = %d, want 2", got)
	}
}

func TestRelayForward_BothDirectionsAndSameNetwork(t *testing.T) {
	env := newTestEnv(t, defaultLimits(), true)

	connA := env.mustAuth(env.nodeA, env.nodeB)
	connB := env.mustAuth(env.nodeB, env.nodeC) // B has NOT admitted B->A yet
	connOtherNet := env.mustAuth(env.nodeOtherN, env.nodeA)

	canary := append([]byte("SYNTHETIC-CIPHERTEXT-CANARY-0123"), bytes.Repeat([]byte{0xCC}, 32)...)
	sendA, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeB.wgPub, Ciphertext: canary})
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendA); err != nil {
		t.Fatalf("sendA: %v", err)
	}

	// ADR-178: A's pair is enough. B gets the packet before it admits B->A.
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	first, err := relayproto.ReadFrameFrom(connB, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || first.Type != relayproto.FrameTypeDataRecv {
		t.Fatalf("B did not receive the first packet: err=%v type=%v", err, first.Type)
	}
	// B itself cannot send to A without its own pair, and gets no answer.
	sendBA, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeA.wgPub, Ciphertext: canary})
	if err := relayproto.WriteFrameAs(connB, relayproto.DirectionAgentToRelay, sendBA); err != nil {
		t.Fatalf("sendBA: %v", err)
	}
	// A must NOT receive any offline/unadmitted notification (OD-P205-12).
	_ = connA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err == nil {
		t.Fatal("A received unexpected response frame")
	}
	if env.srv.Stats().DroppedPairNotAdmitted == 0 {
		t.Fatal("expected DroppedPairNotAdmitted > 0")
	}

	// Now B admits B->A.
	tokBA := env.signToken(env.nodeB, env.nodeA, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	admitBA, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: tokBA})
	if err := relayproto.WriteFrameAs(connB, relayproto.DirectionAgentToRelay, admitBA); err != nil {
		t.Fatalf("admitBA: %v", err)
	}
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	ackBA, err := relayproto.ReadFrameFrom(connB, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || ackBA.Type != relayproto.FrameTypePairAdmitted {
		t.Fatalf("expected PAIR_ADMITTED, got err=%v type=%v", err, ackBA.Type)
	}

	// Now A->B succeeds with SrcNodePubKey overwritten to authenticated A.
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendA); err != nil {
		t.Fatalf("sendA 2: %v", err)
	}
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	recvB, err := relayproto.ReadFrameFrom(connB, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || recvB.Type != relayproto.FrameTypeDataRecv {
		t.Fatalf("expected DATA_RECV on B, got err=%v type=%v", err, recvB.Type)
	}
	dr, err := relayproto.DecodeDataRecv(recvB.Payload)
	if err != nil {
		t.Fatalf("DecodeDataRecv: %v", err)
	}
	if dr.SrcNodePubKey != env.nodeA.wgPub {
		t.Fatalf("SrcNodePubKey mismatch")
	}
	if !bytes.Equal(dr.Ciphertext, canary) {
		t.Fatalf("ciphertext modified in transit")
	}

	// Different network node with same dest NodeID must NOT receive anything.
	_ = connOtherNet.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := relayproto.ReadFrameFrom(connOtherNet, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err == nil {
		t.Fatal("node in another network received packet")
	}

	// Offline peer C: A admits A->C and sends; must drop silently with DroppedDstOffline.
	tokAC := env.signToken(env.nodeA, env.nodeC, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	admitAC, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: tokAC})
	_ = relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, admitAC)
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	ackAC, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || ackAC.Type != relayproto.FrameTypePairAdmitted {
		t.Fatalf("expected PAIR_ADMITTED for A->C, got err=%v type=%v", err, ackAC.Type)
	}
	sendAC, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeC.wgPub, Ciphertext: canary})
	_ = relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendAC)
	_ = connA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err == nil {
		t.Fatal("A received offline oracle frame for C")
	}
	if env.srv.Stats().DroppedDstOffline == 0 {
		t.Fatal("expected DroppedDstOffline > 0")
	}

	// AB-09 / AB-21: canary and identifiers never appear in events.
	env.eventsMu.Lock()
	defer env.eventsMu.Unlock()
	for _, ev := range env.events {
		if strings.Contains(ev.Reason, "CANARY") || strings.Contains(ev.Reason, testNodeA) || strings.Contains(ev.Reason, testNetA) {
			t.Fatalf("identifier leaked in event: %+v", ev)
		}
	}
}

func TestRelayForward_PairRenewExpiryAndRevocation(t *testing.T) {
	lim := defaultLimits()
	lim.revocationSweepInterval = 25 * time.Millisecond
	env := newTestEnv(t, lim, true)

	// Authenticate A with short session_max=300s (valid for 300s).
	tokA := env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 300, env.ctrlPriv)
	connA, respA, err := env.authConn(env.nodeA, env.nodeB, tokA, env.nodeA.machPriv)
	if err != nil || respA.Type != relayproto.FrameTypeServerAuthOK {
		t.Fatalf("authA failed: err=%v type=%v", err, respA.Type)
	}
	defer func() { _ = connA.Close() }()

	// A refused renewal names its pair and leaves A->B open (SC-P205-06).
	_, rogueCtrl, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badTok := env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 300, rogueCtrl)
	badAdmit, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: badTok})
	_ = relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, badAdmit)
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	pcFrame, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || pcFrame.Type != relayproto.FrameTypePairClosed {
		t.Fatalf("expected PAIR_CLOSED for a refused renewal, got err=%v type=%v", err, pcFrame.Type)
	}
	pc, _ := relayproto.DecodePairClosed(pcFrame.Payload)
	if pc.Reason != relayproto.PairClosedReasonRefused || pc.DestNodePubKey != env.nodeB.wgPub {
		t.Fatalf("refused renewal: reason = %d, names pair = %t", pc.Reason, pc.DestNodePubKey == env.nodeB.wgPub)
	}
	if env.srv.Stats().PairsActive != 1 {
		t.Fatal("a refused renewal ended the open pair")
	}

	// Renew A->B with longer session_max=3600s.
	env.clock.Advance(100 * time.Second)
	renewTok := env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	renewAdmit, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: renewTok})
	_ = relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, renewAdmit)
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	ack, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || ack.Type != relayproto.FrameTypePairAdmitted {
		t.Fatalf("expected PAIR_ADMITTED on renew, got err=%v type=%v", err, ack.Type)
	}
	if env.srv.Stats().PairsActive != 1 {
		t.Fatalf("PairsActive = %d, want 1 after renewal", env.srv.Stats().PairsActive)
	}

	// Advance past original 300s deadline (no feed refresh!) — renewed pair MUST survive!
	env.clock.Advance(250 * time.Second)
	time.Sleep(60 * time.Millisecond)
	if env.srv.Stats().PairsActive != 1 {
		t.Fatalf("renewed pair expired at old deadline; PairsActive = %d", env.srv.Stats().PairsActive)
	}

	// Advance past renewed 3600s deadline even though feed is gone (no SetState called).
	env.clock.Advance(3400 * time.Second)
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	expFrame, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || expFrame.Type != relayproto.FrameTypePairClosed {
		t.Fatalf("expected PAIR_CLOSED(expired), got err=%v type=%v", err, expFrame.Type)
	}
	exp, _ := relayproto.DecodePairClosed(expFrame.Payload)
	if exp.Reason != relayproto.PairClosedReasonExpired {
		t.Fatalf("expiry reason = %d, want Expired", exp.Reason)
	}
	expectClose(t, connA, relayproto.PhaseActive, relayproto.CloseReasonNormal)

	// Revocation via OnStateUpdate closes open pair and connection immediately.
	env.setState(nil, nil)
	connA2 := env.mustAuth(env.nodeA, env.nodeB)
	env.setState([]relaytoken.BlockEntry{{
		NetworkID:     testNetA,
		NodeID:        testNodeA,
		RevokedBefore: env.clock.Now().UTC().Unix() + 10,
	}}, nil)
	_ = connA2.SetReadDeadline(time.Now().Add(time.Second))
	revFrame, err := relayproto.ReadFrameFrom(connA2, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || revFrame.Type != relayproto.FrameTypePairClosed {
		t.Fatalf("expected PAIR_CLOSED(revoked), got err=%v type=%v", err, revFrame.Type)
	}
	rev, _ := relayproto.DecodePairClosed(revFrame.Payload)
	if rev.Reason != relayproto.PairClosedReasonRevoked {
		t.Fatalf("revoked reason = %d, want Revoked", rev.Reason)
	}
	expectClose(t, connA2, relayproto.PhaseActive, relayproto.CloseReasonRevoked)
}

func TestRelayForward_DuplicateReplacesOnlyAfterAuth(t *testing.T) {
	env := newTestEnv(t, defaultLimits(), true)

	connA1 := env.mustAuth(env.nodeA, env.nodeB)
	connB := env.mustAuth(env.nodeB, env.nodeA)

	// Failed auth with bad proof MUST NOT replace connA1.
	tok := env.signToken(env.nodeA, env.nodeB, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	_, badKey, _ := ed25519.GenerateKey(rand.Reader)
	badConn, _, _ := env.authConn(env.nodeA, env.nodeB, tok, badKey)
	if badConn != nil {
		_ = badConn.Close()
	}

	// connA1 must still forward to connB.
	pkt := bytes.Repeat([]byte{0x11}, 40)
	sendA, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeB.wgPub, Ciphertext: pkt})
	if err := relayproto.WriteFrameAs(connA1, relayproto.DirectionAgentToRelay, sendA); err != nil {
		t.Fatalf("connA1 send after failed takeover: %v", err)
	}
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	if f, err := relayproto.ReadFrameFrom(connB, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err != nil || f.Type != relayproto.FrameTypeDataRecv {
		t.Fatalf("connB failed to receive from connA1: err=%v type=%v", err, f.Type)
	}

	// Valid replacement connA2 closes connA1 with CLOSE(replaced).
	connA2, resp, err := env.authConn(env.nodeA, env.nodeB, tok, env.nodeA.machPriv)
	if err != nil || resp.Type != relayproto.FrameTypeServerAuthOK {
		t.Fatalf("connA2 auth failed: err=%v type=%v", err, resp.Type)
	}
	defer func() { _ = connA2.Close() }()

	expectClose(t, connA1, relayproto.PhaseActive, relayproto.CloseReasonReplaced)
	_ = connA1.Close()

	// After connA1 finishes exiting, connA2 must still be registered and forwarding.
	time.Sleep(50 * time.Millisecond)
	if err := relayproto.WriteFrameAs(connA2, relayproto.DirectionAgentToRelay, sendA); err != nil {
		t.Fatalf("connA2 send: %v", err)
	}
	_ = connB.SetReadDeadline(time.Now().Add(time.Second))
	if f, err := relayproto.ReadFrameFrom(connB, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err != nil || f.Type != relayproto.FrameTypeDataRecv {
		t.Fatalf("connB failed to receive from connA2: err=%v type=%v", err, f.Type)
	}
	if env.srv.Stats().ConnectionsActive != 2 {
		t.Fatalf("ConnectionsActive = %d, want 2", env.srv.Stats().ConnectionsActive)
	}
}

func TestRelayForward_SlowPeerNoCrossPairBlock(t *testing.T) {
	lim := defaultLimits()
	// B must stay connected and stalled for the whole test, and the rate limit
	// of A must not drop packets for C.
	lim.writeDeadline = 30 * time.Second
	lim.pairQueueMaxPackets = 4
	lim.nodeIngressBytesPerSec, lim.nodeIngressBytesBurst = 1<<30, 1<<30
	lim.nodeIngressFPS, lim.nodeIngressFPSBurst = 1<<20, 1<<20
	lim.globalIngressBytesPerSec, lim.globalIngressBytesBurst = 1<<30, 1<<30
	lim.globalIngressFPS, lim.globalIngressFPSBurst = 1<<20, 1<<20
	env := newTestEnv(t, lim, true)

	connA := env.mustAuth(env.nodeA, env.nodeB)
	connB := env.mustAuth(env.nodeB, env.nodeA)
	connC := env.mustAuth(env.nodeC, env.nodeA)

	// Also admit A->C.
	tokAC := env.signToken(env.nodeA, env.nodeC, testRelayID, testControllerID, 300, 3600, env.ctrlPriv)
	admitAC, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: tokAC})
	_ = relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, admitAC)
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	ack, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || ack.Type != relayproto.FrameTypePairAdmitted {
		t.Fatalf("admit A->C failed: err=%v type=%v", err, ack.Type)
	}

	// Never read from connB.
	bigPkt := bytes.Repeat([]byte{0x55}, 1500)
	sendB, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeB.wgPub, Ciphertext: bigPkt})
	sendC, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: env.nodeC.wgPub, Ciphertext: bytes.Repeat([]byte{0x66}, 64)})

	// Socket buffers can hold several megabytes. B counts as stalled only when
	// the relay keeps dropping its packets.
	for i := 0; env.srv.Stats().DroppedPairQueueFull < 100; i++ {
		if i == 40_000 {
			t.Fatal("slow receiver B never stalled")
		}
		if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendB); err != nil {
			t.Fatalf("fill B: %v", err)
		}
	}

	var recvC atomic.Int64
	// C's own queue also holds four packets. More in flight would drop when the
	// host is busy, which says nothing about B.
	inFlightC := make(chan struct{}, lim.pairQueueMaxPackets)
	doneC := make(chan struct{})
	go func() {
		defer close(doneC)
		for range 10 {
			_ = connC.SetReadDeadline(time.Now().Add(2 * time.Second))
			f, err := relayproto.ReadFrameFrom(connC, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
			if err != nil || f.Type != relayproto.FrameTypeDataRecv {
				return
			}
			recvC.Add(1)
			<-inFlightC
		}
	}()

	for i := range 200 {
		if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendB); err != nil {
			t.Fatalf("sendB %d failed (sender blocked by slow B?): %v", i, err)
		}
		if i%20 == 0 {
			select {
			case inFlightC <- struct{}{}:
			case <-doneC:
				t.Fatalf("healthy receiver C stopped after %d packets while B was stalled", recvC.Load())
			}
			if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, sendC); err != nil {
				t.Fatalf("sendC %d failed: %v", i, err)
			}
		}
	}

	<-doneC
	if recvC.Load() != 10 {
		t.Fatalf("healthy receiver C got %d/10 packets while B was stalled", recvC.Load())
	}
	_ = connB.Close()
}

func TestRelayForward_PingPongDeadPeerAndKeepalive(t *testing.T) {
	lim := defaultLimits()
	lim.keepaliveInterval = 50 * time.Millisecond
	lim.deadPeerTimeout = 180 * time.Millisecond
	env := newTestEnv(t, lim, true)

	connA := env.mustAuth(env.nodeA, env.nodeB)

	opaque := [relayproto.RelayPingOpaqueSize]byte{1, 2, 3, 4, 5, 6, 7, 8}
	pf, _ := relayproto.EncodePing(relayproto.PingFrame{Opaque: opaque})
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, pf); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	f, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || f.Type != relayproto.FrameTypePong {
		t.Fatalf("expected PONG, got err=%v type=%v", err, f.Type)
	}
	pong, _ := relayproto.DecodePong(f.Payload)
	if pong.Opaque != opaque {
		t.Fatalf("PONG opaque mismatch")
	}

	// Stay idle: relay must send PING after keepaliveInterval.
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	kf, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || kf.Type != relayproto.FrameTypePing {
		t.Fatalf("expected relay keepalive PING, got err=%v type=%v", err, kf.Type)
	}

	// Never reply: relay must close dead peer after deadPeerTimeout.
	for {
		_ = connA.SetReadDeadline(time.Now().Add(time.Second))
		nf, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("expected close after deadPeerTimeout, got err=%v", err)
		}
		if nf.Type == relayproto.FrameTypeClose {
			cf, _ := relayproto.DecodeClose(nf.Payload)
			if cf.Reason != relayproto.CloseReasonTimeout {
				t.Fatalf("dead peer CLOSE reason = %d, want Timeout", cf.Reason)
			}
			break
		}
	}
}

func TestRelayForward_TLSReloadAndShutdown(t *testing.T) {
	beforeG := runtime.NumGoroutine()
	lim := defaultLimits()
	lim.writeDeadline = 2 * time.Second
	lim.closeWriteDeadline = 500 * time.Millisecond
	env := newTestEnv(t, lim, true)

	connA := env.mustAuth(env.nodeA, env.nodeB)

	// Mismatched cert/key must fail and retain previous cert.
	cert2, roots2 := makeTestCert(t, 2)
	cert3, _ := makeTestCert(t, 3)
	badCert := tls.Certificate{Certificate: cert2.Certificate, PrivateKey: cert3.PrivateKey}
	if err := env.srv.ReloadTLS(badCert); err == nil {
		t.Fatal("ReloadTLS accepted mismatched cert/key")
	}

	// Valid reload: new handshakes use cert2, existing connA stays alive.
	if err := env.srv.ReloadTLS(cert2); err != nil {
		t.Fatalf("ReloadTLS valid cert2: %v", err)
	}
	cNew, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", env.addr(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: "relay-1.zhlab.test",
		RootCAs:    roots2,
		NextProtos: []string{relayproto.RelayALPN},
	})
	if err != nil {
		t.Fatalf("new handshake against reloaded cert2 failed: %v", err)
	}
	_ = cNew.Close()

	// connA is still open and responsive to PING.
	pf, _ := relayproto.EncodePing(relayproto.PingFrame{})
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, pf); err != nil {
		t.Fatalf("connA died after TLS reload: %v", err)
	}
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	if f, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent); err != nil || f.Type != relayproto.FrameTypePong {
		t.Fatalf("connA PONG after TLS reload failed: err=%v type=%v", err, f.Type)
	}

	// Close must return well within WriteDeadline, send CLOSE(shutdown), and leak no goroutines.
	start := time.Now()
	if err := env.srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > lim.writeDeadline {
		t.Fatalf("Close took %v, exceeded WriteDeadline %v", elapsed, lim.writeDeadline)
	}
	expectClose(t, connA, relayproto.PhaseActive, relayproto.CloseReasonShutdown)
	_ = connA.Close()
	<-env.runDone

	// Allow brief scheduling settle for goroutine exit.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeG+1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: before=%d after=%d", beforeG, runtime.NumGoroutine())
}

type pipeListener struct {
	mu     sync.Mutex
	closed bool
	ch     chan net.Conn
	done   chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn, 8), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.mu.Unlock()
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

func (l *pipeListener) dial() net.Conn {
	c, s := net.Pipe()
	l.ch <- s
	return c
}

// sendPipeAuth sends CLIENT_AUTH over an unbuffered pipe and leaves the answer
// unread, so the relay blocks in its write of SERVER_AUTH_OK.
func (e *testEnv) sendPipeAuth(ln *pipeListener, src, dst testNode) *tls.Conn {
	e.t.Helper()
	tc := tls.Client(ln.dial(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: "relay-1.zhlab.test",
		RootCAs:    e.roots,
		NextProtos: []string{relayproto.RelayALPN},
	})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tc.Handshake(); err != nil {
		e.t.Fatalf("pipe handshake: %v", err)
	}
	sh, ekm, err := e.hello(tc)
	if err != nil {
		e.t.Fatalf("pipe hello: %v", err)
	}
	tok := e.signToken(src, dst, testRelayID, testControllerID, 300, 3600, e.ctrlPriv)
	sig, err := relayproto.SignProof(src.machPriv, relayproto.ProofTranscriptParams{
		SelectedMajor: sh.SelectedMajor,
		SelectedMinor: sh.SelectedMinor,
		EKM:           ekm,
		ServerNonce:   sh.ServerNonce,
		RelayID:       testRelayID,
		NetworkID:     src.networkID,
		SourceNodeID:  src.id,
		TokenSHA256:   sha256.Sum256(tok),
	})
	if err != nil {
		e.t.Fatalf("SignProof: %v", err)
	}
	af, _ := relayproto.EncodeClientAuth(relayproto.ClientAuthFrame{TokenWire: tok, ProofSig: sig})
	if err := relayproto.WriteFrameAs(tc, relayproto.DirectionAgentToRelay, af); err != nil {
		e.t.Fatalf("WriteFrameAs CLIENT_AUTH: %v", err)
	}
	return tc
}

// A pair that ends while SERVER_AUTH_OK is still being written must reach the
// agent with its reason, not as a bare disconnect.
func TestRelayForward_PairEndsWhileAuthOKIsWritten(t *testing.T) {
	ln := newPipeListener()
	env := newTestEnvOn(t, defaultLimits(), true, ln)
	conn := env.sendPipeAuth(ln, env.nodeA, env.nodeB)
	defer func() { _ = conn.Close() }()
	for i := 0; env.srv.Stats().ConnectionsActive != 1; i++ {
		if i == 200 {
			t.Fatal("connection was not registered")
		}
		time.Sleep(5 * time.Millisecond)
	}
	env.setState(nil, [][relaytoken.KeyIDSize]byte{relaytoken.KeyID(env.ctrlPub)})
	env.srv.router.sweep()

	f, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
	if err != nil || f.Type != relayproto.FrameTypeServerAuthOK {
		t.Fatalf("expected SERVER_AUTH_OK, got err=%v type=%v", err, f.Type)
	}
	f, err = relayproto.ReadFrameFrom(conn, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || f.Type != relayproto.FrameTypePairClosed {
		t.Fatalf("expected PAIR_CLOSED, got err=%v type=%v", err, f.Type)
	}
	expectClose(t, conn, relayproto.PhaseActive, relayproto.CloseReasonRevoked)
}

func TestRelayForward_ConfigValidation(t *testing.T) {
	cert, _ := makeTestCert(t, 10)
	v := relaytoken.NewVerifier()
	ln := newPipeListener()
	defer func() { _ = ln.Close() }()

	cases := []struct {
		name string
		cfg  Config
	}{
		{"nil verifier", Config{Listener: ln, TLSCert: cert, RelayID: testRelayID}},
		{"bad relay id", Config{Listener: ln, TLSCert: cert, RelayID: "not-a-uuid", Verifier: v}},
		{"neither listener nor addrs", Config{TLSCert: cert, RelayID: testRelayID, Verifier: v}},
		{"both listener and addrs", Config{Listener: ln, Addrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")}, TLSCert: cert, RelayID: testRelayID, Verifier: v}},
		{"empty cert", Config{Listener: ln, RelayID: testRelayID, Verifier: v}},
	}
	for _, tc := range cases {
		if srv, err := Open(tc.cfg); err == nil {
			_ = srv.Close()
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestRelayForward_CtxCancelBlockedWriter(t *testing.T) {
	beforeG := runtime.NumGoroutine()
	clock := newTestClock()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var cp [relaytoken.PublicKeySize]byte
	copy(cp[:], pub)
	v := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(clock.Now))
	if err := v.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      testRelayID,
		ControllerID: testControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: relaytoken.KeyID(cp), PublicKey: cp}},
	}); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	cert, roots := makeTestCert(t, 20)
	ln := newPipeListener()

	lim := defaultLimits()
	lim.writeDeadline = 2 * time.Second
	lim.closeWriteDeadline = 200 * time.Millisecond
	srv, err := openWithLimits(Config{
		Listener: ln,
		TLSCert:  cert,
		RelayID:  testRelayID,
		Verifier: v,
		Now:      clock.Now,
	}, lim, true)
	if err != nil {
		t.Fatalf("openWithLimits: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- srv.Run(ctx)
	}()

	nodeA := newTestNode(t, testNodeA, testNetA, 11)
	nodeB := newTestNode(t, testNodeB, testNetA, 12)
	env := &testEnv{t: t, clock: clock, ctrlPub: cp, ctrlPriv: priv, verifier: v, roots: roots}

	authPipe := func(src, dst testNode) *tls.Conn {
		tc := env.sendPipeAuth(ln, src, dst)
		resp, err := relayproto.ReadFrameFrom(tc, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
		if err != nil || resp.Type != relayproto.FrameTypeServerAuthOK {
			t.Fatalf("pipe auth failed: err=%v type=%v", err, resp.Type)
		}
		_ = tc.SetDeadline(time.Time{})
		return tc
	}

	connA := authPipe(nodeA, nodeB)
	connB := authPipe(nodeB, nodeA)
	defer func() { _ = connA.Close() }()
	defer func() { _ = connB.Close() }()

	// Send one packet to B without B ever reading: B's writer blocks on net.Pipe().
	pkt := bytes.Repeat([]byte{0x44}, 64)
	ds, _ := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: nodeB.wgPub, Ciphertext: pkt})
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, ds); err != nil {
		t.Fatalf("send on pipe: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	// Cancelling ctx must unblock the stalled writer and return well within WriteDeadline.
	start := time.Now()
	cancel()
	select {
	case err := <-runDone:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(lim.writeDeadline):
		t.Fatalf("Run did not return within WriteDeadline %v after ctx cancel", lim.writeDeadline)
	}
	if elapsed := time.Since(start); elapsed > lim.writeDeadline {
		t.Fatalf("shutdown took %v, exceeded WriteDeadline %v", elapsed, lim.writeDeadline)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeG+1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak after blocked-writer cancel: before=%d after=%d", beforeG, runtime.NumGoroutine())
}

func TestAB08_RelayForward_PairAdmitOfAnotherNodeClosesConnection(t *testing.T) {
	env := newTestEnv(t, defaultLimits(), true)
	connA := env.mustAuth(env.nodeA, env.nodeB)
	tok := env.signToken(env.nodeC, env.nodeB, testRelayID, testControllerID, 300, 300, env.ctrlPriv)
	admit, _ := relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: tok})
	if err := relayproto.WriteFrameAs(connA, relayproto.DirectionAgentToRelay, admit); err != nil {
		t.Fatal(err)
	}
	expectClose(t, connA, relayproto.PhaseActive, relayproto.CloseReasonAuthFailed)
}

func TestRelayForward_CompromisedKeyEndsPair(t *testing.T) {
	env := newTestEnv(t, defaultLimits(), true)
	connA := env.mustAuth(env.nodeA, env.nodeB)
	env.setState(nil, [][relaytoken.KeyIDSize]byte{relaytoken.KeyID([32]byte(env.ctrlPriv.Public().(ed25519.PublicKey)))})
	_ = connA.SetReadDeadline(time.Now().Add(time.Second))
	f, err := relayproto.ReadFrameFrom(connA, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
	if err != nil || f.Type != relayproto.FrameTypePairClosed {
		t.Fatalf("expected PAIR_CLOSED, got err=%v type=%v", err, f.Type)
	}
	if pc, _ := relayproto.DecodePairClosed(f.Payload); pc.Reason != relayproto.PairClosedReasonKeyCompromised {
		t.Fatalf("reason = %d, want KeyCompromised", pc.Reason)
	}
	expectClose(t, connA, relayproto.PhaseActive, relayproto.CloseReasonRevoked)
}

// flakyListener fails the first accepts, as a process without free file
// descriptors does.
type flakyListener struct {
	net.Listener
	failures atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, errors.New("synthetic accept failure")
	}
	return l.Listener.Accept()
}

func TestRelayForward_AcceptFailureIsNotFinal(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flakyListener{Listener: inner}
	ln.failures.Store(3)
	cert, _ := makeTestCert(t, 7)
	srv, err := Open(Config{Listener: ln, TLSCert: cert, RelayID: testRelayID, Verifier: relaytoken.NewVerifier()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Run(ctx) }()
	defer func() { cancel(); <-done }()

	conn, err := net.DialTimeout("tcp", inner.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// #nosec G402 -- synthetic certificate; only the completed handshake counts.
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{relayproto.RelayALPN}})
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("relay is deaf after temporary accept failures: %v", err)
	}
}
