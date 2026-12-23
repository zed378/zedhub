package relayclient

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	testControllerID = "controller.zhlab.test"
	testRelayIDStr   = "55555555-5555-4555-8555-555555555555"
	testNetworkID    = "11111111-1111-4111-8111-111111111111"
	testSrcNodeID    = "22222222-2222-4222-8222-222222222222"
	testPeerBID      = "33333333-3333-4333-8333-333333333333"
	testPeerCID      = "44444444-4444-4444-8444-444444444444"
	testRelayHost    = "relay-1.zhlab.test"
)

var (
	testRelayIDBytes = [16]byte{0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x45, 0x55, 0x85, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55}
	testSrcWGKey     = filled32(0x11)
	testPeerBWGKey   = filled32(0x22)
	testPeerCWGKey   = filled32(0x33)
	testUnadmittedK  = filled32(0x44)
)

func filled32(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func makeTestCerts(t *testing.T, dnsName string) (*x509.CertPool, tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic-relay-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	rootPool := x509.NewCertPool()
	rootPool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert := tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}

	otherCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &otherCAKey.PublicKey, otherCAKey)
	if err != nil {
		t.Fatal(err)
	}
	otherCert, err := x509.ParseCertificate(otherDER)
	if err != nil {
		t.Fatal(err)
	}
	otherPool := x509.NewCertPool()
	otherPool.AddCert(otherCert)
	return rootPool, leafCert, otherPool
}

type testProofSigner struct {
	priv ed25519.PrivateKey
	pub  [32]byte
}

func newTestProofSigner(t *testing.T, seedByte byte) *testProofSigner {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &testProofSigner{priv: priv, pub: pub}
}

func (s *testProofSigner) SignRelayProof(p relayproto.ProofTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignProof(s.priv, p)
}

type fakeTokenFetcher struct {
	mu           sync.Mutex
	ctrlPriv     ed25519.PrivateKey
	ctrlPub      [32]byte
	srcMachPub   [32]byte
	peerKeys     map[string][32]byte
	calls        int
	issuedTokens []relaytoken.Token
	failErr      error
	refusePeer   map[string]bool
	sessionTTL   int64
	tokenTTL     int64
	relayIDOver  string
	now          func() time.Time
}

func newFakeTokenFetcher(t *testing.T, srcMachPub [32]byte) *fakeTokenFetcher {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = 0xA0 + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [32]byte
	copy(pub[:], priv.Public().(ed25519.PublicKey))
	return &fakeTokenFetcher{
		ctrlPriv:   priv,
		ctrlPub:    pub,
		srcMachPub: srcMachPub,
		peerKeys: map[string][32]byte{
			testPeerBID: testPeerBWGKey,
			testPeerCID: testPeerCWGKey,
		},
		refusePeer: make(map[string]bool),
		sessionTTL: 300,
		tokenTTL:   300,
		now:        time.Now,
	}
}

func (f *fakeTokenFetcher) RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failErr != nil {
		return nil, f.failErr
	}
	out := make([]relaytoken.Token, len(destNodeIDs))
	nowSec := f.now().UTC().Unix()
	for i, peerID := range destNodeIDs {
		if f.refusePeer[peerID] {
			continue
		}
		peerKey, ok := f.peerKeys[peerID]
		if !ok {
			continue
		}
		var tokID [relaytoken.TokenIDSize]byte
		if _, err := rand.Read(tokID[:]); err != nil {
			return nil, err
		}
		targetRelay := relayID
		if f.relayIDOver != "" {
			targetRelay = f.relayIDOver
		}
		tokTTL := f.tokenTTL
		if tokTTL <= 0 {
			tokTTL = 300
		}
		sessTTL := f.sessionTTL
		if sessTTL < tokTTL {
			sessTTL = tokTTL
		}
		claims := relaytoken.Claims{
			Version:             relaytoken.Version,
			KeyID:               relaytoken.KeyID(f.ctrlPub),
			TokenID:             tokID,
			ControllerID:        testControllerID,
			RelayID:             targetRelay,
			NetworkID:           testNetworkID,
			SourceNodeID:        testSrcNodeID,
			SourceMachinePubKey: f.srcMachPub,
			SourceNodePubKey:    testSrcWGKey,
			DestNodeID:          peerID,
			DestNodePubKey:      peerKey,
			TransportScope:      relaytoken.TransportScopeTCPTLS,
			IssuedAt:            nowSec,
			NotBefore:           nowSec,
			ExpiresAt:           nowSec + tokTTL,
			SessionMax:          nowSec + sessTTL,
		}
		tok, err := claims.Sign(f.ctrlPriv)
		if err != nil {
			return nil, err
		}
		out[i] = tok
		f.issuedTokens = append(f.issuedTokens, tok)
	}
	return out, nil
}

func (f *fakeTokenFetcher) setFail(err error) {
	f.mu.Lock()
	f.failErr = err
	f.mu.Unlock()
}

func (f *fakeTokenFetcher) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeTokenFetcher) allTokensZeroed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, tok := range f.issuedTokens {
		if b, ok := tok.Bytes(); ok {
			for _, v := range b {
				if v != 0 {
					return false
				}
			}
		}
	}
	return true
}

func (f *fakeTokenFetcher) verifierState() relaytoken.State {
	return relaytoken.State{
		Revision:     1,
		RelayID:      testRelayIDStr,
		ControllerID: testControllerID,
		Keys: []relaytoken.VerificationKey{{
			KeyID:     relaytoken.KeyID(f.ctrlPub),
			PublicKey: f.ctrlPub,
		}},
	}
}

type fakeRelayServer struct {
	ln           net.Listener
	port         uint32
	tlsCfg       *tls.Config
	verifier     *relaytoken.Verifier
	relayID      string
	closeOnAuth  *relayproto.CloseReason
	closeOnHello *relayproto.CloseReason
	refuseAdmit  map[[32]byte]relayproto.PairClosedReason
	sessionMaxFn func() int64

	mu         sync.Mutex
	conns      int
	activeConn *tls.Conn
	connClosed chan struct{}
	received   []relayproto.DataSendFrame
	authCount  int
	admitCount int
	pongCh     chan relayproto.PongFrame
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func startFakeRelayServer(t *testing.T, tlsCfg *tls.Config, state relaytoken.State) *fakeRelayServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	v := relaytoken.NewVerifier()
	if err := v.SetState(state); err != nil {
		t.Fatal(err)
	}
	s := &fakeRelayServer{
		ln:          ln,
		port:        uint32(addr.Port),
		tlsCfg:      tlsCfg,
		verifier:    v,
		relayID:     state.RelayID,
		refuseAdmit: make(map[[32]byte]relayproto.PairClosedReason),
		pongCh:      make(chan relayproto.PongFrame, 4),
		stopCh:      make(chan struct{}),
		connClosed:  make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.close)
	return s
}

func (s *fakeRelayServer) close() {
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}
	_ = s.ln.Close()
	s.mu.Lock()
	if s.activeConn != nil {
		_ = s.activeConn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *fakeRelayServer) entry() *controlv1.RelayEntry {
	return &controlv1.RelayEntry{
		RelayId:       testRelayIDStr,
		Hostname:      testRelayHost,
		TlsServerName: testRelayHost,
		TcpPort:       s.port,
		Addresses:     []string{"127.0.0.1"},
	}
}

func (s *fakeRelayServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		tc := c.(*tls.Conn)
		s.mu.Lock()
		s.conns++
		s.activeConn = tc
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { _ = tc.Close() }()
			s.serveConn(tc)
		}()
	}
}

func (s *fakeRelayServer) serveConn(tc *tls.Conn) {
	if err := tc.Handshake(); err != nil {
		return
	}
	cs := tc.ConnectionState()
	ekm, err := relayproto.ExportRelayEKM(cs)
	if err != nil {
		return
	}

	f, err := relayproto.ReadFrameFrom(tc, relayproto.PhaseWaitHello, relayproto.DirectionAgentToRelay)
	if err != nil {
		return
	}
	if f.Type == relayproto.FrameTypeClose {
		return
	}
	hello, err := relayproto.DecodeClientHello(f.Payload)
	if err != nil {
		return
	}
	selMajor, selMinor, err := relayproto.NegotiateRelayVersion(hello)
	if err != nil {
		return
	}
	if s.closeOnHello != nil {
		cf, _ := relayproto.EncodeClose(relayproto.CloseFrame{Reason: *s.closeOnHello})
		_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, cf)
		return
	}

	var nonce [relayproto.RelayServerNonceSize]byte
	_, _ = rand.Read(nonce[:])
	shf, _ := relayproto.EncodeServerHello(relayproto.ServerHelloFrame{
		SelectedMajor: selMajor,
		SelectedMinor: selMinor,
		ServerNonce:   nonce,
		RelayID:       s.relayID,
	})
	if err := relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, shf); err != nil {
		return
	}

	af, err := relayproto.ReadFrameFrom(tc, relayproto.PhaseWaitAuth, relayproto.DirectionAgentToRelay)
	if err != nil || af.Type != relayproto.FrameTypeClientAuth {
		return
	}
	auth, err := relayproto.DecodeClientAuth(af.Payload)
	if err != nil {
		return
	}
	if s.closeOnAuth != nil {
		cf, _ := relayproto.EncodeClose(relayproto.CloseFrame{Reason: *s.closeOnAuth})
		_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, cf)
		return
	}

	tokHash := sha256.Sum256(auth.TokenWire)
	adm, err := s.verifier.AdmitWithProof(auth.TokenWire, time.Now(), func(c relaytoken.Claims) error {
		return relayproto.VerifyProof(c.SourceMachinePubKey, relayproto.ProofTranscriptParams{
			SelectedMajor: selMajor,
			SelectedMinor: selMinor,
			EKM:           ekm,
			ServerNonce:   nonce,
			RelayID:       s.relayID,
			NetworkID:     c.NetworkID,
			SourceNodeID:  c.SourceNodeID,
			TokenSHA256:   tokHash,
		}, auth.ProofSig)
	})
	if err != nil {
		cf, _ := relayproto.EncodeClose(relayproto.CloseFrame{Reason: relayproto.CloseReasonAuthFailed})
		_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, cf)
		return
	}

	s.mu.Lock()
	s.authCount++
	s.mu.Unlock()

	sessMax := adm.SessionMax
	if s.sessionMaxFn != nil {
		sessMax = s.sessionMaxFn()
	}
	okf, _ := relayproto.EncodeServerAuthOK(relayproto.ServerAuthOKFrame{
		DestNodePubKey: adm.DestNodePubKey,
		SessionMaxUnix: sessMax,
	})
	if err := relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, okf); err != nil {
		return
	}
	connID := adm.Identity()

	for {
		fr, err := relayproto.ReadFrameFrom(tc, relayproto.PhaseActive, relayproto.DirectionAgentToRelay)
		if err != nil {
			return
		}
		switch fr.Type {
		case relayproto.FrameTypeClose:
			return
		case relayproto.FrameTypePing:
			pf, err := relayproto.DecodePing(fr.Payload)
			if err != nil {
				return
			}
			pong, _ := relayproto.EncodePong(relayproto.PongFrame(pf))
			_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, pong)
		case relayproto.FrameTypePong:
			pf, err := relayproto.DecodePong(fr.Payload)
			if err != nil {
				return
			}
			select {
			case s.pongCh <- pf:
			default:
			}
		case relayproto.FrameTypePairAdmit:
			pa, err := relayproto.DecodePairAdmit(fr.Payload)
			if err != nil {
				return
			}
			padm, err := s.verifier.AdmitPair(pa.TokenWire, time.Now(), connID)
			if err != nil {
				cf, _ := relayproto.EncodeClose(relayproto.CloseFrame{Reason: relayproto.CloseReasonAuthFailed})
				_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, cf)
				return
			}
			s.mu.Lock()
			s.admitCount++
			reason, refuse := s.refuseAdmit[padm.DestNodePubKey]
			s.mu.Unlock()
			if refuse {
				pc, _ := relayproto.EncodePairClosed(relayproto.PairClosedFrame{
					DestNodePubKey: padm.DestNodePubKey,
					Reason:         reason,
				})
				_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, pc)
				continue
			}
			sm := padm.SessionMax
			if s.sessionMaxFn != nil {
				sm = s.sessionMaxFn()
			}
			paf, _ := relayproto.EncodePairAdmitted(relayproto.PairAdmittedFrame{
				DestNodePubKey: padm.DestNodePubKey,
				SessionMaxUnix: sm,
			})
			_ = relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, paf)
		case relayproto.FrameTypeDataSend:
			df, err := relayproto.DecodeDataSend(fr.Payload)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.received = append(s.received, df)
			s.mu.Unlock()
		}
	}
}

func (s *fakeRelayServer) sendDataRecv(srcKey [32]byte, pkt []byte) error {
	s.mu.Lock()
	tc := s.activeConn
	s.mu.Unlock()
	if tc == nil {
		return errors.New("no active conn")
	}
	f, err := relayproto.EncodeDataRecv(relayproto.DataRecvFrame{
		SrcNodePubKey: srcKey,
		Ciphertext:    pkt,
	})
	if err != nil {
		return err
	}
	return relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, f)
}

func (s *fakeRelayServer) sendPing(opaque [8]byte) error {
	s.mu.Lock()
	tc := s.activeConn
	s.mu.Unlock()
	if tc == nil {
		return errors.New("no active conn")
	}
	f, err := relayproto.EncodePing(relayproto.PingFrame{Opaque: opaque})
	if err != nil {
		return err
	}
	return relayproto.WriteFrameAs(tc, relayproto.DirectionRelayToAgent, f)
}

func (s *fakeRelayServer) dropActiveConn() {
	s.mu.Lock()
	tc := s.activeConn
	s.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
}

func (s *fakeRelayServer) stats() (conns, auths, admits int, recv []relayproto.DataSendFrame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]relayproto.DataSendFrame, len(s.received))
	copy(cp, s.received)
	return s.conns, s.authCount, s.admitCount, cp
}

func localDialer(port uint32) func(context.Context, string, string) (net.Conn, error) {
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func makePacket(tag byte, size int) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = tag
	}
	return out
}

func TestRelayClient_TLS13AndALPN(t *testing.T) {
	roots, leaf, otherRoots := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x10)
	fetcher := newFakeTokenFetcher(t, signer.pub)

	cases := []struct {
		name      string
		tlsCfg    *tls.Config
		rootCAs   *x509.CertPool
		sni       string
		wantErr   error
		plaintext bool
	}{
		{
			name:    "tls12-rejected",
			tlsCfg:  &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, NextProtos: []string{relayproto.RelayALPN}},
			rootCAs: roots,
			sni:     testRelayHost,
			wantErr: ErrTLSFailed,
		},
		{
			name:    "wrong-alpn-rejected",
			tlsCfg:  &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}},
			rootCAs: roots,
			sni:     testRelayHost,
			wantErr: ErrTLSFailed,
		},
		{
			name:    "wrong-sni-rejected",
			tlsCfg:  &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{relayproto.RelayALPN}},
			rootCAs: roots,
			sni:     "other.zhlab.test",
			wantErr: ErrTLSFailed,
		},
		{
			name:    "untrusted-ca-rejected",
			tlsCfg:  &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{relayproto.RelayALPN}},
			rootCAs: otherRoots,
			sni:     testRelayHost,
			wantErr: ErrTLSFailed,
		},
		{
			name:      "plaintext-rejected",
			plaintext: true,
			rootCAs:   roots,
			sni:       testRelayHost,
			wantErr:   ErrTLSFailed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var port uint32
			if tc.plaintext {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = ln.Close() }()
				port = uint32(ln.Addr().(*net.TCPAddr).Port)
				go func() {
					c, err := ln.Accept()
					if err == nil {
						_, _ = io.WriteString(c, "NOT-TLS")
						_ = c.Close()
					}
				}()
			} else {
				srv := startFakeRelayServer(t, tc.tlsCfg, fetcher.verifierState())
				port = srv.port
			}

			c, err := New(Config{
				NetworkID:    testNetworkID,
				SourceNodeID: testSrcNodeID,
				TokenFetcher: fetcher,
				ProofSigner:  signer,
				RootCAs:      tc.rootCAs,
				Dialer:       localDialer(port),
				DialTimeout:  2 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			entry := &controlv1.RelayEntry{
				RelayId:       testRelayIDStr,
				Hostname:      testRelayHost,
				TlsServerName: tc.sni,
				TcpPort:       port,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err = c.EnsurePair(ctx, entry, testPeerBWGKey, testPeerBID)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("EnsurePair() error = %v, want %v", err, tc.wantErr)
			}
			c.Close()
			if !fetcher.allTokensZeroed() {
				t.Fatal("issued token was not zeroed after TLS failure")
			}
		})
	}
}

func startTestProxy(t *testing.T, statusCode int, targetAddr string, recordTarget *atomic.Value) *control.ProxyConfig {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			cc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer func() { _ = clientConn.Close() }()
				buf := make([]byte, 0, 1024)
				var one [1]byte
				for len(buf) < 4096 {
					n, err := clientConn.Read(one[:])
					if err != nil {
						return
					}
					buf = append(buf, one[:n]...)
					if bytes.HasSuffix(buf, []byte("\r\n\r\n")) {
						break
					}
				}
				line, _, _ := strings.Cut(string(buf), "\r\n")
				parts := strings.Split(line, " ")
				if len(parts) >= 2 && recordTarget != nil {
					recordTarget.Store(parts[1])
				}
				if statusCode != http.StatusOK {
					_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 %d Proxy Error\r\n\r\n", statusCode)
					return
				}
				upstream, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer func() { _ = upstream.Close() }()
				_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(upstream, clientConn)
				}()
				go func() {
					defer wg.Done()
					_, _ = io.Copy(clientConn, upstream)
				}()
				wg.Wait()
			}(cc)
		}
	}()
	ap := netip.MustParseAddrPort(ln.Addr().String())
	raw := []byte(fmt.Sprintf(`{"url":"http://%s"}`, ap.String()))
	pcfg, err := control.ParseProxyConfig(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return pcfg
}

func TestRelayClient_HTTPConnectNoDirectFallback(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x20)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	t.Run("connect-tunnel-succeeds", func(t *testing.T) {
		var seenTarget atomic.Value
		proxyCfg := startTestProxy(t, http.StatusOK, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(srv.port))), &seenTarget)
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Proxy:        proxyCfg,
			// Must be ignored when Proxy != nil (AB-10).
			Dialer: func(context.Context, string, string) (net.Conn, error) {
				t.Error("direct dialer must never be called when proxy is set")
				return nil, errors.New("direct forbidden")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
			t.Fatalf("EnsurePair via proxy error = %v", err)
		}
		wantTarget := net.JoinHostPort(testRelayHost, strconv.Itoa(int(srv.port)))
		if got, _ := seenTarget.Load().(string); got != wantTarget {
			t.Fatalf("CONNECT target = %q, want %q", got, wantTarget)
		}
	})

	t.Run("proxy-failure-never-falls-back-direct", func(t *testing.T) {
		beforeConns, _, _, _ := srv.stats()
		proxyCfg := startTestProxy(t, http.StatusProxyAuthRequired, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(srv.port))), nil)
		directCalled := atomic.Bool{}
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Proxy:        proxyCfg,
			Dialer: func(context.Context, string, string) (net.Conn, error) {
				directCalled.Store(true)
				return nil, errors.New("direct forbidden")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID)
		if !errors.Is(err, ErrProxyFailed) {
			t.Fatalf("EnsurePair() error = %v, want %v", err, ErrProxyFailed)
		}
		if directCalled.Load() {
			t.Fatal("direct dialer was called after proxy failure")
		}
		afterConns, _, _, _ := srv.stats()
		if afterConns != beforeConns {
			t.Fatalf("relay received direct connection after proxy failure: before=%d after=%d", beforeConns, afterConns)
		}
		c.Close()
		if !fetcher.allTokensZeroed() {
			t.Fatal("token was not zeroed after proxy failure")
		}
	})
}

func TestRelayClient_OneConnManyPairsAndTokenZeroing(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x30)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	cfg := Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	}
	if fmt.Sprint(cfg) != diag.Redacted {
		t.Fatalf("Config must redact formatting, got %q", fmt.Sprint(cfg))
	}

	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Compile-time check: SendPacket matches wg.RelaySender signature.
	var _ wg.RelaySender = c.SendPacket

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("EnsurePair(B) error = %v", err)
	}
	if err := c.EnsurePair(ctx, srv.entry(), testPeerCWGKey, testPeerCID); err != nil {
		t.Fatalf("EnsurePair(C) error = %v", err)
	}
	if c.ConnectionState(testRelayIDBytes) != StateConnected {
		t.Fatalf("state = %q, want %q", c.ConnectionState(testRelayIDBytes), StateConnected)
	}

	conns, auths, admits, _ := srv.stats()
	if conns != 1 || auths != 1 || admits != 1 {
		t.Fatalf("expected 1 conn / 1 CLIENT_AUTH / 1 PAIR_ADMIT, got conns=%d auths=%d admits=%d", conns, auths, admits)
	}

	// SendPacket must copy pkt before returning.
	pkt := makePacket(0x5A, 64)
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, pkt); err != nil {
		t.Fatalf("SendPacket(B) error = %v", err)
	}
	pkt[0] = 0xEE
	pktC := makePacket(0x7C, 48)
	if err := c.SendPacket(testRelayIDBytes, testPeerCWGKey, pktC); err != nil {
		t.Fatalf("SendPacket(C) error = %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, _, _, recv := srv.stats()
		if len(recv) == 2 {
			if recv[0].DestNodePubKey != testPeerBWGKey || recv[0].Ciphertext[0] != 0x5A {
				t.Fatalf("first packet mutated or wrong dst: key=%x first=%x", recv[0].DestNodePubKey[:2], recv[0].Ciphertext[0])
			}
			if recv[1].DestNodePubKey != testPeerCWGKey || recv[1].Ciphertext[0] != 0x7C {
				t.Fatalf("second packet wrong dst: key=%x first=%x", recv[1].DestNodePubKey[:2], recv[1].Ciphertext[0])
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _, _, recv := srv.stats()
	if len(recv) != 2 {
		t.Fatalf("expected 2 forwarded packets, got %d", len(recv))
	}

	// Verify SendPacket refuses unadmitted peer and invalid packet sizes.
	if err := c.SendPacket(testRelayIDBytes, testUnadmittedK, makePacket(1, 32)); !errors.Is(err, ErrPairNotAdmitted) {
		t.Fatalf("expected ErrPairNotAdmitted, got %v", err)
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(1, 31)); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for short pkt, got %v", err)
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(1, 1501)); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for oversized pkt, got %v", err)
	}

	// Verify mismatched SERVER_HELLO relay_id fails closed and zeroes token.
	t.Run("server-hello-relay-id-mismatch", func(t *testing.T) {
		st := fetcher.verifierState()
		otherID := "66666666-6666-4666-8666-666666666666"
		srvMismatch := startFakeRelayServer(t, &tls.Config{
			Certificates: []tls.Certificate{leaf},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{relayproto.RelayALPN},
		}, st)
		srvMismatch.relayID = otherID
		c2, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Dialer:       localDialer(srvMismatch.port),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		err = c2.EnsurePair(ctx, srvMismatch.entry(), testPeerBWGKey, testPeerBID)
		if !errors.Is(err, ErrProtocolError) {
			t.Fatalf("expected ErrProtocolError on relay_id mismatch, got %v", err)
		}
		c2.Close()
		if !fetcher.allTokensZeroed() {
			t.Fatal("token was not zeroed on relay_id mismatch")
		}
	})
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed after CLIENT_AUTH and PAIR_ADMIT")
	}
}

func TestRelayClient_PairAdmitRenewAndRefusedRenewal(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x40)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	// Force short session_max so renewal triggers immediately in the test.
	var seq atomic.Int32
	srv.sessionMaxFn = func() int64 {
		n := seq.Add(1)
		if n <= 2 {
			return time.Now().Add(2 * time.Second).UTC().Unix()
		}
		return time.Now().Add(600 * time.Second).UTC().Unix()
	}

	var jitterCalled atomic.Int32
	var expiringCalled atomic.Int32
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
		RenewMargin:  2 * time.Second,
		RenewJitter: func(maxJ time.Duration) time.Duration {
			jitterCalled.Add(1)
			return maxJ / 4
		},
		OnPairExpiring: func(relayID [16]byte, peerKey [32]byte, _ time.Time) {
			expiringCalled.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("EnsurePair(B) error = %v", err)
	}
	if err := c.EnsurePair(ctx, srv.entry(), testPeerCWGKey, testPeerCID); err != nil {
		t.Fatalf("EnsurePair(C) error = %v", err)
	}

	// Refuse peer C's renewal; peer B must renew and stay alive.
	srv.mu.Lock()
	srv.refuseAdmit[testPeerCWGKey] = relayproto.PairClosedReasonRefused
	srv.mu.Unlock()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		errC := c.SendPacket(testRelayIDBytes, testPeerCWGKey, makePacket(0xCC, 32))
		errB := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(0xBB, 32))
		_, _, admits, _ := srv.stats()
		if errors.Is(errC, ErrPairNotAdmitted) && errB == nil && admits >= 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerCWGKey, makePacket(0xCC, 32)); !errors.Is(err, ErrPairNotAdmitted) {
		t.Fatalf("refused renewal pair C should be closed, got %v", err)
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(0xBB, 32)); err != nil {
		t.Fatalf("healthy pair B must stay admitted after peer C renewal refusal, got %v", err)
	}
	if jitterCalled.Load() == 0 {
		t.Fatal("expected RenewJitter to be invoked")
	}
	if expiringCalled.Load() == 0 {
		t.Fatal("expected OnPairExpiring to be invoked")
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("renewal tokens were not zeroed")
	}
}

func TestRelayClient_ReconnectAndControllerOutage(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x50)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	var backoffCaps []time.Duration
	var backoffMu sync.Mutex
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
		BackoffJitter: func(capDur time.Duration) time.Duration {
			backoffMu.Lock()
			backoffCaps = append(backoffCaps, capDur)
			backoffMu.Unlock()
			return 15 * time.Millisecond
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("initial EnsurePair error = %v", err)
	}
	initialCalls := fetcher.callCount()

	// Controller outage while connection is active: admitted pair continues.
	fetcher.setFail(errors.New("controller unreachable"))
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(0x21, 32)); err != nil {
		t.Fatalf("admitted pair must continue during controller outage, got %v", err)
	}

	// Drop connection while controller is unreachable: relay must NOT be dialed again.
	beforeConns, beforeAuths, _, _ := srv.stats()
	srv.dropActiveConn()

	time.Sleep(150 * time.Millisecond)
	if c.ConnectionState(testRelayIDBytes) == StateConnected {
		t.Fatal("lost connection must stay down while controller is unreachable")
	}
	afterOutageConns, afterOutageAuths, _, _ := srv.stats()
	if afterOutageConns != beforeConns || afterOutageAuths != beforeAuths {
		t.Fatalf("relay was dialed without a token during controller outage: conns %d->%d auths %d->%d", beforeConns, afterOutageConns, beforeAuths, afterOutageAuths)
	}
	if fetcher.callCount() <= initialCalls {
		t.Fatal("expected reconnect loop to attempt fetching a fresh token")
	}

	// Controller recovers: reconnect succeeds with a fresh token.
	fetcher.setFail(nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c.ConnectionState(testRelayIDBytes) == StateConnected {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if c.ConnectionState(testRelayIDBytes) != StateConnected {
		t.Fatalf("expected reconnect after controller recovery, state=%s", c.ConnectionState(testRelayIDBytes))
	}
	finalConns, finalAuths, _, _ := srv.stats()
	if finalConns != beforeConns+1 || finalAuths != beforeAuths+1 {
		t.Fatalf("expected exactly one new authenticated connection, conns %d->%d auths %d->%d", beforeConns, finalConns, beforeAuths, finalAuths)
	}
	backoffMu.Lock()
	if len(backoffCaps) == 0 {
		backoffMu.Unlock()
		t.Fatal("expected full-jitter backoff hook to be called on reconnect")
	}
	backoffMu.Unlock()
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed across reconnect")
	}
}

func TestRelayClient_InboundFilterAndDropNewest(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x60)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	c, err := New(Config{
		NetworkID:         testNetworkID,
		SourceNodeID:      testSrcNodeID,
		TokenFetcher:      fetcher,
		ProofSigner:       signer,
		RootCAs:           roots,
		Dialer:            localDialer(srv.port),
		InboundQueueSize:  2,
		OutboundQueueSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatal(err)
	}

	// Unadmitted peer key must be dropped and counted.
	if err := srv.sendDataRecv(testUnadmittedK, makePacket(0xEE, 32)); err != nil {
		t.Fatal(err)
	}
	// Send 3 packets for admitted peer B into a capacity-2 queue; 3rd must drop.
	for _, tag := range []byte{0x01, 0x02, 0x03} {
		if err := srv.sendDataRecv(testPeerBWGKey, makePacket(tag, 32)); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && c.DroppedInbound() < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := c.DroppedInbound(); got != 2 {
		t.Fatalf("DroppedInbound = %d, want 2 (1 unadmitted + 1 queue overflow)", got)
	}

	p1 := <-c.Packets()
	p2 := <-c.Packets()
	if p1.RelayID != testRelayIDBytes || p1.PeerKey != testPeerBWGKey || p1.Data[0] != 0x01 {
		t.Fatalf("unexpected first packet: relay=%x peer=%x tag=%x", p1.RelayID[:2], p1.PeerKey[:2], p1.Data[0])
	}
	if p2.Data[0] != 0x02 {
		t.Fatalf("drop-newest violated: second packet tag=%x, want 0x02", p2.Data[0])
	}
	select {
	case extra := <-c.Packets():
		t.Fatalf("unexpected extra packet delivered: tag=%x", extra.Data[0])
	default:
	}

	// Closing pair B stops delivery and closes the last-pair connection cleanly.
	c.ClosePair(testRelayIDBytes, testPeerBWGKey)
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(0x04, 32)); !errors.Is(err, ErrNotConnected) && !errors.Is(err, ErrPairNotAdmitted) {
		t.Fatalf("expected closed pair send refusal, got %v", err)
	}
}

func TestRelayClient_CloseReasonsAndKeepalive(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x70)
	fetcher := newFakeTokenFetcher(t, signer.pub)

	reasons := []struct {
		name      string
		reason    relayproto.CloseReason
		wantErr   error
		wantState ConnState
	}{
		{"state-stale", relayproto.CloseReasonStateStale, ErrStateStale, StateFailed},
		{"auth-failed", relayproto.CloseReasonAuthFailed, ErrAuthFailed, StateAuthRefused},
		{"rate-limited", relayproto.CloseReasonRateLimited, ErrCapacity, StateFailed},
	}

	for _, tc := range reasons {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakeRelayServer(t, &tls.Config{
				Certificates: []tls.Certificate{leaf},
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				NextProtos:   []string{relayproto.RelayALPN},
			}, fetcher.verifierState())
			r := tc.reason
			srv.closeOnAuth = &r

			c, err := New(Config{
				NetworkID:    testNetworkID,
				SourceNodeID: testSrcNodeID,
				TokenFetcher: fetcher,
				ProofSigner:  signer,
				RootCAs:      roots,
				Dialer:       localDialer(srv.port),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err = c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("EnsurePair() err = %v, want %v", err, tc.wantErr)
			}
			if got := c.ConnectionState(testRelayIDBytes); got != tc.wantState {
				t.Fatalf("ConnectionState() = %q, want %q", got, tc.wantState)
			}
			c.Close()
			if !fetcher.allTokensZeroed() {
				t.Fatal("token was not zeroed on CLOSE")
			}
		})
	}

	t.Run("ping-pong-echo", func(t *testing.T) {
		srv := startFakeRelayServer(t, &tls.Config{
			Certificates: []tls.Certificate{leaf},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{relayproto.RelayALPN},
		}, fetcher.verifierState())
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Dialer:       localDialer(srv.port),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
			t.Fatal(err)
		}
		want := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
		if err := srv.sendPing(want); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-srv.pongCh:
			if got.Opaque != want {
				t.Fatalf("PONG opaque = %x, want %x", got.Opaque, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for PONG")
		}
	})
}

func TestRelayClient_ControllerUnreachableOnEnsurePair(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x80)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	fetcher.setFail(errors.New("SYNTHETIC_SECRET_CONTROLLER_ERR"))
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID)
	if !errors.Is(err, ErrControllerUnreachable) {
		t.Fatalf("EnsurePair() err = %v, want %v", err, ErrControllerUnreachable)
	}
	if strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatalf("error leaked raw dependency text: %v", err)
	}
	conns, _, _, _ := srv.stats()
	if conns != 0 {
		t.Fatalf("relay should not be dialed when controller token fetch fails, got %d conns", conns)
	}
}

func TestRelayClient_ValidationAndConfigErrors(t *testing.T) {
	signer := newTestProofSigner(t, 0x90)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	if _, err := New(Config{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty config, got %v", err)
	}
	if _, err := New(Config{NetworkID: testNetworkID, SourceNodeID: testSrcNodeID, TokenFetcher: fetcher}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil signer, got %v", err)
	}
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c.Close() // idempotent

	// Calling EnsurePair or SendPacket after Close fails closed.
	if err := c.EnsurePair(context.Background(), &controlv1.RelayEntry{
		RelayId:       testRelayIDStr,
		Hostname:      testRelayHost,
		TlsServerName: testRelayHost,
		TcpPort:       443,
	}, testPeerBWGKey, testPeerBID); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed after Close, got %v", err)
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(1, 32)); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on SendPacket after Close, got %v", err)
	}
}

func TestRelayClient_CloseDuringHandshakeUnblocksAndJoins(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x95)
	fetcher := newFakeTokenFetcher(t, signer.pub)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	accepted := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.(*tls.Conn).Handshake()
		close(accepted)
		// Stall forever until client closes.
		_, _ = io.Copy(io.Discard, conn)
	}()

	c, err := New(Config{
		NetworkID:        testNetworkID,
		SourceNodeID:     testSrcNodeID,
		TokenFetcher:     fetcher,
		ProofSigner:      signer,
		RootCAs:          roots,
		Dialer:           localDialer(port),
		HandshakeTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- c.EnsurePair(context.Background(), &controlv1.RelayEntry{
			RelayId:       testRelayIDStr,
			Hostname:      testRelayHost,
			TlsServerName: testRelayHost,
			TcpPort:       port,
		}, testPeerBWGKey, testPeerBID)
	}()

	<-accepted
	doneClose := make(chan struct{})
	go func() {
		c.Close()
		close(doneClose)
	}()

	select {
	case <-doneClose:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() hung during stalled relay handshake")
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("EnsurePair() err = %v, want %v", err, ErrClosed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("EnsurePair() did not unblock on Close()")
	}
	if !fetcher.allTokensZeroed() {
		t.Fatal("token was not zeroed when closed during handshake")
	}
}

func TestRelayClient_EnsurePairRefusesMismatchedTokenClaims(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x99)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	fetcher.relayIDOver = "77777777-7777-4777-8777-777777777777"
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on mismatched token relay_id, got %v", err)
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("mismatched token was not zeroed")
	}
	conns, _, _, _ := srv.stats()
	if conns != 0 {
		t.Fatalf("relay must not be dialed with mismatched token, got %d conns", conns)
	}
}

func TestRelayClient_ControlErrorRedaction(t *testing.T) {
	// Ensure sentinel error strings never contain secret-like tokens.
	errs := []error{
		ErrInvalidConfig, ErrInvalidRelayEntry, ErrInvalidPeer, ErrInvalidPacket,
		ErrClosed, ErrNotConnected, ErrPairNotAdmitted, ErrSendQueueFull,
		ErrProxyFailed, ErrTLSFailed, ErrAuthFailed, ErrStateStale,
		ErrControllerUnreachable, ErrCapacity, ErrPairRefused, ErrProtocolError, ErrDialFailed,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, e := range errs {
		if err := diag.ScanForSecretPatterns(ctx, strings.NewReader(e.Error())); err != nil {
			t.Fatalf("sentinel error %q failed secret scan: %v", e.Error(), err)
		}
	}
}

func TestRelayClient_RelayPacketRedactsData(t *testing.T) {
	p := RelayPacket{
		RelayID: testRelayIDBytes,
		PeerKey: testPeerBWGKey,
		Data:    makePacket(0xAB, 32),
	}
	if fmt.Sprint(p) != diag.Redacted || fmt.Sprintf("%#v", p) != diag.Redacted {
		t.Fatalf("RelayPacket formatting leaked fields: %q / %q", fmt.Sprint(p), fmt.Sprintf("%#v", p))
	}
}
