package relaymetrics

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const syntheticRelayID = "11111111-1111-4111-8111-111111111111"
const syntheticNetworkID = "22222222-2222-4222-8222-222222222222"

type syntheticNode struct {
	id      string
	machine [32]byte
	key     ed25519.PrivateKey
	wg      [32]byte
}

type trafficRelay struct {
	srv    *forward.Server
	v      *relaytoken.Verifier
	cert   tls.Certificate
	roots  *x509.CertPool
	signer ed25519.PrivateKey
	now    time.Time
	marks  []string
}

func newTrafficRelay(t *testing.T) *trafficRelay {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	var cp [32]byte
	copy(cp[:], pub)
	v := relaytoken.NewVerifier()
	if err := v.SetState(relaytoken.State{Revision: 1, RelayID: syntheticRelayID, ControllerID: "metrics-synthetic", Keys: []relaytoken.VerificationKey{{KeyID: relaytoken.KeyID(cp), PublicKey: cp}}}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := forward.Open(forward.Config{Listener: ln, TLSCert: cert, RelayID: syntheticRelayID, Verifier: v})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("forwarder did not join")
		}
	})
	return &trafficRelay{srv: srv, v: v, cert: cert, roots: roots, signer: key, now: now, marks: []string{syntheticRelayID, syntheticNetworkID, "metrics-synthetic", "127.0.0.1", base64.StdEncoding.EncodeToString(pub)}}
}

func (e *trafficRelay) node(t *testing.T, n int) syntheticNode {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := syntheticNode{id: fmt.Sprintf("33333333-3333-4333-8333-%012d", n), key: key}
	copy(a.machine[:], pub)
	if _, err := rand.Read(a.wg[:]); err != nil {
		t.Fatal(err)
	}
	e.marks = append(e.marks, a.id, base64.StdEncoding.EncodeToString(a.wg[:]), base64.RawURLEncoding.EncodeToString(a.machine[:]), base64.StdEncoding.EncodeToString(key))
	return a
}

func (e *trafficRelay) token(t *testing.T, a, b syntheticNode) []byte {
	t.Helper()
	var id [relaytoken.TokenIDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	now := e.now.Unix()
	c := relaytoken.Claims{Version: relaytoken.Version, TokenID: id, ControllerID: "metrics-synthetic", RelayID: syntheticRelayID, NetworkID: syntheticNetworkID, SourceNodeID: a.id, SourceMachinePubKey: a.machine, SourceNodePubKey: a.wg, DestNodeID: b.id, DestNodePubKey: b.wg, TransportScope: relaytoken.TransportScopeTCPTLS, IssuedAt: now, NotBefore: now, ExpiresAt: now + 300, SessionMax: now + 3600}
	tok, err := c.Sign(e.signer)
	if err != nil {
		t.Fatal(err)
	}
	wire, ok := tok.Bytes()
	if !ok {
		t.Fatal("missing token")
	}
	e.marks = append(e.marks, base64.StdEncoding.EncodeToString(wire), base64.RawURLEncoding.EncodeToString(wire))
	return wire
}

func (e *trafficRelay) auth(t *testing.T, a syntheticNode, token []byte, badProof bool) (*tls.Conn, relayproto.Frame) {
	t.Helper()
	d := tls.Dialer{Config: &tls.Config{RootCAs: e.roots, MinVersion: tls.VersionTLS13, NextProtos: []string{relayproto.RelayALPN}}}
	raw, err := d.DialContext(t.Context(), "tcp4", e.srv.Addrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	conn := raw.(*tls.Conn)
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	hello, err := relayproto.EncodeClientHello(relayproto.ClientHelloFrame{MinMajor: 1, MaxMajor: 1})
	if err != nil {
		t.Fatal(err)
	}
	writeFrame(t, conn, hello)
	f, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitHello, relayproto.DirectionRelayToAgent)
	if err != nil {
		t.Fatal(err)
	}
	sh, err := relayproto.DecodeServerHello(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	ekm, err := relayproto.ExportRelayEKM(conn.ConnectionState())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := relayproto.SignProof(a.key, relayproto.ProofTranscriptParams{SelectedMajor: sh.SelectedMajor, SelectedMinor: sh.SelectedMinor, EKM: ekm, ServerNonce: sh.ServerNonce, RelayID: syntheticRelayID, NetworkID: syntheticNetworkID, SourceNodeID: a.id, TokenSHA256: sha256.Sum256(token)})
	if err != nil {
		t.Fatal(err)
	}
	if badProof {
		sig[0] ^= 1
	}
	af, err := relayproto.EncodeClientAuth(relayproto.ClientAuthFrame{TokenWire: token, ProofSig: sig})
	if err != nil {
		t.Fatal(err)
	}
	writeFrame(t, conn, af)
	resp, err := relayproto.ReadFrameFrom(conn, relayproto.PhaseWaitAuth, relayproto.DirectionRelayToAgent)
	if err != nil {
		t.Fatal(err)
	}
	return conn, resp
}

func writeFrame(t *testing.T, c *tls.Conn, f relayproto.Frame) {
	t.Helper()
	if err := relayproto.WriteFrameAs(c, relayproto.DirectionAgentToRelay, f); err != nil {
		t.Fatal(err)
	}
}

func scrape(t *testing.T, e *trafficRelay) []byte {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	s, err := stunserver.FromConns([]*net.UDPConn{udp}, stunserver.Config{})
	if err != nil {
		_ = udp.Close()
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	r, refresh, err := New(Sources{Forward: e.srv.Stats, STUN: s.Stats, StateFresh: e.v.StateFresh, CertificateExpiry: func() time.Time { return e.cert.Leaf.NotAfter }})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	server, err := metrics.Listen(ctx, netip.MustParseAddrPort("127.0.0.1:0"), r, refresh)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	defer func() {
		cancel()
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("run: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("metrics did not join")
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+server.Addr().String()+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	text, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(text) > 64<<10 {
		t.Fatal("invalid scrape")
	}
	assertPrivate(t, text, e.marks)
	return text
}

func assertPrivate(t *testing.T, text []byte, marks []string) {
	t.Helper()
	for _, mark := range marks {
		if bytes.Contains(text, []byte(mark)) {
			t.Fatal("AB-21: marked input exported")
		}
	}
	for _, pattern := range []string{`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, `\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b`, `[0-9a-fA-F]*::[0-9a-fA-F:]+`, `(?:^|[^A-Za-z0-9_])[A-Za-z0-9+/_-]{43}={0,2}(?:$|[^A-Za-z0-9_])`} {
		if regexp.MustCompile(pattern).Match(text) {
			t.Fatal("AB-21: identifier, address or key pattern exported")
		}
	}
}

func traffic(t *testing.T, pairs int) []byte {
	t.Helper()
	e := newTrafficRelay(t)
	payload := bytes.Repeat([]byte{0xa7}, 80)
	e.marks = append(e.marks, base64.StdEncoding.EncodeToString(payload))
	for p := 0; p < pairs; p++ {
		a, b := e.node(t, p*2+1), e.node(t, p*2+2)
		ca, af := e.auth(t, a, e.token(t, a, b), false)
		cb, bf := e.auth(t, b, e.token(t, b, a), false)
		if af.Type != relayproto.FrameTypeServerAuthOK || bf.Type != relayproto.FrameTypeServerAuthOK {
			t.Fatal("synthetic pair refused")
		}
		f, err := relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: b.wg, Ciphertext: payload})
		if err != nil {
			t.Fatal(err)
		}
		for range 4 / pairs {
			writeFrame(t, ca, f)
			recv, err := relayproto.ReadFrameFrom(cb, relayproto.PhaseActive, relayproto.DirectionRelayToAgent)
			if err != nil || recv.Type != relayproto.FrameTypeDataRecv {
				t.Fatal("ciphertext not forwarded")
			}
			data, err := relayproto.DecodeDataRecv(recv.Payload)
			if err != nil || !bytes.Equal(data.Ciphertext, payload) {
				t.Fatal("ciphertext changed")
			}
		}
	}
	deadline := time.Now().Add(time.Second)
	for e.srv.Stats().FramesForwardedTx != 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return scrape(t, e)
}

func TestAB21_ForwardedRelayScrapeHasNoIdentity(t *testing.T) {
	text := traffic(t, 1)
	if samples(t, text)[`zedhub_relay_forwarded_frames_total{reason="sent"}`] != 4 {
		t.Fatal("forwarding totals absent")
	}
}

func TestAB09_PairCountDoesNotChangeSeries(t *testing.T) {
	one, two := samples(t, traffic(t, 1)), samples(t, traffic(t, 2))
	if len(one) != len(two) {
		t.Fatal("pair-dependent cardinality")
	}
	for name, value := range one {
		other, ok := two[name]
		if !ok {
			t.Fatal("pair-dependent labels")
		}
		if strings.HasPrefix(name, "zedhub_process_") || name == "zedhub_relay_certificate_expiry_seconds" {
			continue
		}
		switch name {
		case "zedhub_relay_connections_active", "zedhub_relay_pairs_active":
			if value != 2 || other != 4 {
				t.Fatal("pair totals incorrect")
			}
		default:
			if other != value {
				t.Fatalf("pair-dependent non-total: %s", name)
			}
		}
	}
}

func TestAB08_RefusedTokensRaiseOnlyAuthOrProof(t *testing.T) {
	e := newTrafficRelay(t)
	a, b := e.node(t, 1), e.node(t, 2)
	bad := e.token(t, a, b)
	bad[len(bad)-1] ^= 1
	for _, tc := range []struct {
		wire  []byte
		proof bool
	}{{bad, false}, {e.token(t, a, b), true}} {
		_, f := e.auth(t, a, tc.wire, tc.proof)
		close, err := relayproto.DecodeClose(f.Payload)
		if f.Type != relayproto.FrameTypeClose || err != nil || close.Reason != relayproto.CloseReasonAuthFailed {
			t.Fatal("bad admission not refused")
		}
	}
	got := samples(t, scrape(t, e))
	for name, n := range got {
		if !strings.HasPrefix(name, "zedhub_relay_rejected_total") {
			continue
		}
		want := float64(0)
		if name == `zedhub_relay_rejected_total{reason="auth"}` || name == `zedhub_relay_rejected_total{reason="proof"}` {
			want = 1
		}
		if n != want {
			t.Fatal("wrong refusal category or total")
		}
	}
}
