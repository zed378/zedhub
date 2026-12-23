package abuse_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type forwardNode struct {
	id, network string
	signer      *keys.Identity
	key         [32]byte
}

func newForwardNode(t *testing.T) forwardNode {
	t.Helper()
	k, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return forwardNode{abNewID(t).String(), abNetworkID, k, k.PublicKeys().Node}
}

type forwardListener struct {
	net.Listener
	accepted atomic.Int32
	next     atomic.Pointer[forwardStall]
}

func (l *forwardListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
		if stall := l.next.Swap(nil); stall != nil {
			stall.Conn = c
			return stall, nil
		}
	}
	return c, err
}

type forwardStall struct {
	net.Conn
	paused atomic.Bool
	resume chan struct{}
	ctx    context.Context
}

func (s *forwardStall) Write(p []byte) (int, error) {
	if s.paused.Load() {
		select {
		case <-s.resume:
		case <-s.ctx.Done():
			return 0, s.ctx.Err()
		}
	}
	return s.Conn.Write(p)
}

type forwardLab struct {
	t        *testing.T
	ctx      context.Context
	clock    *fakeClock
	ln       *forwardListener
	roots    *x509.CertPool
	server   *forward.Server
	verifier *relaytoken.Verifier
	state    relaytoken.State
	priv     ed25519.PrivateKey
	seq      byte
	entry    *controlv1.RelayEntry
	rid      [16]byte
	mu       sync.Mutex
	events   []forward.Event
	done     chan error
}

func newForwardLab(t *testing.T) *forwardLab {
	t.Helper()
	priv, pub, kid := abSyntheticKey(73)
	l := startForwardLab(t, abState(1, kid, pub))
	l.priv = priv
	return l
}

func startForwardLab(t *testing.T, state relaytoken.State) *forwardLab {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	roots, cert := generateLoopbackServerPKI(t)
	l := &forwardLab{t: t, ctx: ctx, clock: &fakeClock{now: time.Unix(abIssuedAt, 0)}, ln: &forwardListener{Listener: ln}, roots: roots, state: state, done: make(chan error, 1)}
	l.entry = &controlv1.RelayEntry{RelayId: state.RelayID, Hostname: stallServerName, TlsServerName: stallServerName, TcpPort: uint32(ln.Addr().(*net.TCPAddr).AddrPort().Port()), Addresses: []string{"127.0.0.1"}}
	if _, err := hex.Decode(l.rid[:], []byte(strings.ReplaceAll(state.RelayID, "-", ""))); err != nil {
		t.Fatal(err)
	}
	l.verifier = relaytoken.NewVerifier(relaytoken.WithMonotonicClock(l.clock.Now))
	if err := l.verifier.SetState(state); err != nil {
		t.Fatal(err)
	}
	l.server, err = forward.Open(forward.Config{Listener: l.ln, TLSCert: cert, RelayID: state.RelayID, Verifier: l.verifier, Now: l.clock.Now, MonoNow: l.clock.Now, OnEvent: func(e forward.Event) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() }})
	if err != nil {
		t.Fatal(err)
	}
	go func() { l.done <- l.server.Run(context.Background()) }()
	t.Cleanup(l.stop)
	return l
}

func (l *forwardLab) stop() {
	if l.done == nil {
		return
	}
	if err := l.server.Close(); err != nil {
		l.t.Error(err)
	}
	select {
	case err := <-l.done:
		if err != nil {
			l.t.Error(err)
		}
	case <-time.After(2 * time.Second):
		l.t.Fatal("relay did not stop")
	}
	l.done = nil
}

func (l *forwardLab) block(n forwardNode) {
	l.state.Revision++
	l.state.Blocks = []relaytoken.BlockEntry{{NetworkID: n.network, NodeID: n.id, RevokedBefore: abIssuedAt + 1}}
	if err := l.verifier.SetState(l.state); err != nil {
		l.t.Fatal(err)
	}
	l.server.OnStateUpdate()
}

func (l *forwardLab) claims(src, dst forwardNode) relaytoken.Claims {
	l.seq++
	c := abClaims(l.state.Keys[0].KeyID, l.seq)
	c.NetworkID, c.SourceNodeID, c.SourceNodePubKey, c.SourceMachinePubKey = src.network, src.id, src.key, src.signer.PublicKeys().Machine
	c.DestNodeID, c.DestNodePubKey = dst.id, dst.key
	return c
}

func (l *forwardLab) wire(src, dst forwardNode) []byte {
	return abSignWire(l.t, l.priv, l.claims(src, dst))
}

type forwardTokens struct {
	relay string
	wires map[string][]byte
	used  []relaytoken.Token
}

func (f *forwardTokens) RequestRelayTokens(_ context.Context, relay string, ids []string) ([]relaytoken.Token, error) {
	if relay != f.relay || len(ids) != 1 {
		return nil, errors.New("unexpected token request")
	}
	tok, err := relaytoken.NewToken(f.wires[ids[0]])
	if err != nil {
		return nil, err
	}
	delete(f.wires, ids[0])
	f.used = append(f.used, tok)
	return []relaytoken.Token{tok}, nil
}

func (l *forwardLab) config(src, dst forwardNode, wire []byte) relayclient.Config {
	return relayclient.Config{NetworkID: src.network, SourceNodeID: src.id, ProofSigner: src.signer, RootCAs: l.roots, Now: l.clock.Now,
		TokenFetcher: &forwardTokens{relay: l.entry.RelayId, wires: map[string][]byte{dst.id: wire}},
		Dialer: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", l.ln.Addr().String())
		},
		Wait: func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() },
	}
}

func (l *forwardLab) client(cfg relayclient.Config) *relayclient.Client {
	l.t.Helper()
	c, err := relayclient.New(cfg)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(c.Close)
	return c
}

func (l *forwardLab) ensure(c *relayclient.Client, dst forwardNode, want error) error {
	l.t.Helper()
	err := c.EnsurePair(l.ctx, l.entry, dst.key, dst.id)
	if !errors.Is(err, want) {
		l.t.Fatalf("EnsurePair: got %T, want %v", err, want)
	}
	if want == nil {
		waitCounter(l.t, func() bool { return c.ConnectionState(l.rid) == relayclient.StateConnected }, "pair admitted without live connection")
	}
	return err
}

func (l *forwardLab) connect(src, dst forwardNode) *relayclient.Client {
	l.t.Helper()
	c := l.client(l.config(src, dst, l.wire(src, dst)))
	_ = l.ensure(c, dst, nil)
	return c
}

func (l *forwardLab) send(c *relayclient.Client, dst forwardNode, data []byte) {
	l.t.Helper()
	if err := c.SendPacket(l.rid, dst.key, data); err != nil {
		l.t.Fatal(err)
	}
}

func (l *forwardLab) receive(c *relayclient.Client, src forwardNode, data []byte) relayclient.RelayPacket {
	l.t.Helper()
	select {
	case p := <-c.Packets():
		if p.RelayID != l.rid || p.PeerKey != src.key || !bytes.Equal(p.Data, data) {
			l.t.Fatal("wrong relay, sender or payload")
		}
		return p
	case <-l.ctx.Done():
		l.t.Fatal("packet deadline")
	}
	return relayclient.RelayPacket{}
}

func (l *forwardLab) tlsConn(version uint16, alpn string) (*tls.Conn, error) {
	d := tls.Dialer{Config: &tls.Config{RootCAs: l.roots, ServerName: stallServerName, MinVersion: version, MaxVersion: version, NextProtos: []string{alpn}}}
	c, err := d.DialContext(l.ctx, "tcp4", l.ln.Addr().String())
	if err != nil {
		return nil, err
	}
	l.t.Cleanup(func() { _ = c.Close() })
	deadline, _ := l.ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		l.t.Fatal(err)
	}
	return c.(*tls.Conn), nil
}

type forwardStream struct {
	*tls.Conn
	t *testing.T
}

func (s forwardStream) write(f relayproto.Frame, err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
	if err := relayproto.WriteFrameAs(s, relayproto.DirectionAgentToRelay, f); err != nil {
		s.t.Fatal("frame write failed")
	}
}

func (s forwardStream) read(phase relayproto.Phase, want relayproto.FrameType) []byte {
	s.t.Helper()
	f, err := relayproto.ReadFrameFrom(s, phase, relayproto.DirectionRelayToAgent)
	if err != nil || f.Type != want {
		s.t.Fatalf("expected frame %d, got %d (read error: %t)", want, f.Type, err != nil)
	}
	return f.Payload
}

// auth opens a raw connection as src, with signer making the proof, and stops
// before the answer. The agent's client refuses such tokens itself, so only a raw
// connection shows that the relay refuses them too.
func (l *forwardLab) auth(src forwardNode, signer *keys.Identity, wire []byte) forwardStream {
	l.t.Helper()
	c, err := l.tlsConn(tls.VersionTLS13, relayproto.RelayALPN)
	if err != nil {
		l.t.Fatal("TLS handshake failed")
	}
	s := forwardStream{c, l.t}
	s.write(relayproto.EncodeClientHello(relayproto.ClientHelloFrame{MinMajor: 1, MaxMajor: 1}))
	h, err := relayproto.DecodeServerHello(s.read(relayproto.PhaseWaitHello, relayproto.FrameTypeServerHello))
	if err != nil || h.RelayID != l.entry.RelayId {
		l.t.Fatal("invalid server hello")
	}
	ekm, err := relayproto.ExportRelayEKM(c.ConnectionState())
	if err != nil {
		l.t.Fatal(err)
	}
	sig, err := signer.SignRelayProof(relayproto.ProofTranscriptParams{SelectedMajor: h.SelectedMajor, SelectedMinor: h.SelectedMinor, ServerNonce: h.ServerNonce, EKM: ekm, RelayID: h.RelayID, NetworkID: src.network, SourceNodeID: src.id, TokenSHA256: sha256.Sum256(wire)})
	if err != nil {
		l.t.Fatal(err)
	}
	s.write(relayproto.EncodeClientAuth(relayproto.ClientAuthFrame{TokenWire: wire, ProofSig: sig}))
	return s
}

func (l *forwardLab) stream(src, dst forwardNode) forwardStream {
	l.t.Helper()
	s := l.auth(src, src.signer, l.wire(src, dst))
	s.read(relayproto.PhaseWaitAuth, relayproto.FrameTypeServerAuthOK)
	return s
}

func (s forwardStream) recv(src forwardNode, data []byte) {
	s.t.Helper()
	f, err := relayproto.DecodeDataRecv(s.read(relayproto.PhaseActive, relayproto.FrameTypeDataRecv))
	if err != nil || f.SrcNodePubKey != src.key || !bytes.Equal(f.Ciphertext, data) {
		s.t.Fatal("wrong sender or payload")
	}
}

// quiet proves that nothing else was queued for s: its own ping is answered next.
func (s forwardStream) quiet() {
	s.t.Helper()
	want := relayproto.PingFrame{Opaque: [8]byte{'q'}}
	s.write(relayproto.EncodePing(want))
	got, err := relayproto.DecodePong(s.read(relayproto.PhaseActive, relayproto.FrameTypePong))
	if err != nil || got.Opaque != want.Opaque {
		s.t.Fatal("wrong pong")
	}
}

func (s forwardStream) send(dst forwardNode, data []byte) {
	s.write(relayproto.EncodeDataSend(relayproto.DataSendFrame{DestNodePubKey: dst.key, Ciphertext: data}))
}

func (s forwardStream) closed(phase relayproto.Phase, reason relayproto.CloseReason) {
	s.t.Helper()
	f, err := relayproto.DecodeClose(s.read(phase, relayproto.FrameTypeClose))
	if err != nil || f.Reason != reason {
		s.t.Fatalf("close reason %d, want %d", f.Reason, reason)
	}
	var b [1]byte
	n, err := s.Read(b[:])
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		s.t.Fatal("connection not closed")
	}
}
