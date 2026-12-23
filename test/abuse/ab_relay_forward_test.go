package abuse_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/relayclient"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	"golang.zx2c4.com/wireguard/conn"
)

func forwardPayload(b byte) []byte { return bytes.Repeat([]byte{b}, 64) }

// A token alone is worth nothing: the proof needs the machine key that it names,
// and a failed proof must not spend the token of its owner (ADR-176).
func TestAB08_RelayForward_StolenTokenNeedsMachineKey(t *testing.T) {
	l := newForwardLab(t)
	a, b, thief := newForwardNode(t), newForwardNode(t), newForwardNode(t)
	wire := l.wire(a, b)

	stolen := l.config(a, b, wire)
	stolen.ProofSigner = thief.signer
	_ = l.ensure(l.client(stolen), b, relayclient.ErrAuthFailed)
	if got := l.server.Stats().RejectedProof; got != 1 {
		t.Fatalf("RejectedProof = %d, want 1", got)
	}

	owner := l.client(l.config(a, b, wire))
	_ = l.ensure(owner, b, nil)
	_ = l.ensure(l.client(l.config(a, b, wire)), b, relayclient.ErrAuthFailed)
	if owner.ConnectionState(l.rid) != relayclient.StateConnected {
		t.Fatal("a replayed token ended the connection of its owner")
	}
}

func TestAB08_RelayForward_RefusesWrongTokens(t *testing.T) {
	const otherID = "99999999-9999-4999-8999-999999999999"
	for name, change := range map[string]func(*relaytoken.Claims){
		"expired": func(c *relaytoken.Claims) {
			c.IssuedAt, c.NotBefore, c.ExpiresAt, c.SessionMax = c.IssuedAt-600, c.NotBefore-600, c.ExpiresAt-600, c.SessionMax-600
		},
		"wrong relay":      func(c *relaytoken.Claims) { c.RelayID = otherID },
		"wrong controller": func(c *relaytoken.Claims) { c.ControllerID = "other.controller.test" },
		"wrong network":    func(c *relaytoken.Claims) { c.NetworkID = otherID },
	} {
		t.Run(name, func(t *testing.T) {
			l := newForwardLab(t)
			a, b := newForwardNode(t), newForwardNode(t)
			c := l.claims(a, b)
			change(&c)
			l.auth(a, a.signer, abSignWire(t, l.priv, c)).closed(relayproto.PhaseWaitAuth, relayproto.CloseReasonAuthFailed)
		})
	}
	t.Run("forged", func(t *testing.T) {
		l := newForwardLab(t)
		a, b := newForwardNode(t), newForwardNode(t)
		wire := l.wire(a, b)
		wire[len(wire)-1] ^= 1
		l.auth(a, a.signer, wire).closed(relayproto.PhaseWaitAuth, relayproto.CloseReasonAuthFailed)
	})
	t.Run("revoked", func(t *testing.T) {
		l := newForwardLab(t)
		a, b := newForwardNode(t), newForwardNode(t)
		l.block(a)
		_ = l.ensure(l.client(l.config(a, b, l.wire(a, b))), b, relayclient.ErrAuthFailed)
	})
	t.Run("pair of another node", func(t *testing.T) {
		l := newForwardLab(t)
		a, b, c := newForwardNode(t), newForwardNode(t), newForwardNode(t)
		s := l.stream(a, b)
		s.write(relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: l.wire(c, b)}))
		s.closed(relayproto.PhaseActive, relayproto.CloseReasonAuthFailed)
	})
	t.Run("stale state", func(t *testing.T) {
		l := newForwardLab(t)
		a, b := newForwardNode(t), newForwardNode(t)
		wire := l.wire(a, b)
		l.clock.Advance(relaytoken.MaxStateAge + time.Second)
		_ = l.ensure(l.client(l.config(a, b, wire)), b, relayclient.ErrStateStale)
	})
}

func TestAB08_RelayForward_NoForwardingWithoutPair(t *testing.T) {
	l := newForwardLab(t)
	a, b, c, foreign := newForwardNode(t), newForwardNode(t), newForwardNode(t), newForwardNode(t)
	foreign.network = "99999999-9999-4999-8999-999999999999"
	sa, sb, sc := l.stream(a, b), l.stream(b, c), l.stream(c, b)
	// The token names b's key, but it was issued in another network.
	sf := l.stream(foreign, b)

	sa.send(c, forwardPayload(1))
	sf.send(b, forwardPayload(2))
	waitCounter(t, func() bool {
		st := l.server.Stats()
		return st.DroppedPairNotAdmitted == 1 && st.DroppedDstOffline == 1
	}, "packets without a pair or from another network were not dropped")
	sb.quiet()
	sc.quiet()

	// ADR-178: b never admitted a pair to a, and still receives from it.
	sa.send(b, forwardPayload(3))
	sb.recv(a, forwardPayload(3))

	l.block(a)
	waitCounter(t, func() bool { return l.server.Stats().PairClosedRevoked == 1 }, "revoked pair stayed open")
	sb.send(c, forwardPayload(4))
	sc.recv(b, forwardPayload(4))
}

func TestAB03_RelayForward_SenderKeyOverwriteAndAllowedIPs(t *testing.T) {
	l := newForwardLab(t)
	a, b, c := newForwardNode(t), newForwardNode(t), newForwardNode(t)
	sa, sb := l.stream(a, b), l.stream(b, a)

	// DATA_SEND has no sender field, so the only place to claim another sender is
	// the payload. The relay still names the authenticated key of the connection.
	forged := append(append([]byte(nil), c.key[:]...), forwardPayload(5)...)
	sa.send(b, forged)
	sb.recv(a, forged)

	mux := wg.NewMuxBind(conn.NewDefaultBind())
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mux.Close() }()
	if _, err := mux.RegisterPeerPath(a.key); err != nil {
		t.Fatal(err)
	}
	mux.EnqueueRelayPacket(l.rid, a.key, forged)
	if got := mux.DroppedRelayIn(); got != 0 {
		t.Fatalf("packet of a registered peer dropped: %d", got)
	}
	mux.EnqueueRelayPacket(l.rid, c.key, forged)
	if got := mux.DroppedRelayIn(); got != 1 {
		t.Fatalf("DroppedRelayIn = %d, want 1 for an unregistered peer", got)
	}
}

func TestAB05_RelayForward_SlowConsumerAndFloodBounds(t *testing.T) {
	t.Run("slow consumer", func(t *testing.T) {
		l := newForwardLab(t)
		a, b, c := newForwardNode(t), newForwardNode(t), newForwardNode(t)
		stall := &forwardStall{resume: make(chan struct{}), ctx: l.ctx}
		defer close(stall.resume)
		l.ln.next.Store(stall)
		l.stream(b, a)
		sa, sc := l.stream(a, b), l.stream(c, a)
		sa.write(relayproto.EncodePairAdmit(relayproto.PairAdmitFrame{TokenWire: l.wire(a, c)}))
		sa.read(relayproto.PhaseActive, relayproto.FrameTypePairAdmitted)

		stall.paused.Store(true)
		for range 200 {
			sa.send(b, forwardPayload(6))
		}
		sa.send(c, forwardPayload(7))
		sc.recv(a, forwardPayload(7))
		if st := l.server.Stats(); st.DroppedPairQueueFull == 0 || st.ConnectionsActive != 3 {
			t.Fatalf("dropped = %d, connections = %d", st.DroppedPairQueueFull, st.ConnectionsActive)
		}
	})
	t.Run("silent client", func(t *testing.T) {
		l := newForwardLab(t)
		a, b := newForwardNode(t), newForwardNode(t)
		for range 5 {
			if _, err := l.tlsConn(tls.VersionTLS13, relayproto.RelayALPN); err != nil {
				t.Fatal("TLS handshake failed")
			}
		}
		sa, sb := l.stream(a, b), l.stream(b, a)
		sa.send(b, forwardPayload(8))
		sb.recv(a, forwardPayload(8))
	})
	t.Run("replacement needs proof", func(t *testing.T) {
		l := newForwardLab(t)
		a, b, thief := newForwardNode(t), newForwardNode(t), newForwardNode(t)
		old := l.stream(a, b)
		l.auth(a, thief.signer, l.wire(a, b)).closed(relayproto.PhaseWaitAuth, relayproto.CloseReasonAuthFailed)
		old.quiet()
		renewed := l.stream(a, b)
		old.closed(relayproto.PhaseActive, relayproto.CloseReasonReplaced)
		renewed.quiet()
	})
}

func TestAB10_RelayForward_NoDowngradeOrDirectFallback(t *testing.T) {
	l := newForwardLab(t)
	a, b := newForwardNode(t), newForwardNode(t)
	if _, err := l.tlsConn(tls.VersionTLS12, relayproto.RelayALPN); err == nil {
		t.Fatal("relay accepted TLS 1.2")
	}
	if _, err := l.tlsConn(tls.VersionTLS13, "h2"); err == nil {
		t.Fatal("relay accepted another ALPN")
	}

	otherRoots, _ := generateLoopbackServerPKI(t)
	cfg := l.config(a, b, l.wire(a, b))
	cfg.RootCAs = otherRoots
	_ = l.ensure(l.client(cfg), b, relayclient.ErrTLSFailed)

	good := l.entry.TlsServerName
	l.entry.TlsServerName, l.entry.Hostname = "other.test", "other.test"
	_ = l.ensure(l.client(l.config(a, b, l.wire(a, b))), b, relayclient.ErrTLSFailed)
	l.entry.TlsServerName, l.entry.Hostname = good, good

	var asked atomic.Int32
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			_ = c.Close()
		}
	}()
	cfg = l.config(a, b, l.wire(a, b))
	cfg.Proxy, err = control.ParseProxyConfig(fmt.Appendf(nil, `{"url":"http://%s"}`, proxyLn.Addr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	before := l.ln.accepted.Load()
	_ = l.ensure(l.client(cfg), b, relayclient.ErrProxyFailed)
	if asked.Load() == 0 || l.ln.accepted.Load() != before {
		t.Fatalf("proxy connections = %d, direct connections = %d", asked.Load(), l.ln.accepted.Load()-before)
	}
	if st := l.server.Stats(); st.PairsActive != 0 {
		t.Fatalf("PairsActive = %d after refused connections", st.PairsActive)
	}
}

// forwardLeaks fails when an output of the relay or its client contains one of the
// secrets as text or as hex.
func forwardLeaks(t *testing.T, outputs []string, secrets ...[]byte) {
	t.Helper()
	for i, out := range outputs {
		for j, s := range secrets {
			if bytes.Contains([]byte(out), s) || bytes.Contains([]byte(out), fmt.Appendf(nil, "%x", s)) {
				t.Fatalf("output %d contains secret %d", i, j)
			}
		}
	}
}

// outputs returns everything that the relay reports outside the connection.
func (l *forwardLab) outputs(extra ...any) []string {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	stats, err := json.Marshal(l.server.Stats())
	if err != nil {
		l.t.Fatal(err)
	}
	out := []string{string(stats)}
	for _, e := range l.events {
		out = append(out, fmt.Sprintf("%+v", e))
	}
	for _, v := range extra {
		out = append(out, fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v))
	}
	return out
}

func TestAB21_RelayForward_NoSecretsOrIDsInLogsOrMetrics(t *testing.T) {
	l := newForwardLab(t)
	a, b := newForwardNode(t), newForwardNode(t)
	wire := l.wire(a, b)
	cfg := l.config(a, b, wire)
	client := l.client(cfg)
	_ = l.ensure(client, b, nil)
	refused := l.config(a, b, wire)
	err := l.ensure(l.client(refused), b, relayclient.ErrAuthFailed)

	for _, c := range []relayclient.Config{cfg, refused} {
		for _, tok := range c.TokenFetcher.(*forwardTokens).used {
			if left, ok := tok.Bytes(); ok && !bytes.Equal(left, make([]byte, len(left))) {
				t.Fatal("token bytes stayed in memory after use")
			}
		}
	}
	machine := a.signer.PublicKeys().Machine
	forwardLeaks(t, l.outputs(cfg, client, err), wire, wire[len(wire)-64:], a.key[:], b.key[:], machine[:],
		[]byte(a.id), []byte(b.id), []byte(a.network), []byte(l.entry.RelayId), []byte(l.ln.Addr().String()))
}
