package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

// hookFetcher runs hook once, before the first token request is answered.
type hookFetcher struct {
	TokenFetcher
	hook func()
}

func (h *hookFetcher) RequestRelayTokens(ctx context.Context, relayID string, peers []string) ([]relaytoken.Token, error) {
	if h.hook != nil {
		hook := h.hook
		h.hook = nil
		hook()
	}
	return h.TokenFetcher.RequestRelayTokens(ctx, relayID, peers)
}

func newRetireFixture(t *testing.T) (*Client, *fakeRelayServer, *hookFetcher) {
	t.Helper()
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x30)
	tokens := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, tokens.verifierState())
	fetcher := &hookFetcher{TokenFetcher: tokens}
	c, err := New(Config{
		NetworkID: testNetworkID, SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher, ProofSigner: signer, RootCAs: roots,
		Dialer: localDialer(srv.port), MaxRelays: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, srv, fetcher
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestAB04_RelayClient_PairClosedDuringHandshakeGetsNoData(t *testing.T) {
	c, srv, fetcher := newRetireFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errC := make(chan error, 1)
	fetcher.hook = func() {
		go func() { errC <- c.EnsurePair(ctx, srv.entry(), testPeerCWGKey, testPeerCID) }()
		for {
			c.mu.RLock()
			s := c.sessions[testRelayIDBytes]
			c.mu.RUnlock()
			s.mu.Lock()
			n := len(s.pairs)
			s.mu.Unlock()
			if n == 2 || ctx.Err() != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		c.ClosePair(testRelayIDBytes, testPeerBWGKey)
	}
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed pair error = %v, want ErrClosed", err)
	}
	if err := <-errC; err != nil {
		t.Fatalf("EnsurePair(C) error = %v", err)
	}
	if err := srv.sendDataRecv(testPeerBWGKey, makePacket(1, 64)); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the packet to be dropped", func() bool { return c.DroppedInbound() == 1 })
	if len(c.Packets()) != 0 {
		t.Fatal("a packet of a closed pair was delivered")
	}
	if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(1, 64)); !errors.Is(err, ErrPairNotAdmitted) {
		t.Fatalf("send to closed pair = %v, want ErrPairNotAdmitted", err)
	}
}

func TestRelayClient_IdleSessionIsReplaced(t *testing.T) {
	c, srv, _ := newRetireFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entry := srv.entry()
	if err := c.EnsurePair(ctx, entry, testPeerBWGKey, testPeerBID); err != nil {
		t.Fatal(err)
	}

	moved := srv.entry()
	moved.Addresses = []string{"192.0.2.44"}
	if err := c.EnsurePair(ctx, moved, testPeerBWGKey, testPeerBID); !errors.Is(err, ErrInvalidRelayEntry) {
		t.Fatalf("changed entry with an open pair = %v, want ErrInvalidRelayEntry", err)
	}
	c.ClosePair(testRelayIDBytes, testPeerBWGKey)
	if err := c.EnsurePair(ctx, moved, testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("changed entry after the pair closed: %v", err)
	}

	other := srv.entry()
	other.RelayId = "66666666-6666-4666-8666-666666666666"
	if err := c.EnsurePair(ctx, other, testPeerBWGKey, testPeerBID); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second relay above the limit = %v, want ErrCapacity", err)
	}
	c.ClosePair(testRelayIDBytes, testPeerBWGKey)
	// The fake relay answers with its own ID, so only the capacity result counts.
	if err := c.EnsurePair(ctx, other, testPeerBWGKey, testPeerBID); errors.Is(err, ErrCapacity) {
		t.Fatal("an idle session still holds the relay slot")
	}
}

func TestRelayClient_FirstPacketOfAuthorizedPeerIsDelivered(t *testing.T) {
	c, srv, _ := newRetireFixture(t)
	// ADR-178: peer C may send before this node holds a pair for it.
	// Peer B is in the installed view as well (P2-06 U5 re-checks AuthorizedPeer
	// before admitting a token).
	c.cfg.AuthorizedPeer = func(key [PeerKeySize]byte) bool { return key == testPeerBWGKey || key == testPeerCWGKey }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatal(err)
	}
	if err := srv.sendDataRecv(testUnadmittedK, makePacket(1, 64)); err != nil {
		t.Fatal(err)
	}
	if err := srv.sendDataRecv(testPeerCWGKey, makePacket(2, 64)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-c.Packets():
		if got.PeerKey != testPeerCWGKey {
			t.Fatal("a packet of an unauthorized peer was delivered")
		}
	case <-ctx.Done():
		t.Fatal("the first packet of an authorized peer was dropped")
	}
	if c.DroppedInbound() != 1 {
		t.Fatalf("DroppedInbound = %d, want 1", c.DroppedInbound())
	}
}

func TestRelayClient_RefusedRenewalKeepsPair(t *testing.T) {
	c, _, _ := newRetireFixture(t)
	now := time.Now()
	s := newRelaySession(c, testRelayIDBytes, nil)
	ac := newActiveConn(nil, 1, now)
	ac.setAdmitted(testPeerBWGKey, now.Add(time.Hour))
	p := &pairState{peerKey: testPeerBWGKey, admitted: true, inFlightRenew: true, sessionMax: now.Add(time.Hour)}
	s.pairs[testPeerBWGKey] = p

	if s.handleConnEvent(ac, connEvent{kind: eventPairClosed, peerKey: testPeerBWGKey, reason: relayproto.PairClosedReasonRefused}) {
		t.Fatal("a refused renewal closes the connection")
	}
	if !ac.isPairAdmitted(testPeerBWGKey, now) || p.inFlightRenew || p.nextRetryAt.IsZero() {
		t.Fatal("a refused renewal must keep the pair and schedule a retry")
	}
	if !s.handleConnEvent(ac, connEvent{kind: eventPairClosed, peerKey: testPeerBWGKey, reason: relayproto.PairClosedReasonRevoked}) || ac.isPairAdmitted(testPeerBWGKey, now) {
		t.Fatal("a revoked pair stays open")
	}
}
