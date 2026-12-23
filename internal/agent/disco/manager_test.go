package disco

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/disco"
)

const (
	testNetworkID = "11111111-1111-4111-8111-111111111111"
	testOtherNet  = "99999999-9999-4999-8999-999999999999"
	testNodeA     = "22222222-2222-4222-8222-222222222222"
	testNodeB     = "33333333-3333-4333-8333-333333333333"
	testNodeC     = "44444444-4444-4444-8444-444444444444"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	timers := append([]*fakeTimer(nil), c.timers...)
	c.mu.Unlock()
	for _, t := range timers {
		t.maybeFire(now)
	}
}

func (c *fakeClock) SetWall(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

func (c *fakeClock) NewTimer(d time.Duration) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{
		clock:  c,
		ch:     make(chan time.Time, 1),
		active: true,
		fireAt: c.now.Add(d),
	}
	c.timers = append(c.timers, t)
	if d <= 0 {
		t.maybeFireLocked(c.now)
	}
	return t
}

type fakeTimer struct {
	clock  *fakeClock
	mu     sync.Mutex
	ch     chan time.Time
	active bool
	fireAt time.Time
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.clock.mu.Lock()
	now := t.clock.now
	t.clock.mu.Unlock()

	t.mu.Lock()
	wasActive := t.active
	t.active = true
	t.fireAt = now.Add(d)
	if d <= 0 {
		t.fireLocked(now)
	}
	t.mu.Unlock()
	return wasActive
}

func (t *fakeTimer) Stop() bool {
	t.mu.Lock()
	wasActive := t.active
	t.active = false
	t.mu.Unlock()
	return wasActive
}

func (t *fakeTimer) maybeFire(now time.Time) {
	t.mu.Lock()
	t.maybeFireLocked(now)
	t.mu.Unlock()
}

func (t *fakeTimer) maybeFireLocked(now time.Time) {
	if !t.active || now.Before(t.fireAt) {
		return
	}
	t.fireLocked(now)
}

func (t *fakeTimer) fireLocked(now time.Time) {
	t.active = false
	select {
	case t.ch <- now:
	default:
	}
}

type fakePacket struct {
	dst netip.AddrPort
	pkt [disco.WireBytes]byte
}

type fakeSender struct {
	mu      sync.Mutex
	sent    []fakePacket
	sendErr error
	onSend  func(dst netip.AddrPort, pkt [disco.WireBytes]byte) error
}

func (s *fakeSender) SendDisco(dst netip.AddrPort, pkt [disco.WireBytes]byte) error {
	s.mu.Lock()
	err := s.sendErr
	onSend := s.onSend
	if err == nil {
		s.sent = append(s.sent, fakePacket{dst: dst, pkt: pkt})
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if onSend != nil {
		return onSend(dst, pkt)
	}
	return nil
}

func (s *fakeSender) takeAll() []fakePacket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]fakePacket(nil), s.sent...)
	s.sent = nil
	return out
}

func (s *fakeSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

type fakeSource struct {
	ch chan Packet
}

func newFakeSource() *fakeSource {
	return &fakeSource{ch: make(chan Packet, 128)}
}

func (s *fakeSource) DiscoPackets() <-chan Packet { return s.ch }

type spyDeriver struct {
	inner       *keys.Identity
	calls       atomic.Int64
	mu          sync.Mutex
	pairsByPeer map[string]disco.PairKeys
}

func (d *spyDeriver) DeriveDiscoPairKeys(networkID, localNodeID, peerNodeID string, peerDiscoPubKey [disco.PublicKeyBytes]byte) (disco.PairKeys, error) {
	d.calls.Add(1)
	pair, err := d.inner.DeriveDiscoPairKeys(networkID, localNodeID, peerNodeID, peerDiscoPubKey)
	if err != nil {
		return disco.PairKeys{}, err
	}
	d.mu.Lock()
	if d.pairsByPeer == nil {
		d.pairsByPeer = make(map[string]disco.PairKeys)
	}
	d.pairsByPeer[peerNodeID] = pair
	d.mu.Unlock()
	return pair, nil
}

type fakeHintRequester struct {
	mu      sync.Mutex
	calls   []string
	failErr error
}

func (h *fakeHintRequester) RequestCallMeMaybe(_ context.Context, peerNodeID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, peerNodeID)
	return h.failErr
}

func (h *fakeHintRequester) takeCalls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := append([]string(nil), h.calls...)
	h.calls = nil
	return out
}

func mustIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatalf("keys.Generate: %v", err)
	}
	return id
}

func mustSynthIdentity(t *testing.T, seed byte) (*ecdh.PrivateKey, [disco.PublicKeyBytes]byte) {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(bytes.NewReader(bytes.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var pub [disco.PublicKeyBytes]byte
	copy(pub[:], priv.PublicKey().Bytes())
	return priv, pub
}

func mustStartManager(t *testing.T, m *Manager) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("Manager.Run did not exit after cancel")
		}
	})
	return cancel
}

func waitForStats(t *testing.T, m *Manager, check func(Stats) bool, desc string) Stats {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := m.Stats()
		if check(st) {
			return st
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; last stats = %+v", desc, m.Stats())
	return Stats{}
}

func waitForSent(t *testing.T, s *fakeSender, want int) []fakePacket {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.count() >= want {
			return s.takeAll()
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d sent packets (got %d)", want, s.count())
	return nil
}

func peerPairKeys(t *testing.T, local, remote *keys.Identity, netID, localID, remoteID string) disco.PairKeys {
	t.Helper()
	pk, err := local.DeriveDiscoPairKeys(netID, localID, remoteID, remote.PublicKeys().Disco)
	if err != nil {
		t.Fatalf("DeriveDiscoPairKeys: %v", err)
	}
	t.Cleanup(func() { pk.Clear() })
	return pk
}

func mustUUID(i int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", i)
}

func TestDiscoManager_PingPongConfirmationAndSingleUse(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil,
		WithClock(clk),
		WithLocalPort(func() uint16 { return 41820 }),
		WithWorkers(1),
	)
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mustStartManager(t, m)

	dst := netip.MustParseAddrPort("198.51.100.20:51820")
	if err := m.SendPing(context.Background(), testNodeB, dst); err != nil {
		t.Fatalf("SendPing: %v", err)
	}
	sent := waitForSent(t, sender, 1)
	if sent[0].dst != dst {
		t.Fatalf("sent dst = %v, want %v", sent[0].dst, dst)
	}
	pingPT, err := pairBA.Open(sent[0].pkt[:])
	if err != nil || pingPT.Type != disco.MessagePing || pingPT.ProbeSeq != 1 {
		t.Fatalf("open sent ping = %+v, %v", pingPT, err)
	}

	clk.Advance(42 * time.Millisecond)
	observed := netip.MustParseAddrPort("203.0.113.9:41820")
	pongWire, err := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePong,
		TxID:            pingPT.TxID,
		SenderBootEpoch: pingPT.SenderBootEpoch,
		ProbeSeq:        pingPT.ProbeSeq,
		Observed:        observed,
	})
	if err != nil {
		t.Fatal(err)
	}
	src.ch <- Packet{From: dst, Data: pongWire}

	select {
	case conf := <-m.Confirmations():
		if conf.PeerNodeID != testNodeB || conf.Remote != dst || conf.LocalPort != 41820 || conf.ObservedSelf != observed {
			t.Fatalf("unexpected confirmation: %+v", conf)
		}
		if conf.RTT != 42*time.Millisecond {
			t.Fatalf("RTT = %v, want 42ms", conf.RTT)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PathConfirmation")
	}

	// Duplicate Pong must be ignored (single-use pending probe).
	src.ch <- Packet{From: dst, Data: pongWire}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedMismatch == 1 }, "duplicate pong mismatch")
	if len(m.Confirmations()) != 0 {
		t.Fatal("duplicate Pong emitted a second confirmation")
	}
}

func TestDiscoManager_ReceiveOrder(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	idC := mustIdentity(t) // unauthorized
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)
	pairCA := peerPairKeys(t, idC, idA, testNetworkID, testNodeC, testNodeA)
	pairAB := peerPairKeys(t, idA, idB, testNetworkID, testNodeA, testNodeB)
	pairWrongNet := peerPairKeys(t, idB, idA, testOtherNet, testNodeB, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	deriver := &spyDeriver{inner: idA}
	m, err := New(sender, src, deriver, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mustStartManager(t, m)

	from := netip.MustParseAddrPort("198.51.100.55:41000")
	otherFrom := netip.MustParseAddrPort("198.51.100.56:41000")
	deriveBefore := deriver.calls.Load()

	// 1. Malformed header (bad version, bad flags, zero pubkey) dropped before rate limit and lookup.
	var badVer [disco.WireBytes]byte
	copy(badVer[:disco.MagicBytes], disco.Magic[:])
	badVer[4] = 0x02
	src.ch <- Packet{From: from, Data: badVer}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedMalformed == 1 }, "bad version")

	// 2. The source limit runs before any crypto. Use up the source burst (40)
	// with forged packets that carry B's key, then a valid Ping of B is limited.
	unkPing, err := pairCA.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{1},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	validPing, err := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{2},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	forged := validPing
	forged[len(forged)-1] ^= 1
	for range 40 {
		src.ch <- Packet{From: from, Data: forged}
	}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedAuthFailed == 40 }, "40 forged packets")
	src.ch <- Packet{From: from, Data: validPing}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedRateLimit == 1 }, "source rate limit after forged flood")
	if sender.count() != 0 {
		t.Fatal("rate-limited packet elicited a Pong")
	}

	// 3. Unknown sender on a fresh source is dropped before AEAD / key derivation.
	src.ch <- Packet{From: otherFrom, Data: unkPing}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedUnknown == 1 }, "fresh unknown drop")
	if deriver.calls.Load() != deriveBefore {
		t.Fatal("unknown sender triggered key derivation")
	}

	// 4. Tampered AEAD, wrong network, and reflected A->B packet all fail auth silently.
	tampered := validPing
	tampered[disco.WireBytes-1] ^= 0xff
	wrongNetWire, err := pairWrongNet.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{3},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	reflectedWire, err := pairAB.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{4},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	src.ch <- Packet{From: otherFrom, Data: tampered}
	src.ch <- Packet{From: otherFrom, Data: wrongNetWire}
	src.ch <- Packet{From: otherFrom, Data: reflectedWire}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedAuthFailed == 42 && st.DroppedUnknown == 2 }, "auth/reflection drops")
	if sender.count() != 0 {
		t.Fatal("invalid/reflected packets elicited a Pong")
	}

	// 5. Valid Ping from otherFrom succeeds, then replay within 30 s drops silently.
	src.ch <- Packet{From: otherFrom, Data: validPing}
	sent := waitForSent(t, sender, 1)
	if len(sent) != 1 {
		t.Fatalf("expected 1 Pong, got %d", len(sent))
	}
	src.ch <- Packet{From: otherFrom, Data: validPing}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedReplay == 1 }, "replay within 30s")

	// After > 30 s monotonic, the same txID is accepted again.
	clk.Advance(31 * time.Second)
	src.ch <- Packet{From: otherFrom, Data: validPing}
	waitForSent(t, sender, 1)

	// 6. Per-peer Ping / Pong reply limit (burst 20).
	clk.Advance(5 * time.Second) // refill source bucket (20/s -> full 40)
	for i := range 25 {
		p, err := pairBA.Seal(disco.Plaintext{
			Type:            disco.MessagePing,
			TxID:            disco.TransactionID{0xaa, byte(i)},
			SenderBootEpoch: 1,
			ProbeSeq:        uint64(10 + i),
		})
		if err != nil {
			t.Fatal(err)
		}
		src.ch <- Packet{From: otherFrom, Data: p}
	}
	waitForStats(t, m, func(st Stats) bool { return st.PongsSent == 22 && st.DroppedRateLimit >= 6 }, "per-peer ping/pong limit")
}

func TestDiscoManager_PingNeverUpdatesPath(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mustStartManager(t, m)

	from := netip.MustParseAddrPort("198.51.100.30:41000")
	pt := disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{9, 8, 7},
		SenderBootEpoch: 77,
		ProbeSeq:        3,
	}
	wire, err := pairBA.Seal(pt)
	if err != nil {
		t.Fatal(err)
	}
	src.ch <- Packet{From: from, Data: wire}
	sent := waitForSent(t, sender, 1)
	if sent[0].dst != from {
		t.Fatalf("Pong dst = %v, want %v", sent[0].dst, from)
	}
	pong, err := pairBA.Open(sent[0].pkt[:])
	if err != nil || pong.Type != disco.MessagePong || pong.TxID != pt.TxID || pong.SenderBootEpoch != pt.SenderBootEpoch || pong.ProbeSeq != pt.ProbeSeq || pong.Observed != from {
		t.Fatalf("unexpected Pong plaintext: %+v, %v", pong, err)
	}
	if len(m.Confirmations()) != 0 || m.Stats().Confirmed != 0 {
		t.Fatal("inbound Ping confirmed a path")
	}

	// The address is only something to probe, reported once per accepted Ping.
	if got := <-m.PingSources(); got != (PingSource{PeerNodeID: testNodeB, Remote: from}) {
		t.Fatal("wrong source of the accepted Ping")
	}
	src.ch <- Packet{From: netip.MustParseAddrPort("203.0.113.9:7"), Data: wire}
	waitForStats(t, m, func(s Stats) bool { return s.DroppedReplay == 1 }, "replayed Ping")
	if len(m.PingSources()) != 0 {
		t.Fatal("replayed Ping reported a source")
	}
}

func TestDiscoManager_PongMismatchRejected(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	idC := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)
	pairCA := peerPairKeys(t, idC, idA, testNetworkID, testNodeC, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco},
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})
	mustStartManager(t, m)

	dst := netip.MustParseAddrPort("198.51.100.40:51820")
	wrongIP := netip.MustParseAddrPort("198.51.100.41:51820")
	wrongPort := netip.MustParseAddrPort("198.51.100.40:51821")

	if err := m.SendPing(context.Background(), testNodeB, dst); err != nil {
		t.Fatal(err)
	}
	sent := waitForSent(t, sender, 1)
	pingPT, err := pairBA.Open(sent[0].pkt[:])
	if err != nil {
		t.Fatal(err)
	}

	makePong := func(pk disco.PairKeys, tx disco.TransactionID, epoch, seq uint64) [disco.WireBytes]byte {
		w, err := pk.Seal(disco.Plaintext{
			Type:            disco.MessagePong,
			TxID:            tx,
			SenderBootEpoch: epoch,
			ProbeSeq:        seq,
		})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	badTx := pingPT.TxID
	badTx[0] ^= 0xff

	cases := []struct {
		from netip.AddrPort
		wire [disco.WireBytes]byte
	}{
		{dst, makePong(pairCA, pingPT.TxID, pingPT.SenderBootEpoch, pingPT.ProbeSeq)},       // wrong peer
		{wrongIP, makePong(pairBA, pingPT.TxID, pingPT.SenderBootEpoch, pingPT.ProbeSeq)},   // wrong IP
		{wrongPort, makePong(pairBA, pingPT.TxID, pingPT.SenderBootEpoch, pingPT.ProbeSeq)}, // wrong port
		{dst, makePong(pairBA, badTx, pingPT.SenderBootEpoch, pingPT.ProbeSeq)},             // wrong tx_id / unsolicited
		{dst, makePong(pairBA, pingPT.TxID, pingPT.SenderBootEpoch+1, pingPT.ProbeSeq)},     // wrong boot_epoch
		{dst, makePong(pairBA, pingPT.TxID, pingPT.SenderBootEpoch, pingPT.ProbeSeq+1)},     // wrong probe_seq
	}
	for _, tc := range cases {
		src.ch <- Packet{From: tc.from, Data: tc.wire}
	}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedMismatch == uint64(len(cases)) }, "mismatched pongs")
	if len(m.Confirmations()) != 0 {
		t.Fatal("mismatched Pong confirmed a path")
	}

	// Real matching Pong must still confirm the live pending probe.
	src.ch <- Packet{From: dst, Data: makePong(pairBA, pingPT.TxID, pingPT.SenderBootEpoch, pingPT.ProbeSeq)}
	select {
	case conf := <-m.Confirmations():
		if conf.PeerNodeID != testNodeB || conf.Remote != dst {
			t.Fatalf("unexpected confirmation: %+v", conf)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("valid Pong after mismatches failed to confirm")
	}
}

func TestDiscoManager_PendingBoundsAndTimeout(t *testing.T) {
	idA := mustIdentity(t)
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}

	peers := make([]Peer, 10)
	for i := range 10 {
		_, pub := mustSynthIdentity(t, byte(i+10))
		peers[i] = Peer{NodeID: mustUUID(i + 1), DiscoPublicKey: pub}
	}
	m.SetPeers(testNetworkID, testNodeA, peers)
	mustStartManager(t, m)

	dst := netip.MustParseAddrPort("198.51.100.60:51820")
	// Per-peer limit = 4.
	for range MaxPendingPerPeer {
		if err := m.SendPing(context.Background(), peers[0].NodeID, dst); err != nil {
			t.Fatalf("SendPing within per-peer cap: %v", err)
		}
	}
	if err := m.SendPing(context.Background(), peers[0].NodeID, dst); !errors.Is(err, ErrProbeLimit) {
		t.Fatalf("5th probe for peer err = %v, want ErrProbeLimit", err)
	}

	// Global limit = 32 (4 already used for peer 0).
	sentCount := MaxPendingPerPeer
	for p := 1; p < 8; p++ {
		for range MaxPendingPerPeer {
			if err := m.SendPing(context.Background(), peers[p].NodeID, dst); err != nil {
				t.Fatalf("SendPing peer %d: %v", p, err)
			}
			sentCount++
		}
	}
	if sentCount != MaxPendingGlobal {
		t.Fatalf("sentCount = %d, want %d", sentCount, MaxPendingGlobal)
	}
	if err := m.SendPing(context.Background(), peers[8].NodeID, dst); !errors.Is(err, ErrProbeLimit) {
		t.Fatalf("33rd global probe err = %v, want ErrProbeLimit", err)
	}

	// Advance past 2 s timeout; slots free up.
	clk.Advance(ProbeTimeout)
	if err := m.SendPing(context.Background(), peers[8].NodeID, dst); err != nil {
		t.Fatalf("SendPing after timeout failed: %v", err)
	}
}

func TestDiscoManager_SetPeersClearsStateAndCancelsResults(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	idB2 := mustIdentity(t) // rotated key for B
	idC := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)
	pairCA := peerPairKeys(t, idC, idA, testNetworkID, testNodeC, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	deriver := &spyDeriver{inner: idA}
	m, err := New(sender, src, deriver, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco},
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})
	mustStartManager(t, m)

	// Unchanged SetPeers must not re-derive keys.
	beforeCalls := deriver.calls.Load()
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco},
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})
	if deriver.calls.Load() != beforeCalls {
		t.Fatal("unchanged SetPeers re-derived keys")
	}

	// Queue confirmation and hint for both B and C.
	dstB := netip.MustParseAddrPort("198.51.100.70:51820")
	dstC := netip.MustParseAddrPort("198.51.100.71:51820")
	if err := m.SendPing(context.Background(), testNodeB, dstB); err != nil {
		t.Fatal(err)
	}
	if err := m.SendPing(context.Background(), testNodeC, dstC); err != nil {
		t.Fatal(err)
	}
	sent := waitForSent(t, sender, 2)
	pingB, _ := pairBA.Open(sent[0].pkt[:])
	pingC, _ := pairCA.Open(sent[1].pkt[:])
	pongB, _ := pairBA.Seal(disco.Plaintext{Type: disco.MessagePong, TxID: pingB.TxID, SenderBootEpoch: pingB.SenderBootEpoch, ProbeSeq: pingB.ProbeSeq})
	pongC, _ := pairCA.Seal(disco.Plaintext{Type: disco.MessagePong, TxID: pingC.TxID, SenderBootEpoch: pingC.SenderBootEpoch, ProbeSeq: pingC.ProbeSeq})
	src.ch <- Packet{From: dstB, Data: pongB}
	src.ch <- Packet{From: dstC, Data: pongC}
	waitForStats(t, m, func(st Stats) bool { return st.Confirmed == 2 }, "2 queued confirmations")

	// Also send a Ping from B so B has a replay entry, and a hint from B & C.
	replayPing, _ := pairBA.Seal(disco.Plaintext{Type: disco.MessagePing, TxID: disco.TransactionID{0x55}, SenderBootEpoch: 1, ProbeSeq: 1})
	src.ch <- Packet{From: dstB, Data: replayPing}
	waitForSent(t, sender, 1)
	if !m.HandleHint(testNodeB) || !m.HandleHint(testNodeC) {
		t.Fatal("expected hints from B and C to be accepted")
	}

	// Capture B's derived PairKeys and send a pending probe before rotating B's key.
	if err := m.SendPing(context.Background(), testNodeB, dstB); err != nil {
		t.Fatal(err)
	}
	pendingSent := waitForSent(t, sender, 1)
	pendingPingB, _ := pairBA.Open(pendingSent[0].pkt[:])
	deriver.mu.Lock()
	oldPairB := deriver.pairsByPeer[testNodeB]
	deriver.mu.Unlock()

	// Rotate B's key while keeping C unchanged.
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeB, DiscoPublicKey: idB2.PublicKeys().Disco},
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})

	// Old derived key for B must be cleared immediately.
	if oldPairB.Send().IsValid() || oldPairB.Recv().IsValid() {
		t.Fatal("rotated peer's old derived PairKeys were not cleared")
	}

	// Late Pong for B's pre-rotation pending probe under the new key must confirm nothing.
	pairB2A := peerPairKeys(t, idB2, idA, testNetworkID, testNodeB, testNodeA)
	latePongB, _ := pairB2A.Seal(disco.Plaintext{
		Type:            disco.MessagePong,
		TxID:            pendingPingB.TxID,
		SenderBootEpoch: pendingPingB.SenderBootEpoch,
		ProbeSeq:        pendingPingB.ProbeSeq,
	})
	src.ch <- Packet{From: dstB, Data: latePongB}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedMismatch == 1 }, "late pong after key rotation")

	// B's queued confirmation and hint must be cancelled, while C's remain!
	if len(m.Confirmations()) != 1 {
		t.Fatalf("len(Confirmations()) = %d, want 1 (C only)", len(m.Confirmations()))
	}
	gotConf := <-m.Confirmations()
	if gotConf.PeerNodeID != testNodeC {
		t.Fatalf("remaining confirmation = %s, want C", gotConf.PeerNodeID)
	}
	if len(m.Hints()) != 1 {
		t.Fatalf("len(Hints()) = %d, want 1 (C only)", len(m.Hints()))
	}
	gotHint := <-m.Hints()
	if gotHint.SourceNodeID != testNodeC {
		t.Fatalf("remaining hint = %s, want C", gotHint.SourceNodeID)
	}

	// B's cooldown was cleared on key change, so a new hint for B is accepted immediately.
	if !m.HandleHint(testNodeB) {
		t.Fatal("expected hint for rotated peer B to be accepted after cooldown clear")
	}

	// Remove B entirely; B is rejected and zero/low-order/self/duplicate keys are refused.
	var zero [disco.PublicKeyBytes]byte
	lowOne := [disco.PublicKeyBytes]byte{1}
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeA, DiscoPublicKey: idA.PublicKeys().Disco}, // self
		{NodeID: testNodeB, DiscoPublicKey: zero},                   // zero
		{NodeID: testNodeB, DiscoPublicKey: lowOne},                 // low-order
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})
	if err := m.SendPing(context.Background(), testNodeB, dstB); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("removed peer SendPing err = %v, want ErrUnknownPeer", err)
	}

	// Changing networkID clears C as well.
	m.SetPeers(testOtherNet, testNodeA, nil)
	if err := m.SendPing(context.Background(), testNodeC, dstC); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("peer after networkID change err = %v, want ErrUnknownPeer", err)
	}
}

func TestDiscoManager_HandleHintAndCooldown(t *testing.T) {
	idA := mustIdentity(t)
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	m, err := New(sender, nil, idA, nil, WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	if cap(m.Hints()) != HintQueueSize {
		t.Fatalf("cap(Hints()) = %d, want %d", cap(m.Hints()), HintQueueSize)
	}

	peers := make([]Peer, 20)
	for i := range 20 {
		_, pub := mustSynthIdentity(t, byte(i+30))
		peers[i] = Peer{NodeID: mustUUID(i + 1), DiscoPublicKey: pub}
	}
	m.SetPeers(testNetworkID, testNodeA, peers)

	// Unauthorized peer is ignored.
	if m.HandleHint(testNodeC) {
		t.Fatal("unauthorized hint accepted")
	}

	// Authorized peer accepted, then blocked during 5 s cooldown.
	if !m.HandleHint(peers[0].NodeID) {
		t.Fatal("first hint for authorized peer rejected")
	}
	if m.HandleHint(peers[0].NodeID) {
		t.Fatal("hint within 5s cooldown accepted")
	}
	clk.Advance(HintCooldown - time.Nanosecond)
	if m.HandleHint(peers[0].NodeID) {
		t.Fatal("hint 1ns before cooldown expiry accepted")
	}

	// Fill remaining 15 slots and verify 17th drops newest without blocking.
	for i := 1; i < 16; i++ {
		if !m.HandleHint(peers[i].NodeID) {
			t.Fatalf("hint %d rejected", i)
		}
	}
	if m.HandleHint(peers[16].NodeID) {
		t.Fatal("17th hint accepted into full queue")
	}
	if len(m.Hints()) != HintQueueSize || m.Stats().DroppedHintQ != 1 {
		t.Fatalf("hints len=%d dropped=%d, want %d/1", len(m.Hints()), m.Stats().DroppedHintQ, HintQueueSize)
	}

	// Drain and verify peer 0 is accepted once 5 s elapses.
	for range HintQueueSize {
		<-m.Hints()
	}
	clk.Advance(time.Nanosecond)
	if !m.HandleHint(peers[0].NodeID) {
		t.Fatal("hint after cooldown expiry rejected")
	}
}

func TestDiscoManager_RequestCallMeMaybe(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	sender := &fakeSender{}
	hints := &fakeHintRequester{}
	m, err := New(sender, nil, idA, hints)
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})

	if err := m.RequestCallMeMaybe(context.Background(), testNodeC); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("unauthorized RequestCallMeMaybe err = %v, want ErrUnknownPeer", err)
	}
	if len(hints.takeCalls()) != 0 {
		t.Fatal("unauthorized RequestCallMeMaybe invoked HintRequester")
	}
	if err := m.RequestCallMeMaybe(context.Background(), testNodeB); err != nil {
		t.Fatalf("authorized RequestCallMeMaybe: %v", err)
	}
	if calls := hints.takeCalls(); len(calls) != 1 || calls[0] != testNodeB {
		t.Fatalf("HintRequester calls = %v, want [%s]", calls, testNodeB)
	}

	// Raw error containing node ID / IP must NOT leak (AB-21).
	hints.failErr = errors.New("dial " + testNodeB + " 198.51.100.9:443 failed")
	err = m.RequestCallMeMaybe(context.Background(), testNodeB)
	if !errors.Is(err, ErrHintFailed) {
		t.Fatalf("err = %v, want ErrHintFailed", err)
	}
	if strings.Contains(err.Error(), testNodeB) || strings.Contains(err.Error(), "198.51.100.9") {
		t.Fatalf("RequestCallMeMaybe leaked identifier in error: %q", err.Error())
	}
}

func TestDiscoManager_ConfirmationsQueueFullDropsNewest(t *testing.T) {
	idA := mustIdentity(t)
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	if cap(m.Confirmations()) != ConfirmQueueSize {
		t.Fatalf("cap(Confirmations()) = %d, want %d", cap(m.Confirmations()), ConfirmQueueSize)
	}

	ids := make([]*keys.Identity, 33)
	peers := make([]Peer, 33)
	for i := range 33 {
		ids[i] = mustIdentity(t)
		peers[i] = Peer{NodeID: mustUUID(i + 1), DiscoPublicKey: ids[i].PublicKeys().Disco}
	}
	m.SetPeers(testNetworkID, testNodeA, peers)
	mustStartManager(t, m)

	dst := netip.MustParseAddrPort("198.51.100.80:51820")
	// Send 32 + 1 probes (in batches so global cap 32 isn't hit before confirming).
	for i := range 33 {
		if err := m.SendPing(context.Background(), peers[i].NodeID, dst); err != nil {
			t.Fatalf("SendPing %d: %v", i, err)
		}
		sent := waitForSent(t, sender, 1)
		pk := peerPairKeys(t, ids[i], idA, testNetworkID, peers[i].NodeID, testNodeA)
		pingPT, err := pk.Open(sent[0].pkt[:])
		if err != nil {
			t.Fatal(err)
		}
		pongWire, err := pk.Seal(disco.Plaintext{
			Type:            disco.MessagePong,
			TxID:            pingPT.TxID,
			SenderBootEpoch: pingPT.SenderBootEpoch,
			ProbeSeq:        pingPT.ProbeSeq,
		})
		if err != nil {
			t.Fatal(err)
		}
		src.ch <- Packet{From: dst, Data: pongWire}
		if i < ConfirmQueueSize {
			waitForStats(t, m, func(st Stats) bool { return st.Confirmed == uint64(i+1) }, "confirmation")
		} else {
			waitForStats(t, m, func(st Stats) bool { return st.DroppedConfirmQ == 1 }, "full queue drop")
		}
	}
	first := <-m.Confirmations()
	if first.PeerNodeID != peers[0].NodeID {
		t.Fatalf("first confirmation = %s, want %s (drop-newest violated)", first.PeerNodeID, peers[0].NodeID)
	}
}

func TestDiscoManager_ClockSkewNoEffect(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mustStartManager(t, m)

	from := netip.MustParseAddrPort("198.51.100.90:51820")
	pingWire, err := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{0x77},
		SenderBootEpoch: 1,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	src.ch <- Packet{From: from, Data: pingWire}
	waitForSent(t, sender, 1)

	if err := m.SendPing(context.Background(), testNodeB, from); err != nil {
		t.Fatal(err)
	}
	sent := waitForSent(t, sender, 1)
	outPing, _ := pairBA.Open(sent[0].pkt[:])

	if !m.HandleHint(testNodeB) {
		t.Fatal("initial hint rejected")
	}

	// Jump clock backwards by 10 minutes.
	clk.SetWall(time.Unix(1_699_999_400, 0))

	// Replayed Ping must still be rejected.
	src.ch <- Packet{From: from, Data: pingWire}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedReplay == 1 }, "replay after backward jump")

	// Hint cooldown must still hold.
	if m.HandleHint(testNodeB) {
		t.Fatal("hint accepted after backward clock jump")
	}

	// Matching Pong must still confirm with non-negative RTT.
	pongWire, _ := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePong,
		TxID:            outPing.TxID,
		SenderBootEpoch: outPing.SenderBootEpoch,
		ProbeSeq:        outPing.ProbeSeq,
	})
	src.ch <- Packet{From: from, Data: pongWire}
	select {
	case conf := <-m.Confirmations():
		if conf.RTT < 0 {
			t.Fatalf("negative RTT after backward clock jump: %v", conf.RTT)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("valid Pong dropped after backward clock jump")
	}
}

func TestDiscoManager_ReplayAfterRestartConfirmsNothing(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)

	addrB := netip.MustParseAddrPort("198.51.100.100:51820")
	clk := newFakeClock(time.Unix(1_700_000_000, 0))

	// Run 1: capture a real Ping from B->A and a real Pong from B->A.
	sender1 := &fakeSender{}
	src1 := newFakeSource()
	m1, err := New(sender1, src1, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m1.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = m1.Run(ctx1)
	}()

	if err := m1.SendPing(context.Background(), testNodeB, addrB); err != nil {
		t.Fatal(err)
	}
	sent1 := waitForSent(t, sender1, 1)
	outPing1, err := pairBA.Open(sent1[0].pkt[:])
	if err != nil {
		t.Fatal(err)
	}
	capturedPong, err := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePong,
		TxID:            outPing1.TxID,
		SenderBootEpoch: outPing1.SenderBootEpoch,
		ProbeSeq:        outPing1.ProbeSeq,
	})
	if err != nil {
		t.Fatal(err)
	}
	capturedPing, err := pairBA.Seal(disco.Plaintext{
		Type:            disco.MessagePing,
		TxID:            disco.TransactionID{0xde, 0xad},
		SenderBootEpoch: 55,
		ProbeSeq:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel1()
	m1.Close()
	<-done1

	// Run 2: fresh Manager simulating restart with the same identity keys.
	sender2 := &fakeSender{}
	src2 := newFakeSource()
	m2, err := New(sender2, src2, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m2.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mustStartManager(t, m2)

	// Replay captured Pong before and after sending a new probe.
	src2.ch <- Packet{From: addrB, Data: capturedPong}
	waitForStats(t, m2, func(st Stats) bool { return st.DroppedMismatch == 1 }, "replayed pong before new probe")

	if err := m2.SendPing(context.Background(), testNodeB, addrB); err != nil {
		t.Fatal(err)
	}
	waitForSent(t, sender2, 1)
	src2.ch <- Packet{From: addrB, Data: capturedPong}
	waitForStats(t, m2, func(st Stats) bool { return st.DroppedMismatch == 2 }, "replayed pong after new probe")

	// Replay captured Ping: may elicit at most one rate-limited Pong, never confirms any path.
	src2.ch <- Packet{From: addrB, Data: capturedPing}
	waitForSent(t, sender2, 1)
	if len(m2.Confirmations()) != 0 || m2.Stats().Confirmed != 0 {
		t.Fatal("replayed Ping or Pong after restart confirmed a path")
	}
}

func TestDiscoManager_EndToEndTwoManagers(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)

	addrA := netip.MustParseAddrPort("198.51.100.11:41001")
	addrB := netip.MustParseAddrPort("198.51.100.12:41002")

	srcA := newFakeSource()
	srcB := newFakeSource()
	senderA := &fakeSender{onSend: func(dst netip.AddrPort, pkt [disco.WireBytes]byte) error {
		if dst == addrB {
			srcB.ch <- Packet{From: addrA, Data: pkt}
		}
		return nil
	}}
	senderB := &fakeSender{onSend: func(dst netip.AddrPort, pkt [disco.WireBytes]byte) error {
		if dst == addrA {
			srcA.ch <- Packet{From: addrB, Data: pkt}
		}
		return nil
	}}

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	mA, err := New(senderA, srcA, idA, nil, WithClock(clk), WithLocalPort(func() uint16 { return 41001 }))
	if err != nil {
		t.Fatal(err)
	}
	mB, err := New(senderB, srcB, idB, nil, WithClock(clk), WithLocalPort(func() uint16 { return 41002 }))
	if err != nil {
		t.Fatal(err)
	}
	mA.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco}})
	mB.SetPeers(testNetworkID, testNodeB, []Peer{{NodeID: testNodeA, DiscoPublicKey: idA.PublicKeys().Disco}})
	mustStartManager(t, mA)
	mustStartManager(t, mB)

	if err := mA.SendPing(context.Background(), testNodeB, addrB); err != nil {
		t.Fatal(err)
	}
	select {
	case conf := <-mA.Confirmations():
		if conf.PeerNodeID != testNodeB || conf.Remote != addrB || conf.LocalPort != 41001 || conf.ObservedSelf != addrA {
			t.Fatalf("A confirmation mismatch: %+v", conf)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("A did not receive confirmation from B")
	}
	if len(mB.Confirmations()) != 0 {
		t.Fatal("B confirmed a path merely from receiving A's Ping")
	}

	if err := mB.SendPing(context.Background(), testNodeA, addrA); err != nil {
		t.Fatal(err)
	}
	select {
	case conf := <-mB.Confirmations():
		if conf.PeerNodeID != testNodeA || conf.Remote != addrA || conf.LocalPort != 41002 || conf.ObservedSelf != addrB {
			t.Fatalf("B confirmation mismatch: %+v", conf)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("B did not receive confirmation from A")
	}
}

func TestDiscoManager_CancelPeer(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	idC := mustIdentity(t)
	pairBA := peerPairKeys(t, idB, idA, testNetworkID, testNodeB, testNodeA)
	pairCA := peerPairKeys(t, idC, idA, testNetworkID, testNodeC, testNodeA)

	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	sender := &fakeSender{}
	src := newFakeSource()
	m, err := New(sender, src, idA, nil, WithClock(clk), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{
		{NodeID: testNodeB, DiscoPublicKey: idB.PublicKeys().Disco},
		{NodeID: testNodeC, DiscoPublicKey: idC.PublicKeys().Disco},
	})
	mustStartManager(t, m)

	dstB := netip.MustParseAddrPort("198.51.100.72:51820")
	dstC := netip.MustParseAddrPort("198.51.100.73:51820")

	// Queue a confirmation for B and C, plus a live pending probe for B and a replay entry for B.
	if err := m.SendPing(context.Background(), testNodeB, dstB); err != nil {
		t.Fatal(err)
	}
	if err := m.SendPing(context.Background(), testNodeC, dstC); err != nil {
		t.Fatal(err)
	}
	sent := waitForSent(t, sender, 2)
	pingB1, _ := pairBA.Open(sent[0].pkt[:])
	pingC1, _ := pairCA.Open(sent[1].pkt[:])
	pongB1, _ := pairBA.Seal(disco.Plaintext{Type: disco.MessagePong, TxID: pingB1.TxID, SenderBootEpoch: pingB1.SenderBootEpoch, ProbeSeq: pingB1.ProbeSeq})
	pongC1, _ := pairCA.Seal(disco.Plaintext{Type: disco.MessagePong, TxID: pingC1.TxID, SenderBootEpoch: pingC1.SenderBootEpoch, ProbeSeq: pingC1.ProbeSeq})
	src.ch <- Packet{From: dstB, Data: pongB1}
	src.ch <- Packet{From: dstC, Data: pongC1}
	waitForStats(t, m, func(st Stats) bool { return st.Confirmed == 2 }, "initial confirmations")

	if err := m.SendPing(context.Background(), testNodeB, dstB); err != nil {
		t.Fatal(err)
	}
	pendingSent := waitForSent(t, sender, 1)
	pingB2, _ := pairBA.Open(pendingSent[0].pkt[:])

	replayPing, _ := pairBA.Seal(disco.Plaintext{Type: disco.MessagePing, TxID: disco.TransactionID{0x66}, SenderBootEpoch: 1, ProbeSeq: 1})
	src.ch <- Packet{From: dstB, Data: replayPing}
	waitForSent(t, sender, 1)

	m.CancelPeer(testNodeB)

	// B's queued confirmation is purged; C's stays.
	if len(m.Confirmations()) != 1 {
		t.Fatalf("len(Confirmations()) = %d, want 1", len(m.Confirmations()))
	}
	if got := <-m.Confirmations(); got.PeerNodeID != testNodeC {
		t.Fatalf("remaining confirmation = %s, want C", got.PeerNodeID)
	}

	// B's live pending probe is cancelled.
	pongB2, _ := pairBA.Seal(disco.Plaintext{Type: disco.MessagePong, TxID: pingB2.TxID, SenderBootEpoch: pingB2.SenderBootEpoch, ProbeSeq: pingB2.ProbeSeq})
	src.ch <- Packet{From: dstB, Data: pongB2}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedMismatch == 1 }, "cancelled peer pong")

	// B remains authorized and its replay state is preserved.
	src.ch <- Packet{From: dstB, Data: replayPing}
	waitForStats(t, m, func(st Stats) bool { return st.DroppedReplay == 1 }, "replay preserved after CancelPeer")
	if err := m.SendPing(context.Background(), testNodeB, dstB); err != nil {
		t.Fatalf("SendPing to still-authorized peer after CancelPeer failed: %v", err)
	}
}

func TestDiscoManager_LifecycleAndCloseJoins(t *testing.T) {
	idA := mustIdentity(t)
	mClosed, err := New(&fakeSender{}, newFakeSource(), idA, nil)
	if err != nil {
		t.Fatal(err)
	}
	mClosed.Close()
	mClosed.Close()
	if err := mClosed.Run(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("Run after Close err = %v, want ErrClosed", err)
	}

	m, err := New(&fakeSender{}, newFakeSource(), idA, nil, WithWorkers(2))
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() {
		runDone <- m.Run(context.Background())
	}()
	time.Sleep(15 * time.Millisecond)

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Close()
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return promptly")
	}
	select {
	case err := <-runDone:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("Run after Close = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not exit on Close")
	}
}

func TestDiscoManager_NoSecretsOrIdentifiersInErrorsOrString(t *testing.T) {
	idA := mustIdentity(t)
	idB := mustIdentity(t)
	pubB := idB.PublicKeys().Disco
	pubBHex := hex.EncodeToString(pubB[:])
	addr := netip.MustParseAddrPort("198.51.100.201:41820")

	sender := &fakeSender{sendErr: errors.New("udp write " + addr.String() + " failed")}
	m, err := New(sender, newFakeSource(), idA, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.SetPeers(testNetworkID, testNodeA, []Peer{{NodeID: testNodeB, DiscoPublicKey: pubB}})

	// Check String/GoString/Format/MarshalText/LogValue.
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		out := fmt.Sprintf(format, m)
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format %s missing [REDACTED]: %q", format, out)
		}
		for _, needle := range []string{testNetworkID, testNodeA, testNodeB, pubBHex, addr.Addr().String()} {
			if strings.Contains(out, needle) {
				t.Fatalf("format %s leaked %q", format, needle)
			}
		}
	}
	if b, err := json.Marshal(m); err != nil || !bytes.Contains(b, []byte("[REDACTED]")) {
		t.Fatalf("json.Marshal = %q, %v", b, err)
	}
	if v := m.LogValue().Resolve(); v.Kind() != slog.KindString || v.String() != "[REDACTED]" {
		t.Fatalf("LogValue = %v, want [REDACTED]", v)
	}

	// Check error strings contain no identifiers or addresses.
	errs := []error{
		m.SendPing(context.Background(), testNodeC, addr),
		m.SendPing(context.Background(), testNodeB, netip.MustParseAddrPort("0.0.0.0:0")),
		m.SendPing(context.Background(), testNodeB, addr),
		m.RequestCallMeMaybe(context.Background(), testNodeC),
		m.RequestCallMeMaybe(context.Background(), testNodeB),
	}
	for _, e := range errs {
		if e == nil {
			t.Fatal("expected non-nil error")
		}
		msg := e.Error()
		for _, needle := range []string{testNetworkID, testNodeA, testNodeB, testNodeC, pubBHex, addr.Addr().String(), "41820"} {
			if strings.Contains(msg, needle) {
				t.Fatalf("error %q leaked %q", msg, needle)
			}
		}
	}
}
