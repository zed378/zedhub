package abuse_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/stun"
)

type abClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*abTimer
}

func newABClock() *abClock {
	return &abClock{now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *abClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *abClock) NewTimer(d time.Duration) stunclient.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &abTimer{clock: c, ch: make(chan time.Time, 1), deadline: c.now.Add(d), active: true}
	c.timers = append(c.timers, t)
	if d <= 0 {
		t.active = false
		t.ch <- c.now
	}
	return t
}

func (c *abClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if t.active && !t.deadline.After(c.now) {
			t.active = false
			select {
			case t.ch <- t.deadline:
			default:
			}
		}
	}
}

type abTimer struct {
	clock    *abClock
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (t *abTimer) C() <-chan time.Time { return t.ch }

func (t *abTimer) Reset(d time.Duration) bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	was := t.active
	select {
	case <-t.ch:
	default:
	}
	t.deadline = t.clock.now.Add(d)
	t.active = true
	if d <= 0 {
		t.active = false
		t.ch <- t.clock.now
	}
	return was
}

func (t *abTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	was := t.active
	t.active = false
	return was
}

type abTransport struct {
	mu      sync.Mutex
	sent    [][]byte
	dsts    []netip.AddrPort
	packets chan stunclient.Packet
	sendErr error
}

func newABTransport() *abTransport {
	return &abTransport{packets: make(chan stunclient.Packet, 64)}
}

func (t *abTransport) SendSTUN(dst netip.AddrPort, packet []byte) error {
	t.mu.Lock()
	t.sent = append(t.sent, bytes.Clone(packet))
	t.dsts = append(t.dsts, dst)
	err := t.sendErr
	t.mu.Unlock()
	return err
}

func (t *abTransport) STUNPackets() <-chan stunclient.Packet { return t.packets }

func (t *abTransport) Sent() [][]byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([][]byte, len(t.sent))
	copy(out, t.sent)
	return out
}

type abSource struct {
	servers []netip.AddrPort
}

func (s abSource) STUNServers() []netip.AddrPort { return s.servers }

type abObserver struct {
	mu      sync.Mutex
	answers []netip.AddrPort
}

func (o *abObserver) ObserveReflexive(addr, _ netip.AddrPort) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.answers = append(o.answers, addr)
}

func (o *abObserver) Count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.answers)
}

func rawSTUN(msgType uint16, id stun.TransactionID, attrs ...[]byte) []byte {
	body := bytes.Join(attrs, nil)
	b := binary.BigEndian.AppendUint16(nil, msgType)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	b = append(b, 0x21, 0x12, 0xa4, 0x42)
	b = append(b, id[:]...)
	return append(b, body...)
}

func rawAttr(typ uint16, val ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(val)))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// TestAB07_STUN_AgentRejectsHostileAndUnsolicitedResponses verifies AB-07:
// mismatched source, wrong transaction ID, loopback mapped address, wrong
// address family, oversized/malformed packets, and duplicate answers change
// nothing and never reach the observer.
func TestAB07_STUN_AgentRejectsHostileAndUnsolicitedResponses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newABClock()
		tr := newABTransport()
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		spoof := netip.MustParseAddrPort("198.51.100.99:3478")
		otherPort := netip.MustParseAddrPort("198.51.100.1:3479")
		v4InV6Srv := netip.MustParseAddrPort("[::ffff:198.51.100.1]:3478")
		obs := &abObserver{}

		client, err := stunclient.New(tr, abSource{servers: []netip.AddrPort{srv}},
			stunclient.WithClock(clk), stunclient.WithObserver(obs))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		req, err := stun.ParseRequest(tr.Sent()[0])
		if err != nil {
			t.Fatalf("ParseRequest: %v", err)
		}
		goodMapped := netip.MustParseAddrPort("203.0.113.50:40000")
		goodResp, err := stun.AppendResponse(nil, req.ID, goodMapped, false)
		if err != nil {
			t.Fatalf("AppendResponse: %v", err)
		}
		wrongID := req.ID
		wrongID[0] ^= 0xff
		wrongIDResp, _ := stun.AppendResponse(nil, wrongID, goodMapped, false)
		loopbackResp, _ := stun.AppendResponse(nil, req.ID, netip.MustParseAddrPort("127.0.0.1:40000"), false)
		wrongFamilyResp, _ := stun.AppendResponse(nil, req.ID, netip.MustParseAddrPort("[2001:db8::5]:40000"), false)
		oversize := append(bytes.Clone(goodResp), make([]byte, stun.MaxMessageBytes)...)

		hostile := []stunclient.Packet{
			{From: spoof, Data: goodResp},
			{From: otherPort, Data: goodResp},
			{From: v4InV6Srv, Data: goodResp},
			{From: srv, Data: wrongIDResp},
			{From: srv, Data: loopbackResp},
			{From: srv, Data: wrongFamilyResp},
			{From: srv, Data: oversize},
			{From: srv, Data: goodResp[:10]},
			{From: srv, Data: rawSTUN(0x0111, req.ID)},
			{From: srv, Data: rawSTUN(0x0001, req.ID)},
		}
		for _, pkt := range hostile {
			tr.packets <- pkt
		}
		synctest.Wait()

		if obs.Count() != 0 {
			t.Fatalf("accepted %d hostile packet(s)", obs.Count())
		}
		if got := client.Snapshot().TotalRejected; got != uint64(len(hostile)) {
			t.Fatalf("TotalRejected = %d, want %d", got, len(hostile))
		}

		// The legitimate response must still be accepted; a duplicate must not.
		tr.packets <- stunclient.Packet{From: srv, Data: goodResp}
		tr.packets <- stunclient.Packet{From: srv, Data: goodResp}
		synctest.Wait()

		if obs.Count() != 1 {
			t.Fatalf("expected exactly 1 accepted answer, got %d", obs.Count())
		}
		if got := client.Snapshot().TotalRejected; got != uint64(len(hostile)+1) {
			t.Fatalf("TotalRejected after duplicate = %d, want %d", got, len(hostile)+1)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

// TestAB10_STUN_FailureNeverBlocksOrDowngrades verifies AB-10: unreachable
// STUN or send errors fail closed with deterministic backoff and never block
// cancellation or report a forged mapping.
func TestAB10_STUN_FailureNeverBlocksOrDowngrades(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newABClock()
		tr := newABTransport()
		tr.sendErr = errors.New("network unreachable")
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		obs := &abObserver{}

		client, err := stunclient.New(tr, abSource{servers: []netip.AddrPort{srv}},
			stunclient.WithClock(clk), stunclient.WithObserver(obs))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		for _, step := range []time.Duration{
			250 * time.Millisecond,
			500 * time.Millisecond,
			1000 * time.Millisecond,
			2000 * time.Millisecond,
		} {
			clk.Advance(step)
			synctest.Wait()
		}

		snap := client.Snapshot()
		if obs.Count() != 0 {
			t.Fatalf("observer received %d answer(s) during total failure", obs.Count())
		}
		if snap.IPv4 != stunclient.MappingIndeterminate || snap.IPv6 != stunclient.MappingIndeterminate {
			t.Fatalf("mappings must remain indeterminate on failure: %+v", snap)
		}
		if snap.LastCycle.TimedOut != 1 || snap.LastCycle.SendErrors != 4 || snap.LastCycle.Answered != 0 {
			t.Fatalf("unexpected failure counts: %+v", snap.LastCycle)
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}

// TestAB10_STUN_NoFallbackToMappedAddressOrAuthMethod verifies AB-10: the
// client refuses MAPPED-ADDRESS-only, TURN, auth-challenge, and unknown
// comprehension-required responses without falling back.
func TestAB10_STUN_NoFallbackToMappedAddressOrAuthMethod(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := newABClock()
		tr := newABTransport()
		srv := netip.MustParseAddrPort("198.51.100.1:3478")
		obs := &abObserver{}

		client, err := stunclient.New(tr, abSource{servers: []netip.AddrPort{srv}},
			stunclient.WithClock(clk), stunclient.WithObserver(obs))
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- client.Run(ctx) }()
		synctest.Wait()

		req, err := stun.ParseRequest(tr.Sent()[0])
		if err != nil {
			t.Fatalf("ParseRequest: %v", err)
		}
		xorAttr := rawAttr(0x0020, 0, 1, 0x21^0x9c, 0x12^0x40, 0x21^203, 0x12, 0xa4^113, 0x42^10)
		mappedAttr := rawAttr(0x0001, 0, 1, 0x9c, 0x40, 203, 0, 113, 10)
		usernameAttr := rawAttr(0x0006, 'u', 's', 'e', 'r')
		msgIntegrityAttr := rawAttr(0x0008, make([]byte, 20)...)
		realmAttr := rawAttr(0x0014, 'r', 'e', 'a', 'l')
		nonceAttr := rawAttr(0x0015, 'n', 'o', 'n', 'c')
		changeReqAttr := rawAttr(0x0003, 0, 0, 0, 4)

		bad := [][]byte{
			rawSTUN(0x0101, req.ID, mappedAttr),
			rawSTUN(0x0101, req.ID, xorAttr, mappedAttr),
			rawSTUN(0x0101, req.ID, xorAttr, usernameAttr),
			rawSTUN(0x0101, req.ID, xorAttr, msgIntegrityAttr),
			rawSTUN(0x0101, req.ID, xorAttr, realmAttr, nonceAttr),
			rawSTUN(0x0101, req.ID, xorAttr, changeReqAttr),
			rawSTUN(0x0103, req.ID, xorAttr), // TURN Allocate Success
			rawSTUN(0x0011, req.ID, xorAttr), // Indication
		}
		for _, msg := range bad {
			tr.packets <- stunclient.Packet{From: srv, Data: msg}
		}
		synctest.Wait()

		if obs.Count() != 0 {
			t.Fatalf("accepted %d disallowed fallback/auth message(s)", obs.Count())
		}
		if got := client.Snapshot().TotalRejected; got != uint64(len(bad)) {
			t.Fatalf("TotalRejected = %d, want %d", got, len(bad))
		}

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = %v, want context.Canceled", err)
		}
	})
}
