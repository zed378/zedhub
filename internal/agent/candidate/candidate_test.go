package candidate

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type staticProvider struct {
	ifaces []Interface
	err    error
}

func (p staticProvider) Interfaces() ([]Interface, error) {
	if p.err != nil {
		return nil, p.err
	}
	return p.ifaces, nil
}

func mustAddr(s string) netip.Addr         { return netip.MustParseAddr(s) }
func mustAddrPort(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func addrsOf(snap Snapshot, class Class) []netip.AddrPort {
	var out []netip.AddrPort
	for _, c := range snap.Candidates {
		if c.Class == class {
			out = append(out, c.AddrPort)
		}
	}
	return out
}

func drainSignal(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestCandidateInventoryBoundsAndPriority(t *testing.T) {
	clk := newFakeClock()
	inv := New(clk.Now)

	if MaxCandidates != 8 {
		t.Fatalf("MaxCandidates = %d, want 8 (ADR-127)", MaxCandidates)
	}
	if MaxReflexiveCandidates != 4 {
		t.Fatalf("MaxReflexiveCandidates = %d, want 4", MaxReflexiveCandidates)
	}
	if ClassReflexive >= ClassRelay || ClassRelay >= ClassLocal {
		t.Fatalf("unexpected class priority order: reflexive=%d relay=%d local=%d", ClassReflexive, ClassRelay, ClassLocal)
	}

	// Provide local addresses spanning every section 12 retention tier, plus
	// duplicates and a v4-mapped IPv6 address that must normalize to IPv4.
	inv.SetLocal([]netip.Addr{
		mustAddr("100.64.0.10"),         // tier 4: CGNAT
		mustAddr("100.64.0.2"),          // tier 4: CGNAT
		mustAddr("192.168.1.5"),         // tier 3: RFC 1918
		mustAddr("10.0.0.9"),            // tier 3: RFC 1918
		mustAddr("172.16.0.3"),          // tier 3: RFC 1918
		mustAddr("fd00::1"),             // tier 2: ULA
		mustAddr("2001:db8::2"),         // tier 1: global IPv6
		mustAddr("2001:db8::1"),         // tier 1: global IPv6
		mustAddr("198.51.100.2"),        // tier 0: public IPv4
		mustAddr("198.51.100.1"),        // tier 0: public IPv4
		mustAddr("::ffff:198.51.100.1"), // duplicate after unmap
	}, 51820)

	snap := inv.Snapshot()
	if len(snap.Candidates) != MaxCandidates {
		t.Fatalf("len(Candidates) = %d, want %d", len(snap.Candidates), MaxCandidates)
	}
	wantLocalOrder := []netip.AddrPort{
		mustAddrPort("198.51.100.1:51820"),
		mustAddrPort("198.51.100.2:51820"),
		mustAddrPort("[2001:db8::1]:51820"),
		mustAddrPort("[2001:db8::2]:51820"),
		mustAddrPort("[fd00::1]:51820"),
		mustAddrPort("10.0.0.9:51820"),
		mustAddrPort("172.16.0.3:51820"),
		mustAddrPort("192.168.1.5:51820"),
	}
	if got := addrsOf(snap, ClassLocal); !slices.Equal(got, wantLocalOrder) {
		t.Fatalf("local order = %v, want %v", got, wantLocalOrder)
	}
	if len(addrsOf(snap, ClassRelay)) != 0 {
		t.Fatalf("relay slot must hold no address in P2-01")
	}

	// Verify Snapshot returns a copy.
	snap.Candidates[0].AddrPort = mustAddrPort("203.0.113.99:1")
	if inv.Snapshot().Candidates[0].AddrPort != wantLocalOrder[0] {
		t.Fatalf("Snapshot mutated internal inventory state")
	}

	// Add 5 distinct reflexive observations from 5 STUN servers: only the 4
	// newest reflexive entries are retained, so symmetric NAT cannot push out
	// every local address.
	servers := []netip.AddrPort{
		mustAddrPort("203.0.113.10:3478"),
		mustAddrPort("203.0.113.11:3478"),
		mustAddrPort("203.0.113.12:3478"),
		mustAddrPort("203.0.113.13:3478"),
		mustAddrPort("203.0.113.14:3478"),
	}
	reflexive := []netip.AddrPort{
		mustAddrPort("192.0.2.1:40001"),
		mustAddrPort("192.0.2.2:40002"),
		mustAddrPort("192.0.2.3:40003"),
		mustAddrPort("192.0.2.4:40004"),
		mustAddrPort("192.0.2.5:40005"),
	}
	for i := range servers {
		clk.Advance(time.Second)
		if !inv.ObserveReflexive(reflexive[i], servers[i]) {
			t.Fatalf("ObserveReflexive(%d) refused valid observation", i)
		}
	}

	snap = inv.Snapshot()
	if len(snap.Candidates) != MaxCandidates {
		t.Fatalf("len(Candidates) = %d, want %d", len(snap.Candidates), MaxCandidates)
	}
	wantRefl := []netip.AddrPort{
		reflexive[4],
		reflexive[3],
		reflexive[2],
		reflexive[1],
	}
	if got := addrsOf(snap, ClassReflexive); !slices.Equal(got, wantRefl) {
		t.Fatalf("reflexive = %v, want %v (newest first, capped at 4)", got, wantRefl)
	}
	wantKeptLocal := wantLocalOrder[:4]
	if got := addrsOf(snap, ClassLocal); !slices.Equal(got, wantKeptLocal) {
		t.Fatalf("kept local = %v, want %v", got, wantKeptLocal)
	}
	// Reflexive entries always precede local entries.
	if snap.Candidates[0].Class != ClassReflexive || snap.Candidates[4].Class != ClassLocal {
		t.Fatalf("unexpected class layout in snapshot: %v", snap.Candidates)
	}
	// Verify canonical IPv4 unmapping on ObserveReflexive.
	clk.Advance(time.Second)
	if !inv.ObserveReflexive(mustAddrPort("[::ffff:192.0.2.55]:41000"), mustAddrPort("203.0.113.20:3478")) {
		t.Fatal("expected v4-mapped reflexive address to normalize to IPv4")
	}
	if got := inv.Snapshot().Candidates[0].AddrPort; got != mustAddrPort("192.0.2.55:41000") || got.Addr().Is4In6() {
		t.Fatalf("reflexive[0] = %v, want canonical IPv4 192.0.2.55:41000", got)
	}

	// Verify S1 changing its mapping replaces M1 only when no other server
	// supports M1, and preserves M1 when S2 still supports it.
	clk2 := newFakeClock()
	inv2 := New(clk2.Now)
	s1 := mustAddrPort("203.0.113.1:3478")
	s2 := mustAddrPort("203.0.113.2:3478")
	m1 := mustAddrPort("192.0.2.10:40001")
	m2 := mustAddrPort("192.0.2.11:40002")
	inv2.ObserveReflexive(m1, s1)
	clk2.Advance(time.Second)
	inv2.ObserveReflexive(m2, s1)
	if got := addrsOf(inv2.Snapshot(), ClassReflexive); !slices.Equal(got, []netip.AddrPort{m2}) {
		t.Fatalf("after S1 changed mapping alone: reflexive = %v, want [%v]", got, m2)
	}
	clk2.Advance(time.Second)
	inv2.ObserveReflexive(m2, s2)
	clk2.Advance(time.Second)
	inv2.ObserveReflexive(m1, s1)
	if got := addrsOf(inv2.Snapshot(), ClassReflexive); !slices.Equal(got, []netip.AddrPort{m1, m2}) {
		t.Fatalf("with S2 still holding m2: reflexive = %v, want [%v %v]", got, m1, m2)
	}

	// Verify NetInterfaceProvider works without error and returns only valid
	// canonical local addresses.
	liveAddrs, _, err := LocalAddresses(NetInterfaceProvider{}, Exclude{OverlayInterface: "zedhub0"})
	if err != nil {
		t.Fatalf("NetInterfaceProvider LocalAddresses failed: %v", err)
	}
	for _, a := range liveAddrs {
		if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			t.Fatalf("NetInterfaceProvider returned excluded address: %v", a)
		}
	}

	// Port 0 clears local candidates.
	inv.SetLocal([]netip.Addr{mustAddr("198.51.100.1")}, 0)
	if got := addrsOf(inv.Snapshot(), ClassLocal); len(got) != 0 {
		t.Fatalf("expected no local candidates for port 0, got %v", got)
	}
}

func TestCandidateInventoryLocalExclusions(t *testing.T) {
	p := staticProvider{
		ifaces: []Interface{
			{
				Name:  "zedhub0",
				Flags: net.FlagUp,
				Addrs: []netip.Addr{mustAddr("100.64.0.1"), mustAddr("198.51.100.99")},
			},
			{
				Name:  "down0",
				Flags: 0,
				Addrs: []netip.Addr{mustAddr("198.51.100.88")},
			},
			{
				// Interface names other than Exclude.OverlayInterface must NOT be filtered (Q-P201-6).
				Name:  "docker0",
				Flags: net.FlagUp,
				Addrs: []netip.Addr{
					mustAddr("172.17.0.1"),
					mustAddr("10.0.0.1"),
					mustAddr("192.168.1.1"),
					mustAddr("fd00::10"),
					mustAddr("100.64.0.5"), // own overlay addr: excluded
					mustAddr("100.64.0.6"), // other CGNAT addr: kept
					mustAddr("127.0.0.1"),
					mustAddr("::1"),
					mustAddr("0.0.0.0"),
					mustAddr("::"),
					mustAddr("224.0.0.1"),
					mustAddr("ff02::1"),
					mustAddr("169.254.1.2"),
					mustAddr("fe80::1"),
					mustAddr("fe80::1").WithZone("docker0"),
					mustAddr("2001:db8::9").WithZone("docker0"),
					mustAddr("255.255.255.255"),
					mustAddr("::ffff:127.0.0.1"),     // unmaps to loopback -> excluded
					mustAddr("::ffff:100.64.0.5"),    // unmaps to self overlay -> excluded
					mustAddr("::ffff:198.51.100.10"), // unmaps to canonical IPv4 -> kept
					mustAddr("198.51.100.10"),        // duplicate after unmap -> once
					mustAddr("2001:db8::5"),
					netip.Addr{},
				},
			},
			{
				Name:  "veth123",
				Flags: net.FlagUp,
				Addrs: []netip.Addr{
					mustAddr("198.51.100.10"), // duplicate across interfaces -> once
					mustAddr("192.0.2.7"),
				},
			},
		},
	}

	got, truncated, err := LocalAddresses(p, Exclude{
		OverlayInterface: "zedhub0",
		OverlayAddrs:     []netip.Addr{mustAddr("100.64.0.5"), mustAddr("fd00::99")},
	})
	if err != nil {
		t.Fatalf("LocalAddresses error: %v", err)
	}
	if truncated {
		t.Fatal("unexpected truncation")
	}

	want := []netip.Addr{
		mustAddr("192.0.2.7"),
		mustAddr("198.51.100.10"),
		mustAddr("2001:db8::5"),
		mustAddr("fd00::10"),
		mustAddr("10.0.0.1"),
		mustAddr("172.17.0.1"),
		mustAddr("192.168.1.1"),
		mustAddr("100.64.0.6"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("LocalAddresses = %v, want %v", got, want)
	}

	// Nil provider and provider error must fail with sanitized sentinel errors.
	if _, _, err := LocalAddresses(nil, Exclude{}); !errors.Is(err, ErrNilProvider) {
		t.Fatalf("nil provider err = %v, want ErrNilProvider", err)
	}
	rawErr := errors.New("boom 192.0.2.99 zedhub0")
	if _, _, err := LocalAddresses(staticProvider{err: rawErr}, Exclude{}); !errors.Is(err, ErrInterfaceEnum) || strings.Contains(err.Error(), "192.0.2.99") || strings.Contains(err.Error(), "zedhub0") {
		t.Fatalf("provider error leaked raw text: %v", err)
	}
}

func TestCandidateInventoryLocalCapsAndTruncation(t *testing.T) {
	// Interface cap: 256.
	ifaces := make([]Interface, MaxInterfaces+2)
	for i := range ifaces {
		b := byte(i%250 + 1)
		ifaces[i] = Interface{
			Name:  fmt.Sprintf("eth%d", i),
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.AddrFrom4([4]byte{198, 51, byte(i/250 + 1), b})},
		}
	}
	got, truncated, err := LocalAddresses(staticProvider{ifaces: ifaces}, Exclude{})
	if err != nil {
		t.Fatalf("LocalAddresses interface cap error: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncation when interface count exceeds MaxInterfaces")
	}
	if len(got) == 0 || len(got) > MaxInterfaces {
		t.Fatalf("len(got) = %d, want in [1, %d]", len(got), MaxInterfaces)
	}

	// Address cap: 1024.
	manyAddrs := make([]netip.Addr, MaxScannedAddresses+10)
	for i := range manyAddrs {
		manyAddrs[i] = netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
	}
	got, truncated, err = LocalAddresses(staticProvider{ifaces: []Interface{{
		Name:  "eth0",
		Flags: net.FlagUp,
		Addrs: manyAddrs,
	}}}, Exclude{})
	if err != nil {
		t.Fatalf("LocalAddresses address cap error: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncation when address count exceeds MaxScannedAddresses")
	}
	if len(got) != MaxScannedAddresses {
		t.Fatalf("len(got) = %d, want %d", len(got), MaxScannedAddresses)
	}
}

func TestCandidateInventoryStalenessAndChangeDetection(t *testing.T) {
	clk := newFakeClock()
	inv := New(clk.Now)
	ch := inv.Changes()
	if cap(ch) != 1 {
		t.Fatalf("cap(Changes()) = %d, want 1", cap(ch))
	}
	if _, ok := inv.NextExpiry(); ok {
		t.Fatal("empty inventory must report no expiry")
	}

	// Initial local set bumps version and signals once.
	inv.SetLocal([]netip.Addr{mustAddr("192.168.1.5")}, 51820)
	s1 := inv.Snapshot()
	if s1.Version != 1 || !drainSignal(ch) {
		t.Fatalf("after initial SetLocal: version=%d signaled=%v", s1.Version, false)
	}

	// Same local set does not bump version or signal.
	inv.SetLocal([]netip.Addr{mustAddr("192.168.1.5")}, 51820)
	if v := inv.Snapshot().Version; v != 1 || drainSignal(ch) {
		t.Fatalf("unchanged SetLocal changed version=%d or signaled", v)
	}

	sA := mustAddrPort("203.0.113.10:3478")
	sB := mustAddrPort("203.0.113.11:3478")
	rA := mustAddrPort("192.0.2.1:40001")
	rB := mustAddrPort("192.0.2.2:40002")

	// First reflexive observation bumps version to 2.
	t0 := clk.Now()
	if !inv.ObserveReflexive(rA, sA) {
		t.Fatal("ObserveReflexive(rA, sA) failed")
	}
	s2 := inv.Snapshot()
	if s2.Version != 2 || !drainSignal(ch) {
		t.Fatalf("after rA: version=%d", s2.Version)
	}
	if exp, ok := inv.NextExpiry(); !ok || !exp.Equal(t0.Add(ReflexiveTTL)) {
		t.Fatalf("NextExpiry = %v, %v; want %v", exp, ok, t0.Add(ReflexiveTTL))
	}

	// Refreshing rA from another server (same addrPort) does NOT bump version
	// or signal, but extends expiry.
	clk.Advance(30 * time.Second)
	t1 := clk.Now()
	if !inv.ObserveReflexive(rA, sB) {
		t.Fatal("ObserveReflexive(rA, sB) failed")
	}
	if v := inv.Snapshot().Version; v != 2 || drainSignal(ch) {
		t.Fatalf("refreshing same reflexive addr bumped version=%d or signaled", v)
	}
	if exp, ok := inv.NextExpiry(); !ok || !exp.Equal(t1.Add(ReflexiveTTL)) {
		t.Fatalf("NextExpiry after refresh = %v, %v; want %v", exp, ok, t1.Add(ReflexiveTTL))
	}

	// Second distinct reflexive address from another server is kept as its own
	// entry and bumps version to 3.
	if !inv.ObserveReflexive(rB, sA) {
		t.Fatal("ObserveReflexive(rB, sA) failed")
	}
	// Multiple changes coalesce into a single buffered signal.
	inv.SetLocal([]netip.Addr{mustAddr("192.168.1.5"), mustAddr("192.168.1.6")}, 51820)
	if !drainSignal(ch) {
		t.Fatal("expected coalesced signal")
	}
	if drainSignal(ch) {
		t.Fatal("expected only one coalesced signal")
	}
	s3 := inv.Snapshot()
	if s3.Version != 4 {
		t.Fatalf("version = %d, want 4", s3.Version)
	}
	if got := addrsOf(s3, ClassReflexive); !slices.Equal(got, []netip.AddrPort{rB, rA}) {
		t.Fatalf("reflexive = %v, want [%v %v]", got, rB, rA)
	}

	// Just before 120s TTL: both reflexive entries remain.
	clk.Advance(ReflexiveTTL - time.Millisecond)
	if got := addrsOf(inv.Snapshot(), ClassReflexive); len(got) != 2 {
		t.Fatalf("before TTL: reflexive = %v, want 2", got)
	}

	// At exact 120s TTL: NextExpiry prunes expired entries, bumps version,
	// and signals Changes().
	clk.Advance(time.Millisecond)
	if exp, ok := inv.NextExpiry(); ok {
		t.Fatalf("after TTL: NextExpiry = %v, want none", exp)
	}
	if !drainSignal(ch) {
		t.Fatal("expected change signal on TTL expiry via NextExpiry")
	}
	s4 := inv.Snapshot()
	if s4.Version != 5 {
		t.Fatalf("version after expiry = %d, want 5", s4.Version)
	}
	if len(addrsOf(s4, ClassReflexive)) != 0 {
		t.Fatalf("expected reflexive entries expired, got %v", addrsOf(s4, ClassReflexive))
	}

	// Lower-priority local addresses promote back into the 8-entry snapshot
	// when reflexive entries expire.
	clk3 := newFakeClock()
	inv3 := New(clk3.Now)
	inv3.SetLocal([]netip.Addr{
		mustAddr("198.51.100.1"),
		mustAddr("198.51.100.2"),
		mustAddr("198.51.100.3"),
		mustAddr("198.51.100.4"),
		mustAddr("198.51.100.5"),
		mustAddr("198.51.100.6"),
	}, 51820)
	for i := range 4 {
		inv3.ObserveReflexive(
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), uint16(40001+i)),
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 3478),
		)
	}
	if len(addrsOf(inv3.Snapshot(), ClassLocal)) != 4 {
		t.Fatalf("expected 4 local candidates alongside 4 reflexive, got %d", len(addrsOf(inv3.Snapshot(), ClassLocal)))
	}
	clk3.Advance(ReflexiveTTL)
	if got := addrsOf(inv3.Snapshot(), ClassLocal); len(got) != 6 {
		t.Fatalf("expected 6 local candidates promoted after reflexive expiry, got %d", len(got))
	}

	// Concurrent use must stay free of panics and preserve invariants.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(id*50 + j + 1)})
				srv := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(id + 1)}), 3478)
				inv.ObserveReflexive(netip.AddrPortFrom(ip, uint16(40000+j)), srv)
				inv.SetLocal([]netip.Addr{mustAddr("192.168.1.5"), mustAddr("10.0.0.1")}, 51820)
				_ = inv.Snapshot()
				_, _ = inv.NextExpiry()
				_ = inv.String()
				_ = inv.LogValue()
			}
		}(i)
	}
	wg.Wait()
	if got := inv.Snapshot(); len(got.Candidates) > MaxCandidates || len(addrsOf(got, ClassReflexive)) > MaxReflexiveCandidates {
		t.Fatalf("concurrent bounds violated: total=%d refl=%d", len(got.Candidates), len(addrsOf(got, ClassReflexive)))
	}
}

func TestCandidateInventoryRedaction(t *testing.T) {
	clk := newFakeClock()
	inv := New(clk.Now)
	local := mustAddr("198.51.100.7")
	refl := mustAddrPort("192.0.2.42:45678")
	inv.SetLocal([]netip.Addr{local}, 51820)
	inv.ObserveReflexive(refl, mustAddrPort("203.0.113.9:3478"))
	snap := inv.Snapshot()

	canaries := []string{"198.51.100.7", "51820", "192.0.2.42", "45678", "203.0.113.9", "3478", "zedhub0"}
	for _, s := range []string{
		inv.String(),
		snap.String(),
		snap.Candidates[0].String(),
		snap.Candidates[1].String(),
		(Exclude{OverlayInterface: "zedhub0", OverlayAddrs: []netip.Addr{local}}).String(),
		(Interface{Name: "zedhub0", Addrs: []netip.Addr{local}}).String(),
		fmt.Sprint(inv.LogValue()),
		fmt.Sprint(snap.LogValue()),
		fmt.Sprint(snap.Candidates[0].LogValue()),
		fmt.Sprint(snap.Candidates[1].LogValue()),
		fmt.Sprint((Exclude{OverlayInterface: "zedhub0", OverlayAddrs: []netip.Addr{local}}).LogValue()),
		fmt.Sprint((Interface{Name: "zedhub0", Addrs: []netip.Addr{local}}).LogValue()),
	} {
		for _, canary := range canaries {
			if strings.Contains(s, canary) {
				t.Fatalf("redacted output %q leaked %q", s, canary)
			}
		}
	}

	// Ensure slog.LogValuer is implemented cleanly.
	var _ slog.LogValuer = inv
	var _ slog.LogValuer = snap
	var _ slog.LogValuer = Candidate{}

	// Structs must have no field for keys, errors, or interface names.
	for _, typ := range []reflect.Type{
		reflect.TypeFor[Candidate](),
		reflect.TypeFor[Snapshot](),
		reflect.TypeFor[Inventory](),
	} {
		for i := range typ.NumField() {
			name := strings.ToLower(typ.Field(i).Name)
			if strings.Contains(name, "key") || strings.Contains(name, "err") || strings.Contains(name, "iface") || strings.Contains(name, "interface") || strings.Contains(name, "ifname") {
				t.Fatalf("%s has forbidden field %q", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}

func FuzzCandidateInventory(f *testing.F) {
	f.Add([]byte{192, 0, 2, 1}, uint16(40000), []byte{203, 0, 113, 1}, uint16(3478), uint8(0))
	f.Add([]byte{127, 0, 0, 1}, uint16(51820), []byte{203, 0, 113, 2}, uint16(3478), uint8(1))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 3}, uint16(1234), []byte{203, 0, 113, 3}, uint16(3478), uint8(2))
	f.Add([]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, uint16(1234), []byte{203, 0, 113, 4}, uint16(3478), uint8(3))

	f.Fuzz(func(t *testing.T, addrBytes []byte, port uint16, srvBytes []byte, srvPort uint16, flags uint8) {
		clk := newFakeClock()
		inv := New(clk.Now)

		var addr netip.Addr
		if a, ok := netip.AddrFromSlice(addrBytes); ok {
			addr = a
			if flags&1 != 0 {
				addr = addr.WithZone("eth0")
			}
		}
		var srv netip.Addr
		if s, ok := netip.AddrFromSlice(srvBytes); ok {
			srv = s
		}

		ap := netip.AddrPortFrom(addr, port)
		sp := netip.AddrPortFrom(srv, srvPort)
		inv.ObserveReflexive(ap, sp)
		inv.SetLocal([]netip.Addr{addr, mustAddr("100.64.0.5"), mustAddr("192.168.1.10")}, port)

		snap := inv.Snapshot()
		if len(snap.Candidates) > MaxCandidates {
			t.Fatalf("exceeded MaxCandidates: %d", len(snap.Candidates))
		}
		seen := make(map[struct {
			c  Class
			ap netip.AddrPort
		}]struct{}, len(snap.Candidates))
		reflCount := 0
		for _, c := range snap.Candidates {
			if !c.AddrPort.IsValid() || c.AddrPort.Port() == 0 {
				t.Fatalf("invalid candidate port: %v", c.AddrPort)
			}
			a := c.AddrPort.Addr()
			if a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				t.Fatalf("forbidden address admitted: %v", c.AddrPort)
			}
			k := struct {
				c  Class
				ap netip.AddrPort
			}{c.Class, c.AddrPort}
			if _, dup := seen[k]; dup {
				t.Fatalf("duplicate candidate: %+v", k)
			}
			seen[k] = struct{}{}
			if c.Class == ClassReflexive {
				reflCount++
			}
		}
		if reflCount > MaxReflexiveCandidates {
			t.Fatalf("exceeded MaxReflexiveCandidates: %d", reflCount)
		}

		got, _, err := LocalAddresses(staticProvider{ifaces: []Interface{{
			Name:  "eth0",
			Flags: net.FlagUp,
			Addrs: []netip.Addr{addr, mustAddr("100.64.0.5")},
		}}}, Exclude{
			OverlayInterface: "zedhub0",
			OverlayAddrs:     []netip.Addr{mustAddr("100.64.0.5")},
		})
		if err != nil {
			t.Fatalf("LocalAddresses failed: %v", err)
		}
		for _, a := range got {
			if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == mustAddr("100.64.0.5") || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				t.Fatalf("LocalAddresses admitted forbidden address: %v", a)
			}
		}
	})
}
