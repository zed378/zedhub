package abuse_test

import (
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
)

type abInterfaceProvider struct {
	ifaces []candidate.Interface
	err    error
}

func (p abInterfaceProvider) Interfaces() ([]candidate.Interface, error) {
	return p.ifaces, p.err
}

func TestAB07_STUN_CandidateBoundsAndExclusions(t *testing.T) {
	now := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	inv := candidate.New(func() time.Time {
		now = now.Add(time.Second)
		return now
	})

	// Flood with hostile local and reflexive addresses: none may enter the inventory.
	forbidden := []netip.Addr{
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("::"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("169.254.1.1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fe80::1").WithZone("eth0"),
		netip.MustParseAddr("2001:db8::1").WithZone("eth0"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("::ffff:127.0.0.1"),
		netip.MustParseAddr("::ffff:169.254.1.1"),
	}
	srv := netip.MustParseAddrPort("203.0.113.1:3478")
	for _, a := range forbidden {
		if inv.ObserveReflexive(netip.AddrPortFrom(a, 40000), srv) {
			t.Errorf("ObserveReflexive accepted forbidden address")
		}
	}
	if inv.ObserveReflexive(netip.MustParseAddrPort("192.0.2.1:0"), srv) {
		t.Error("ObserveReflexive accepted port 0")
	}
	if inv.ObserveReflexive(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("0.0.0.0:3478")) {
		t.Error("ObserveReflexive accepted unspecified server")
	}
	if inv.ObserveReflexive(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("203.0.113.1:0")) {
		t.Error("ObserveReflexive accepted server port 0")
	}
	inv.SetLocal(forbidden, 51820)
	if len(inv.Snapshot().Candidates) != 0 {
		t.Fatalf("forbidden addresses entered inventory: %d", len(inv.Snapshot().Candidates))
	}

	// Symmetric NAT flood of 20 distinct reflexive observations must remain
	// capped at 4 reflexive entries so local candidates cannot be pushed out.
	localAddrs := make([]netip.Addr, 12)
	for i := range localAddrs {
		localAddrs[i] = netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)})
	}
	inv.SetLocal(localAddrs, 51820)
	for i := range 20 {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), uint16(40000+i))
		sp := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 3478)
		if !inv.ObserveReflexive(ap, sp) {
			t.Fatalf("ObserveReflexive rejected valid entry %d", i)
		}
	}
	snap := inv.Snapshot()
	if len(snap.Candidates) != candidate.MaxCandidates {
		t.Fatalf("len(Candidates) = %d, want %d", len(snap.Candidates), candidate.MaxCandidates)
	}
	refl, local := 0, 0
	for _, c := range snap.Candidates {
		switch c.Class {
		case candidate.ClassReflexive:
			refl++
		case candidate.ClassLocal:
			local++
		}
	}
	if refl != candidate.MaxReflexiveCandidates || local != candidate.MaxCandidates-candidate.MaxReflexiveCandidates {
		t.Fatalf("class counts: reflexive=%d local=%d", refl, local)
	}

	// Local enumeration excludes overlay interface and overlay addresses and
	// truncates cleanly at 256 interfaces / 1024 addresses.
	ifaces := make([]candidate.Interface, candidate.MaxInterfaces+5)
	for i := range ifaces {
		ifaces[i] = candidate.Interface{
			Name:  fmt.Sprintf("en%d", i),
			Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.AddrFrom4([4]byte{198, 51, byte(i/250 + 1), byte(i%250 + 1)})},
		}
	}
	ifaces[0] = candidate.Interface{
		Name:  "zedhub0",
		Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.250")},
	}
	got, truncated, err := candidate.LocalAddresses(abInterfaceProvider{ifaces: ifaces}, candidate.Exclude{
		OverlayInterface: "zedhub0",
		OverlayAddrs:     []netip.Addr{netip.MustParseAddr("100.64.0.7")},
	})
	if err != nil || !truncated {
		t.Fatalf("LocalAddresses truncation: truncated=%v err=%v", truncated, err)
	}
	for _, a := range got {
		if a == netip.MustParseAddr("198.51.100.250") || a == netip.MustParseAddr("100.64.0.7") {
			t.Fatal("excluded overlay address leaked into local candidates")
		}
	}
}

func TestAB21_STUN_CandidateInventoryNoPrivateKeysOrRawErrors(t *testing.T) {
	// Synthetic split-literal canaries (never committed as secret patterns).
	keyCanary := "ZH-" + "TEST-" + "PRIVKEY-" + "CANARY"
	rawErr := fmt.Errorf("%s %s %s", "raw-error-canary", "192.0.2.77", "zedhub0")

	if _, _, err := candidate.LocalAddresses(abInterfaceProvider{err: rawErr}, candidate.Exclude{}); err == nil {
		t.Fatal("expected error from failing provider")
	} else if strings.Contains(err.Error(), "raw-error-canary") || strings.Contains(err.Error(), "192.0.2.77") || strings.Contains(err.Error(), "zedhub0") {
		t.Fatalf("LocalAddresses leaked raw provider error: %v", err)
	}

	inv := candidate.New(nil)
	local := netip.MustParseAddr("198.51.100.12")
	refl := netip.MustParseAddrPort("192.0.2.34:41234")
	srv := netip.MustParseAddrPort("203.0.113.56:3478")
	inv.SetLocal([]netip.Addr{local}, 51820)
	inv.ObserveReflexive(refl, srv)
	snap := inv.Snapshot()

	outputs := []string{
		inv.String(),
		snap.String(),
		fmt.Sprint(inv.LogValue()),
		fmt.Sprint(snap.LogValue()),
		(candidate.Exclude{OverlayInterface: "zedhub0", OverlayAddrs: []netip.Addr{local}}).String(),
		fmt.Sprint((candidate.Exclude{OverlayInterface: "zedhub0", OverlayAddrs: []netip.Addr{local}}).LogValue()),
		(candidate.Interface{Name: "zedhub0", Addrs: []netip.Addr{local}}).String(),
		fmt.Sprint((candidate.Interface{Name: "zedhub0", Addrs: []netip.Addr{local}}).LogValue()),
	}
	for _, c := range snap.Candidates {
		outputs = append(outputs, c.String(), fmt.Sprint(c.LogValue()))
	}
	for _, out := range outputs {
		for _, canary := range []string{keyCanary, "198.51.100.12", "51820", "192.0.2.34", "41234", "203.0.113.56", "3478", "zedhub0"} {
			if strings.Contains(out, canary) {
				t.Fatalf("output %q leaked canary %q", out, canary)
			}
		}
	}

	// Ensure candidate and inventory types hold no key, error, or interface name fields.
	for _, typ := range []reflect.Type{
		reflect.TypeFor[candidate.Candidate](),
		reflect.TypeFor[candidate.Snapshot](),
		reflect.TypeFor[candidate.Inventory](),
	} {
		for i := range typ.NumField() {
			f := typ.Field(i)
			name := strings.ToLower(f.Name)
			if strings.Contains(name, "key") || strings.Contains(name, "err") || strings.Contains(name, "iface") || strings.Contains(name, "interface") || strings.Contains(name, "ifname") {
				t.Fatalf("%s contains forbidden field %q", typ.Name(), f.Name)
			}
			if f.Type == reflect.TypeFor[error]() {
				t.Fatalf("%s contains error-typed field %q", typ.Name(), f.Name)
			}
		}
	}
}
