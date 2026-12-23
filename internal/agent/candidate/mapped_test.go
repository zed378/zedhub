package candidate

import (
	"net/netip"
	"testing"
	"time"
)

func TestMappedAddressIsAReflexiveCandidate(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	inv := New(func() time.Time { return now })
	ap := netip.MustParseAddrPort
	addrs := func() (out []netip.AddrPort) {
		for _, c := range inv.Snapshot().Candidates {
			if c.Class == ClassReflexive {
				out = append(out, c.AddrPort)
			}
		}
		return out
	}
	mapped := ap("8.8.4.4:47000")
	for i := range 5 {
		now = now.Add(time.Second)
		inv.ObserveReflexive(netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), uint16(100+i)), netip.AddrPortFrom(netip.MustParseAddr("9.9.9.9"), uint16(1+i)))
	}
	inv.SetMapped(mapped, now.Add(time.Hour))
	if got := addrs(); len(got) != MaxReflexiveCandidates || got[0] != mapped || got[1] != ap("8.8.8.8:104") {
		t.Fatalf("got %d reflexive entries, want the mapped one first within the limit", len(got))
	}

	// STUN reports the same address: one entry, which outlives the mapping.
	inv.ObserveReflexive(mapped, ap("9.9.9.9:9"))
	if got := addrs(); got[0] != mapped || got[1] == mapped {
		t.Fatal("the same address is listed twice")
	}
	<-inv.Changes()
	inv.SetMapped(netip.AddrPort{}, time.Time{})
	if got := addrs(); len(got) == 0 || got[0] != mapped {
		t.Fatal("the STUN observation was lost with the mapping")
	}
	select {
	case <-inv.Changes():
		t.Fatal("a change was reported for the same set")
	default:
	}
}

func TestMappedAddressEndsWithItsLease(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	inv := New(func() time.Time { return now })
	inv.SetMapped(netip.MustParseAddrPort("8.8.4.4:47000"), now.Add(time.Hour))
	v := inv.Snapshot().Version
	inv.SetMapped(netip.MustParseAddrPort("8.8.4.4:47000"), now.Add(2*time.Hour)) // renewal
	if s := inv.Snapshot(); s.Version != v || len(s.Candidates) != 1 {
		t.Fatal("a renewal must not look like a change")
	}
	if at, ok := inv.NextExpiry(); !ok || !at.Equal(now.Add(2*time.Hour)) {
		t.Fatal("wrong expiry")
	}
	now = now.Add(2 * time.Hour)
	if s := inv.Snapshot(); len(s.Candidates) != 0 {
		t.Fatal("the address outlived its lease")
	}
	for _, bad := range []string{"127.0.0.1:1", "0.0.0.0:1", "8.8.8.8:0", "224.0.0.1:5"} {
		inv.SetMapped(netip.MustParseAddrPort(bad), now.Add(time.Hour))
		if len(inv.Snapshot().Candidates) != 0 {
			t.Fatalf("accepted %s", bad)
		}
	}
}
