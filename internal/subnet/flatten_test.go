package subnet

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

func rules(list ...string) []Rule {
	var out []Rule
	for _, s := range list {
		prefix, ports, _ := strings.Cut(s, " ")
		r := Rule{Destination: netip.MustParsePrefix(prefix)}
		var from, to uint16
		if n, _ := fmt.Sscanf(ports, "%d-%d", &from, &to); n == 2 {
			r.Ports = []Ports{{from, to}}
		}
		out = append(out, r)
	}
	return out
}

func TestFlatten(t *testing.T) {
	for _, c := range []struct {
		name  string
		rules []Rule
		want  string
	}{
		{"nothing", nil, "[]"},
		{"one", rules("192.0.2.0/24 80-80"), "[{192.0.2.0 192.0.2.255 {80 80}}]"},
		{"host inside", rules("192.0.2.0/24 80-80", "192.0.2.7/32 81-90"),
			"[{192.0.2.0 192.0.2.6 {80 80}} {192.0.2.7 192.0.2.7 {80 90}} {192.0.2.8 192.0.2.255 {80 80}}]"},
		{"no ports", rules("2001:db8::/126", "2001:db8::/127"), "[{2001:db8:: 2001:db8::1 {0 0}} {2001:db8::2 2001:db8::3 {0 0}}]"},
		{"gap", rules("192.0.2.0/32 1-1", "192.0.2.2/32 1-1"), "[{192.0.2.0 192.0.2.0 {1 1}} {192.0.2.2 192.0.2.2 {1 1}}]"},
		{"last port", rules("192.0.2.0/32 65535-65535", "192.0.2.0/32 1-65535"), "[{192.0.2.0 192.0.2.0 {1 65535}}]"},
	} {
		got, ok := Flatten(c.rules, 10)
		if !ok || fmt.Sprint(got) != c.want {
			t.Errorf("%s: %v, %t", c.name, got, ok)
		}
	}
	if _, ok := Flatten(rules("192.0.2.0/24 80-80", "192.0.2.7/32 90-90"), 3); ok {
		t.Error("four segments passed a limit of three")
	}
}

// The segments permit exactly what the rules permit, and no two overlap.
func TestAB11_FlattenKeepsTheMeaning(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable test data.
	for range 300 {
		var in []Rule
		for range 1 + rng.IntN(8) {
			p, err := netip.AddrFrom4([4]byte{192, 0, 2, byte(rng.IntN(16))}).Prefix(28 + rng.IntN(5))
			if err != nil {
				t.Fatal(err)
			}
			from := uint16(1 + rng.IntN(6))
			in = append(in, Rule{p, []Ports{{from, from + uint16(rng.IntN(3))}}})
		}
		segments, ok := Flatten(in, 1000)
		if !ok {
			t.Fatal("too many segments")
		}
		for host := range 18 {
			a := netip.AddrFrom4([4]byte{192, 0, 2, byte(host)})
			for port := range uint16(10) {
				want, got := false, 0
				for _, r := range in {
					want = want || r.Destination.Contains(a) && r.Ports[0].From <= port && port <= r.Ports[0].To
				}
				for _, s := range segments {
					if s.First.Compare(a) <= 0 && a.Compare(s.Last) <= 0 && s.Ports.From <= port && port <= s.Ports.To {
						got++
					}
				}
				if want != (got == 1) || got > 1 {
					t.Fatalf("%v: %s port %d: want %t, in %d segments %v", in, a, port, want, got, segments)
				}
			}
		}
	}
}
