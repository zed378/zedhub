package subnet

import (
	"cmp"
	"net/netip"
	"slices"
)

// MaxSegments bounds the segments of all route rules of a node in one direction
// (ADR-214, initial value). The controller refuses a policy beyond it, so an
// agent meets the limit only with a faulty controller.
const MaxSegments = 2048

// Ports includes both ends.
type Ports struct{ From, To uint16 }

// Rule permits ports of a destination. Without ports it permits a protocol that
// has none.
type Rule struct {
	Destination netip.Prefix
	Ports       []Ports
}

// Segment permits one port range, or no port at all, for a range of addresses.
type Segment struct {
	First, Last netip.Addr
	Ports       Ports
}

// Flatten turns the rules of one source, protocol and address family into
// segments that do not overlap. The packet filter needs that: a set of the
// kernel refuses an element that overlaps another one. The second value is false
// if there would be more than limit segments.
func Flatten(rules []Rule, limit int) ([]Segment, bool) {
	var starts []netip.Addr
	for _, r := range rules {
		starts = append(starts, r.Destination.Addr())
		// No valid prefix ends at the last address of a family (Parse).
		if next := LastAddr(r.Destination).Next(); next.IsValid() {
			starts = append(starts, next)
		}
	}
	slices.SortFunc(starts, netip.Addr.Compare)
	starts = slices.Compact(starts)
	var out []Segment
	for i, first := range starts {
		var ports []Ports
		covered := false
		for _, r := range rules {
			if r.Destination.Contains(first) {
				covered = true
				ports = append(ports, r.Ports...)
			}
		}
		if !covered {
			continue
		}
		last := first
		if i+1 < len(starts) {
			last = starts[i+1].Prev()
		}
		for _, p := range mergePorts(ports) {
			if len(out) == limit {
				return nil, false
			}
			out = append(out, Segment{First: first, Last: last, Ports: p})
		}
	}
	return out, true
}

// LastAddr returns the last address of a prefix.
func LastAddr(p netip.Prefix) netip.Addr {
	raw := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(raw)*8; bit++ {
		raw[bit/8] |= 0x80 >> (bit % 8)
	}
	last, _ := netip.AddrFromSlice(raw)
	return last
}

// mergePorts joins overlapping and adjacent ranges. Without ports it returns one
// empty range.
func mergePorts(ports []Ports) []Ports {
	if len(ports) == 0 {
		return []Ports{{}}
	}
	slices.SortFunc(ports, func(a, b Ports) int { return cmp.Compare(a.From, b.From) })
	out := ports[:1:1]
	for _, p := range ports[1:] {
		last := &out[len(out)-1]
		if int(p.From) <= int(last.To)+1 {
			last.To = max(last.To, p.To)
			continue
		}
		out = append(out, p)
	}
	return out
}
