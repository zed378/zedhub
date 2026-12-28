package policy

import (
	"cmp"
	"errors"
	"math/bits"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

// Limits of one compiled node view (ADR-202). Both are initial values.
const (
	MaxViewRules  = 256
	MaxViewRanges = 64
)

// ErrViewTooLarge refuses a node view that exceeds MaxViewRules in one
// direction or MaxViewRanges after joining in one rule.
var ErrViewTooLarge = errors.New("policy view is too large")

// PeerRule permits one protocol between self and Peer in one address family.
// Ports is sorted with overlapping and adjacent ranges joined, and nil for Echo.
type PeerRule struct {
	Peer     store.ID
	Family   Family
	Protocol Protocol
	Ports    []PortRange
}

// View is the compiled policy for one node. Inbound lets Peer connect to self;
// Outbound lets self connect to Peer.
type View struct {
	Peers    []store.ID
	Inbound  []PeerRule
	Outbound []PeerRule
	// RoutesIn is what peers reach behind self. RoutesOut is what self reaches
	// behind peers.
	RoutesIn, RoutesOut []RouteRule
	// ExitsIn lets peers use self as an exit node. ExitsOut lets self use peers.
	ExitsIn, ExitsOut []PeerRule
}

// viewProtocols defines the output protocol order independently of Protocol's
// underlying Go type.
var viewProtocols = [3]Protocol{Echo, TCP, UDP}

func protocolIndex(proto Protocol) int {
	switch proto {
	case Echo:
		return 0
	case TCP:
		return 1
	case UDP:
		return 2
	default:
		return -1
	}
}

type bucket struct {
	present bool
	ports   []PortRange
}

// View compiles the policy view for self from the resolved bitmask rules.
// Unknown nodes receive an empty view without an error.
func (p *Policy) View(self store.ID) (*View, error) {
	selfIdx, ok := p.index[self]
	if !ok {
		return &View{}, nil
	}
	view := &View{}
	var err error
	if view.RoutesIn, view.RoutesOut, err = p.routeRules(selfIdx); err != nil {
		return nil, err
	}
	var peers uint64
	for _, rules := range [2][]RouteRule{view.RoutesIn, view.RoutesOut} {
		for i := range rules {
			peers |= 1 << p.index[rules[i].Peer]
		}
	}
	more, err := p.peerRules(selfIdx, func(r *resolvedRule) set { return r.to }, &view.Inbound, &view.Outbound)
	if err != nil {
		return nil, err
	}
	peers |= more
	if more, err = p.peerRules(selfIdx, func(r *resolvedRule) set { return r.exits }, &view.ExitsIn, &view.ExitsOut); err != nil {
		return nil, err
	}
	// p.nodes is sorted ascending by ID in apply, so set bits yield sorted peers.
	for peers |= more; peers != 0; peers &= peers - 1 {
		view.Peers = append(view.Peers, p.nodes[bits.TrailingZeros64(peers)].ID)
	}
	return view, nil
}

// peerRules compiles the rules between self and each peer for one kind of
// destination, and returns the peers that have some.
func (p *Policy) peerRules(selfIdx int, to func(*resolvedRule) set, inbound, outbound *[]PeerRule) (uint64, error) {
	selfBit := uint64(1) << selfIdx
	var peers uint64
	in := make([][2][3]bucket, len(p.nodes))
	out := make([][2][3]bucket, len(p.nodes))
	for k := range p.rules {
		r := &p.rules[k]
		dest := to(r)
		pi := protocolIndex(r.protocol)
		// Match covers: a TCP or UDP rule without ports permits nothing.
		if pi < 0 || (pi != 0 && len(r.ports) == 0) {
			continue
		}
		for _, f := range [2]Family{IPv4, IPv6} {
			if dest[f]&selfBit != 0 {
				if mask := r.from[f] &^ selfBit; mask != 0 {
					peers |= mask
					for mask != 0 {
						peer := bits.TrailingZeros64(mask)
						mask &= mask - 1
						b := &in[peer][f][pi]
						b.present = true
						if pi != 0 {
							b.ports = append(b.ports, r.ports...)
						}
					}
				}
			}
			if r.from[f]&selfBit != 0 {
				if mask := dest[f] &^ selfBit; mask != 0 {
					peers |= mask
					for mask != 0 {
						peer := bits.TrailingZeros64(mask)
						mask &= mask - 1
						b := &out[peer][f][pi]
						b.present = true
						if pi != 0 {
							b.ports = append(b.ports, r.ports...)
						}
					}
				}
			}
		}
	}
	var err error
	for left := peers; left != 0; left &= left - 1 {
		peerIdx := bits.TrailingZeros64(left)
		peer := p.nodes[peerIdx].ID
		for _, f := range [2]Family{IPv4, IPv6} {
			if *inbound, err = appendRules(*inbound, peer, f, in[peerIdx][f]); err != nil {
				return 0, err
			}
			if *outbound, err = appendRules(*outbound, peer, f, out[peerIdx][f]); err != nil {
				return 0, err
			}
		}
	}
	return peers, nil
}

func appendRules(dst []PeerRule, peer store.ID, f Family, buckets [3]bucket) ([]PeerRule, error) {
	for pi, proto := range viewProtocols {
		b := &buckets[pi]
		if !b.present {
			continue
		}
		if len(dst) == MaxViewRules {
			return nil, ErrViewTooLarge
		}
		var ports []PortRange
		if proto != Echo {
			ports = mergePorts(b.ports)
			if len(ports) > MaxViewRanges {
				return nil, ErrViewTooLarge
			}
		}
		dst = append(dst, PeerRule{
			Peer:     peer,
			Family:   f,
			Protocol: proto,
			Ports:    ports,
		})
	}
	return dst, nil
}

func mergePorts(ports []PortRange) []PortRange {
	if len(ports) == 0 {
		return nil
	}
	slices.SortFunc(ports, func(a, b PortRange) int {
		if c := cmp.Compare(a.From, b.From); c != 0 {
			return c
		}
		return cmp.Compare(a.To, b.To)
	})
	out := make([]PortRange, 0, min(len(ports), MaxViewRanges))
	cur := ports[0]
	for _, r := range ports[1:] {
		// Compare in uint32 so To == 65535 cannot wrap around to 0.
		if uint32(r.From) <= uint32(cur.To)+1 {
			if r.To > cur.To {
				cur.To = r.To
			}
			continue
		}
		out = append(out, cur)
		cur = r
	}
	return append(out, cur)
}

// EchoOnly reports whether the view fits protocol 1.0 and 1.1: only echo rules,
// with both address families present together for each peer and direction
// (ADR-202). An empty view is EchoOnly. Routes and exits do not count, because
// an older agent gets its view without them (ADR-214, ADR-216).
func (v *View) EchoOnly() bool {
	return echoOnlyRules(v.Inbound) && echoOnlyRules(v.Outbound)
}

func echoOnlyRules(rules []PeerRule) bool {
	seen := make(map[store.ID]uint8, len(rules)/2)
	for i := range rules {
		r := &rules[i]
		if r.Protocol != Echo {
			return false
		}
		var bit uint8
		switch r.Family {
		case IPv4:
			bit = 1
		case IPv6:
			bit = 2
		default:
			return false
		}
		seen[r.Peer] |= bit
	}
	for _, families := range seen {
		if families != 3 {
			return false
		}
	}
	return true
}

// OversizedViews counts the nodes whose view does not fit into a message.
func (p *Policy) OversizedViews() int {
	n := 0
	for i := range p.nodes {
		if _, err := p.View(p.nodes[i].ID); err != nil {
			n++
		}
	}
	return n
}
