// Package discovery connects RFC 8489 STUN discovery and local interface
// scanning to the agent's volatile candidate inventory (P2-01). It holds no
// keys, performs no DNS resolution, persists nothing, and never modifies
// WireGuard peers, the packet filter, the gate, or the control session
// (ADR-039, FR-12, FR-16, AB-10, AB-21).
package discovery

import (
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

var broadcastV4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// RelayMapReader supplies the current relay map from an installed, still-valid
// netmap view. It returns nil when no view is installed or the view has expired.
type RelayMapReader interface {
	RelayMap() *controlv1.RelayMap
}

// RelayMapSource implements stunclient.Source backed by a RelayMapReader.
// A nil reader or nil map yields an empty target list so nothing is sent (Q-P201-1).
type RelayMapSource struct {
	reader RelayMapReader
}

var _ stunclient.Source = (*RelayMapSource)(nil)

// NewRelayMapSource returns a Source reading from reader.
func NewRelayMapSource(reader RelayMapReader) *RelayMapSource {
	return &RelayMapSource{reader: reader}
}

// STUNServers returns the current bounded, deterministic STUN target list.
func (s *RelayMapSource) STUNServers() []netip.AddrPort {
	if s == nil || isNilValue(s.reader) {
		return nil
	}
	return RelayMapTargets(s.reader.RelayMap())
}

// String redacts all relay identifiers and addresses (AB-21).
func (*RelayMapSource) String() string { return "relay-map-source" }

// LogValue redacts all relay identifiers and addresses (AB-21).
func (*RelayMapSource) LogValue() slog.Value { return slog.StringValue("relay-map-source") }

type relayTargets struct {
	id string
	v4 []netip.AddrPort
	v6 []netip.AddrPort
}

type relayTargetSet struct {
	id      string
	targets []netip.AddrPort
}

type roundMeta struct {
	targets []netip.AddrPort
	relays  []relayTargetSet // sorted by id; contains only relays with >= 1 target in targets
}

// RelayMapTargets converts a relay map into at most stunclient.MaxServers
// unique, valid, deterministic numeric STUN targets without resolving hostnames
// or mutating rm. Different relays are preferred before a second address of the
// same relay and address family.
func RelayMapTargets(rm *controlv1.RelayMap) []netip.AddrPort {
	return relayMapTargetsWithMeta(rm).targets
}

func relayMapTargetsWithMeta(rm *controlv1.RelayMap) roundMeta {
	if rm == nil || len(rm.GetRelays()) == 0 {
		return roundMeta{}
	}

	byID := make(map[string]*relayTargets, len(rm.GetRelays()))
	for _, entry := range rm.GetRelays() {
		if entry == nil {
			continue
		}
		rawPort := entry.GetUdpStunPort()
		if rawPort == 0 || rawPort > math.MaxUint16 {
			continue
		}
		port := uint16(rawPort)
		id := entry.GetRelayId()
		rt := byID[id]
		for _, raw := range entry.GetAddresses() {
			addr, ok := parseValidTargetAddr(raw)
			if !ok {
				continue
			}
			if rt == nil {
				rt = &relayTargets{id: id}
				byID[id] = rt
			}
			ap := netip.AddrPortFrom(addr, port)
			if addr.Is4() {
				rt.v4 = append(rt.v4, ap)
			} else {
				rt.v6 = append(rt.v6, ap)
			}
		}
	}
	if len(byID) == 0 {
		return roundMeta{}
	}

	relays := make([]*relayTargets, 0, len(byID))
	for _, rt := range byID {
		rt.v4 = sortCompactCap(rt.v4, stunclient.MaxServers)
		rt.v6 = sortCompactCap(rt.v6, stunclient.MaxServers)
		if len(rt.v4) == 0 && len(rt.v6) == 0 {
			continue
		}
		relays = append(relays, rt)
	}
	if len(relays) == 0 {
		return roundMeta{}
	}
	slices.SortFunc(relays, func(a, b *relayTargets) int {
		return strings.Compare(a.id, b.id)
	})

	out := make([]netip.AddrPort, 0, stunclient.MaxServers)
	seen := make(map[netip.AddrPort]struct{}, stunclient.MaxServers)
	pos4 := make([]int, len(relays))
	pos6 := make([]int, len(relays))

	// Round-robin emits at most one unseen IPv4 and one unseen IPv6 per relay
	// before taking a second address of the same relay and family. Keeping both
	// families per relay lets dual-stack observations compare two distinct
	// relays in each family under the MaxServers cap.
	for len(out) < stunclient.MaxServers {
		progressed := false
		for i, rt := range relays {
			if ap, ok := nextUnseen(rt.v4, &pos4[i], seen); ok {
				seen[ap] = struct{}{}
				out = append(out, ap)
				progressed = true
				if len(out) == stunclient.MaxServers {
					return buildRoundMeta(out, seen, relays)
				}
			}
			if ap, ok := nextUnseen(rt.v6, &pos6[i], seen); ok {
				seen[ap] = struct{}{}
				out = append(out, ap)
				progressed = true
				if len(out) == stunclient.MaxServers {
					return buildRoundMeta(out, seen, relays)
				}
			}
		}
		if !progressed {
			break
		}
	}
	return buildRoundMeta(out, seen, relays)
}

// buildRoundMeta preserves every relay that contributed a selected target,
// including relays sharing the same address and port (ADR-191).
func buildRoundMeta(targets []netip.AddrPort, selected map[netip.AddrPort]struct{}, relays []*relayTargets) roundMeta {
	meta := roundMeta{targets: targets}
	for _, rt := range relays {
		var matched []netip.AddrPort
		for _, ap := range rt.v4 {
			if _, ok := selected[ap]; ok {
				matched = append(matched, ap)
			}
		}
		for _, ap := range rt.v6 {
			if _, ok := selected[ap]; ok {
				matched = append(matched, ap)
			}
		}
		if len(matched) > 0 {
			meta.relays = append(meta.relays, relayTargetSet{id: rt.id, targets: matched})
		}
	}
	return meta
}

func parseValidTargetAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() {
		return netip.Addr{}, false
	}
	// Refuse IPv4-mapped IPv6 without unmapping so only canonical literals pass.
	// broadcastV4 matches stunclient.validServer and wg.validateSTUNSend.
	if addr.Zone() != "" || addr.Is4In6() || addr.IsUnspecified() ||
		addr.IsLoopback() || addr.IsMulticast() || addr == broadcastV4 {
		return netip.Addr{}, false
	}
	return addr, true
}

func sortCompactCap(list []netip.AddrPort, max int) []netip.AddrPort {
	if len(list) == 0 {
		return nil
	}
	slices.SortFunc(list, netip.AddrPort.Compare)
	list = slices.Compact(list)
	if len(list) > max {
		list = list[:max]
	}
	return list
}

func nextUnseen(list []netip.AddrPort, pos *int, seen map[netip.AddrPort]struct{}) (netip.AddrPort, bool) {
	for *pos < len(list) {
		ap := list[*pos]
		*pos++
		if _, dup := seen[ap]; !dup {
			return ap, true
		}
	}
	return netip.AddrPort{}, false
}
