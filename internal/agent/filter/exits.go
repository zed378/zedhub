package filter

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/agent/admission"
)

// The exit sets hold what this node reaches through the selected exit node (out)
// and what others reach through this one (in). An element is the address of the
// client, protocol and port range; echo covers every port value, as in the route
// sets (ADR-216).

type exitSet struct {
	name    string
	v4      bool
	entries []admission.ExitPermission
}

type denySet struct {
	name    string
	v4      bool
	entries []netip.Prefix
}

func exitSets(p admission.FilterPolicy) []exitSet {
	return []exitSet{
		{"exit_in4", true, p.ExitIn4}, {"exit_in6", false, p.ExitIn6},
		{"exit_out4", true, p.ExitOut4}, {"exit_out6", false, p.ExitOut6},
	}
}

func denySets(p admission.FilterPolicy) []denySet {
	return []denySet{{"exit_deny4", true, p.ExitDeny4}, {"exit_deny6", false, p.ExitDeny6}}
}

func exitSetNames() []string {
	var names []string
	for _, s := range exitSets(admission.FilterPolicy{}) {
		names = append(names, s.name)
	}
	for _, s := range denySets(admission.FilterPolicy{}) {
		names = append(names, s.name)
	}
	return names
}

func isDenySet(name string) bool { return strings.HasPrefix(name, "exit_deny") }
func isExitSet(name string) bool { return strings.HasPrefix(name, "exit_") && !isDenySet(name) }

func writeExitSets(b *strings.Builder) {
	for _, set := range exitSets(admission.FilterPolicy{}) {
		fmt.Fprintf(b, "  set %s {\n    type %s . inet_proto . inet_service\n    flags interval\n    size %d\n  }\n", set.name, addressType(set.name), admission.MaxExitPermissions)
	}
	for _, set := range denySets(admission.FilterPolicy{}) {
		fmt.Fprintf(b, "  set %s {\n    type %s\n    flags interval\n    size %d\n  }\n", set.name, addressType(set.name), admission.MaxExitDeny)
	}
}

// validExitEntries expects sorted entries.
func validExitEntries(sorted []admission.ExitPermission, v4 bool) bool {
	for i, e := range sorted {
		echo := e.Protocol == admission.RuleEcho
		if !validFilterAddr(e.Src, v4) || routeProtocol(e.Protocol, v4) == "" || echo != (e.Ports == admission.PortRange{}) ||
			!echo && (e.Ports.From == 0 || e.Ports.From > e.Ports.To) {
			return false
		}
		if i > 0 && sorted[i-1].Src == e.Src && sorted[i-1].Protocol == e.Protocol && sorted[i-1].Ports.To >= e.Ports.From {
			return false
		}
	}
	return len(sorted) <= admission.MaxExitPermissions
}

// validPrefixes expects sorted prefixes.
func validPrefixes(sorted []netip.Prefix, v4 bool, limit int) bool {
	for i, p := range sorted {
		if !p.IsValid() || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4() != v4 || p.Addr().Is4In6() || i > 0 && sorted[i-1].Overlaps(p) {
			return false
		}
	}
	return len(sorted) <= limit
}

func sortedPrefixes(in []netip.Prefix) []netip.Prefix {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return out
}

func writeExitElements(b *strings.Builder, tableName string, policy admission.FilterPolicy) error {
	for _, set := range exitSets(policy) {
		entries := slices.Clone(set.entries)
		slices.SortFunc(entries, admission.CompareExits)
		if !validExitEntries(entries, set.v4) {
			return fmt.Errorf("%w: invalid permission in %s", ErrTransactionFailed, set.name)
		}
		var elements []string
		for _, e := range entries {
			ports := e.Ports
			if e.Protocol == admission.RuleEcho {
				ports = admission.PortRange{From: 0, To: 65535}
			}
			element := fmt.Sprintf("%s . %s . %d", e.Src, routeProtocol(e.Protocol, set.v4), ports.From)
			if ports.To != ports.From {
				element += fmt.Sprintf("-%d", ports.To)
			}
			elements = append(elements, element)
		}
		addElements(b, tableName, set.name, elements)
	}
	// Exit permissions without the refused destinations would open the own network.
	exits := len(policy.ExitIn4)+len(policy.ExitIn6)+len(policy.ExitOut4)+len(policy.ExitOut6) != 0
	for _, set := range denySets(policy) {
		entries := sortedPrefixes(set.entries)
		if !validPrefixes(entries, set.v4, admission.MaxExitDeny) || exits != (len(entries) != 0) {
			return fmt.Errorf("%w: invalid prefix in %s", ErrTransactionFailed, set.name)
		}
		addElements(b, tableName, set.name, prefixStrings(entries))
	}
	return nil
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}

func addElements(b *strings.Builder, table, set string, elements []string) {
	if len(elements) != 0 {
		fmt.Fprintf(b, "add element inet %s %s { %s }\n", table, set, strings.Join(elements, ", "))
	}
}

func decodeExitElements(name string, elems []any) ([]admission.ExitPermission, error) {
	v4 := strings.HasSuffix(name, "4")
	out := make([]admission.ExitPermission, 0, len(elems))
	for _, elem := range elems {
		c, ok := elem.(jsonObject)
		if !ok || len(c) != 1 {
			return nil, ErrReadbackMismatch
		}
		a, ok := c["concat"].([]any)
		if !ok || len(a) != 3 {
			return nil, ErrReadbackMismatch
		}
		var e admission.ExitPermission
		var okS, okP bool
		e.Src, okS = parseElementAddress(a[0], v4)
		e.Ports, okP = parsePortRange(a[2])
		if !okS || !okP {
			return nil, ErrReadbackMismatch
		}
		for _, p := range []admission.RuleProtocol{admission.RuleTCP, admission.RuleUDP, admission.RuleEcho} {
			if a[1] == routeProtocol(p, v4) {
				e.Protocol = p
			}
		}
		if e.Protocol == admission.RuleEcho {
			if e.Ports != (admission.PortRange{From: 0, To: 65535}) {
				return nil, ErrReadbackMismatch
			}
			e.Ports = admission.PortRange{}
		}
		out = append(out, e)
	}
	slices.SortFunc(out, admission.CompareExits)
	if !validExitEntries(out, v4) {
		return nil, ErrReadbackMismatch
	}
	return out, nil
}

func decodeDenyElements(name string, elems []any) ([]netip.Prefix, error) {
	return decodePrefixes(elems, strings.HasSuffix(name, "4"), admission.MaxExitDeny)
}

// decodePrefixes reads the elements of an interval set of addresses: nft shows a
// single address as a string.
func decodePrefixes(elems []any, v4 bool, limit int) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(elems))
	for _, elem := range elems {
		raw, bits, single := elem, uint64(0), true
		if c, ok := elem.(jsonObject); ok {
			p, isPrefix := c["prefix"].(jsonObject)
			if !isPrefix || len(c) != 1 || len(p) != 2 {
				return nil, ErrReadbackMismatch
			}
			var okBits bool
			if bits, okBits = uintJSON(p["len"], 128); !okBits {
				return nil, ErrReadbackMismatch
			}
			raw, single = p["addr"], false
		}
		s, ok := raw.(string)
		if !ok {
			return nil, ErrReadbackMismatch
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || addr.Zone() != "" {
			return nil, ErrReadbackMismatch
		}
		if single {
			bits = uint64(addr.BitLen()) // #nosec G115 -- 32 or 128.
		}
		out = append(out, netip.PrefixFrom(addr, int(bits))) // #nosec G115 -- at most 128.
	}
	out = sortedPrefixes(out)
	if !validPrefixes(out, v4, limit) {
		return nil, ErrReadbackMismatch
	}
	return out, nil
}

func (snap *TableSnapshot) fillExits(seenSets map[string]nftJSONSet) error {
	snap.Exits = make(map[string][]admission.ExitPermission)
	snap.ExitDeny = make(map[string][]netip.Prefix)
	for _, name := range exitSetNames() {
		elems, err := decodeElements(seenSets[name].Elem)
		if err != nil {
			return err
		}
		if isDenySet(name) {
			snap.ExitDeny[name], err = decodeDenyElements(name, elems)
		} else {
			snap.Exits[name], err = decodeExitElements(name, elems)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (snap *TableSnapshot) exitsEqual(policy admission.FilterPolicy) bool {
	for _, set := range exitSets(policy) {
		want := slices.Clone(set.entries)
		slices.SortFunc(want, admission.CompareExits)
		if !slices.Equal(snap.Exits[set.name], want) {
			return false
		}
	}
	for _, set := range denySets(policy) {
		if !slices.Equal(snap.ExitDeny[set.name], sortedPrefixes(set.entries)) {
			return false
		}
	}
	return true
}
