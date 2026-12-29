package filter

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/subnet"
)

// An exit node hides its clients behind its own address: no router on the
// internet knows the addresses of the overlay. The rules live in a table of
// their own, which exists only while a client may use this exit, because a NAT
// chain makes the kernel track every connection of the host (ADR-216). The kernel
// translates no packet that it cannot track, so such a packet must not leave.

const natTableSuffix = "_nat"

type natSet struct {
	name    string
	v4      bool
	size    int
	ranges  bool
	entries []netip.Prefix
}

func natSets(p admission.FilterPolicy) []natSet {
	sources := func(permissions []admission.ExitPermission) []netip.Prefix {
		var out []netip.Prefix
		for _, e := range permissions {
			out = append(out, netip.PrefixFrom(e.Src, e.Src.BitLen()))
		}
		return slices.Compact(sortedPrefixes(out))
	}
	var skip4, skip6 []netip.Prefix
	for _, s := range sortedPrefixes(p.NATSkip) {
		if s.Addr().Is4() {
			skip4 = append(skip4, s)
		} else {
			skip6 = append(skip6, s)
		}
	}
	return []natSet{
		{"exit_src4", true, 49, false, sources(p.ExitIn4)}, {"exit_src6", false, 49, false, sources(p.ExitIn6)},
		{"subnet_dst4", true, subnet.MaxPerNode, true, skip4}, {"subnet_dst6", false, subnet.MaxPerNode, true, skip6},
	}
}

func needsNAT(p admission.FilterPolicy) bool { return len(p.ExitIn4)+len(p.ExitIn6) != 0 }

// renderDeleteNAT works also if the table does not exist.
func renderDeleteNAT(natTable string) string {
	return fmt.Sprintf("table inet %[1]s {\n}\ndelete table inet %[1]s\n", natTable)
}

// renderNAT replaces the table in the transaction that it is part of.
func renderNAT(natTable, ifname string, policy admission.FilterPolicy) (string, error) {
	if ValidateTableName(natTable) != nil || ValidateInterfaceName(ifname) != nil {
		return "", ErrInvalidIdentifier
	}
	var b strings.Builder
	b.WriteString(renderDeleteNAT(natTable))
	fmt.Fprintf(&b, "table inet %s {\n", natTable)
	sets := natSets(policy)
	for _, s := range sets {
		if !validPrefixes(s.entries, s.v4, s.size) {
			return "", fmt.Errorf("%w: invalid prefix in %s", ErrTransactionFailed, s.name)
		}
		flags := ""
		if s.ranges {
			flags = "    flags interval\n"
		}
		fmt.Fprintf(&b, "  set %s {\n    type %s\n%s    size %d\n  }\n", s.name, addressType(s.name), flags, s.size)
	}
	fmt.Fprintf(&b, `  chain post_nat {
    type nat hook postrouting priority 100; policy accept;
    iifname != %[1]q return
    ip daddr @subnet_dst4 return
    ip6 daddr @subnet_dst6 return
    ip saddr @exit_src4 masquerade
    ip6 saddr @exit_src6 masquerade
  }
  chain fwd_nat {
    type filter hook forward priority 0; policy accept;
    iifname != %[1]q return
    ip daddr @subnet_dst4 return
    ip6 daddr @subnet_dst6 return
    ct state invalid counter drop
  }
}
`, ifname)
	for _, s := range sets {
		var elements []string
		for _, p := range s.entries {
			if s.ranges {
				elements = append(elements, p.String())
			} else {
				elements = append(elements, p.Addr().String())
			}
		}
		addElements(&b, natTable, s.name, elements)
	}
	return b.String(), nil
}

// verifyNATListing compares the whole table, with its elements, to the plan.
func verifyNATListing(raw []byte, natTable, ifname string, policy admission.FilterPolicy) error {
	entries, err := decodeListing(raw)
	if err != nil {
		return err
	}
	objects := map[string]jsonObject{
		"table/" + natTable: {"family": "inet", "name": natTable},
		"chain/post_nat":    {"family": "inet", "table": natTable, "name": "post_nat", "type": "nat", "hook": "postrouting", "prio": 100, "policy": "accept"},
		"chain/fwd_nat":     {"family": "inet", "table": natTable, "name": "fwd_nat", "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"},
	}
	want := make(map[string]natSet)
	for _, s := range natSets(policy) {
		want[s.name] = s
		object := jsonObject{"family": "inet", "table": natTable, "name": s.name, "type": addressType(s.name), "size": s.size}
		if s.ranges {
			object["flags"] = []string{"interval"}
		}
		objects["set/"+s.name] = object
	}
	for _, item := range entries {
		entry, _ := item.(jsonObject)
		obj, ok := entry["set"].(jsonObject)
		if !ok {
			continue
		}
		name, _ := obj["name"].(string)
		elems, _ := obj["elem"].([]any)
		got, err := decodePrefixes(elems, want[name].v4, want[name].size)
		if err != nil || !slices.Equal(got, want[name].entries) {
			return fmt.Errorf("%w: elements of set %s", ErrReadbackMismatch, name)
		}
		delete(obj, "elem")
	}
	rules := make(map[string][]jsonObject)
	addRule := func(chain string, expr ...any) {
		rules[chain] = append(rules[chain], jsonObject{"family": "inet", "table": natTable, "chain": chain, "expr": expr})
	}
	leave, hide := jsonObject{"return": nil}, jsonObject{"masquerade": nil}
	for _, chain := range []string{"post_nat", "fwd_nat"} {
		addRule(chain, match("!=", meta("iifname"), ifname), leave)
		addRule(chain, match("==", payload("ip", "daddr"), "@subnet_dst4"), leave)
		addRule(chain, match("==", payload("ip6", "daddr"), "@subnet_dst6"), leave)
	}
	addRule("post_nat", match("==", payload("ip", "saddr"), "@exit_src4"), hide)
	addRule("post_nat", match("==", payload("ip6", "saddr"), "@exit_src6"), hide)
	addRule("fwd_nat", append([]any{match("in", jsonObject{"ct": jsonObject{"key": "state"}}, "invalid")}, counted("drop")...)...)
	return compareListing(entries, objects, rules, ifname)
}

func (m *nftManager) natTable() string { return m.table + natTableSuffix }

func (m *nftManager) verifyNATLocked(ctx context.Context, policy admission.FilterPolicy) error {
	if !needsNAT(policy) {
		return nil
	}
	raw, _, err := m.runNFT(ctx, nil, "-j", "list", "table", "inet", m.natTable())
	if err != nil {
		return err
	}
	return verifyNATListing(raw, m.natTable(), m.ifname, policy)
}
