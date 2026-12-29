package abuse

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
)

// ADR-106/AB-10: the refusal exception can only empty the designated gate.
func TestAB10_FilterRefusalScriptOnlyClosesGate(t *testing.T) {
	for _, table := range []string{filter.DefaultTableName, "zhlab-refusal"} {
		script, err := filter.RenderFlushGate(table)
		if err != nil {
			t.Fatal(err)
		}
		if want := "flush set inet " + table + " gate_open\n"; script != want {
			t.Fatalf("close-only script = %q, want %q", script, want)
		}
	}
}

func filterFixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../internal/agent/filter/testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func service(src, dst string, from, to uint16) admission.ServicePermission {
	return admission.ServicePermission{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Ports: admission.PortRange{From: from, To: to}}
}

func route(src, first, last string, protocol admission.RuleProtocol, from, to uint16) admission.RoutePermission {
	a := netip.MustParseAddr
	return admission.RoutePermission{Src: a(src), First: a(first), Last: a(last), Protocol: protocol, Ports: admission.PortRange{From: from, To: to}}
}

func exitRule(src string, protocol admission.RuleProtocol, from, to uint16) admission.ExitPermission {
	return admission.ExitPermission{Src: netip.MustParseAddr(src), Protocol: protocol, Ports: admission.PortRange{From: from, To: to}}
}

func prefixes(raw ...string) (out []netip.Prefix) {
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func filterTestPolicy() admission.FilterPolicy {
	a := netip.MustParseAddr
	return admission.FilterPolicy{
		Self4:     []netip.Addr{a("100.64.0.1")},
		Self6:     []netip.Addr{a("fd00:db8::1")},
		Peer4:     []netip.Addr{a("100.64.0.2"), a("100.64.0.3")},
		Peer6:     []netip.Addr{a("fd00:db8::2"), a("fd00:db8::3")},
		GrantIn4:  []admission.AddressPair4{{Src: a("100.64.0.2"), Dst: a("100.64.0.1")}},
		GrantIn6:  []admission.AddressPair6{{Src: a("fd00:db8::2"), Dst: a("fd00:db8::1")}},
		GrantOut4: []admission.AddressPair4{{Src: a("100.64.0.1"), Dst: a("100.64.0.3")}},
		GrantOut6: []admission.AddressPair6{{Src: a("fd00:db8::1"), Dst: a("fd00:db8::3")}},
		TCPIn4:    []admission.ServicePermission{service("100.64.0.2", "100.64.0.1", 443, 443), service("100.64.0.2", "100.64.0.1", 8000, 8010)},
		TCPIn6:    []admission.ServicePermission{service("fd00:db8::2", "fd00:db8::1", 443, 443), service("fd00:db8::2", "fd00:db8::1", 8000, 8010)},
		TCPOut4:   []admission.ServicePermission{service("100.64.0.1", "100.64.0.3", 22, 22)},
		TCPOut6:   []admission.ServicePermission{service("fd00:db8::1", "fd00:db8::3", 22, 22)},
		UDPIn4:    []admission.ServicePermission{service("100.64.0.2", "100.64.0.1", 53, 53)},
		UDPIn6:    []admission.ServicePermission{service("fd00:db8::2", "fd00:db8::1", 53, 53)},
		UDPOut4:   []admission.ServicePermission{service("100.64.0.1", "100.64.0.3", 5000, 5100)},
		UDPOut6:   []admission.ServicePermission{service("fd00:db8::1", "fd00:db8::3", 5000, 5100)},
		RouteIn4: []admission.RoutePermission{
			route("100.64.0.2", "198.51.100.0", "198.51.100.255", admission.RuleTCP, 8000, 8010),
			route("100.64.0.2", "198.51.100.10", "198.51.100.10", admission.RuleUDP, 53, 53),
			route("100.64.0.2", "198.51.100.1", "198.51.100.20", admission.RuleEcho, 0, 0),
		},
		RouteIn6: []admission.RoutePermission{
			route("fd00:db8::2", "2001:db8:51::", "2001:db8:51:0:ffff:ffff:ffff:ffff", admission.RuleTCP, 8000, 8010),
			route("fd00:db8::2", "2001:db8:51::10", "2001:db8:51::10", admission.RuleUDP, 53, 53),
			route("fd00:db8::2", "2001:db8:51::1", "2001:db8:51::20", admission.RuleEcho, 0, 0),
		},
		RouteOut4: []admission.RoutePermission{
			route("100.64.0.1", "192.0.2.0", "192.0.2.255", admission.RuleTCP, 443, 443),
			route("100.64.0.1", "192.0.2.10", "192.0.2.10", admission.RuleUDP, 5000, 5100),
			route("100.64.0.1", "192.0.2.10", "192.0.2.10", admission.RuleEcho, 0, 0),
		},
		RouteOut6: []admission.RoutePermission{
			route("fd00:db8::1", "2001:db8:50::", "2001:db8:50:0:ffff:ffff:ffff:ffff", admission.RuleTCP, 443, 443),
			route("fd00:db8::1", "2001:db8:50::10", "2001:db8:50::10", admission.RuleUDP, 5000, 5100),
			route("fd00:db8::1", "2001:db8:50::10", "2001:db8:50::10", admission.RuleEcho, 0, 0),
		},
		ExitIn4:   []admission.ExitPermission{exitRule("100.64.0.2", admission.RuleTCP, 9000, 9010), exitRule("100.64.0.3", admission.RuleEcho, 0, 0)},
		ExitIn6:   []admission.ExitPermission{exitRule("fd00:db8::2", admission.RuleTCP, 9000, 9010), exitRule("fd00:db8::3", admission.RuleEcho, 0, 0)},
		ExitOut4:  []admission.ExitPermission{exitRule("100.64.0.1", admission.RuleTCP, 9443, 9443), exitRule("100.64.0.1", admission.RuleUDP, 1, 65535)},
		ExitOut6:  []admission.ExitPermission{exitRule("fd00:db8::1", admission.RuleTCP, 9443, 9443), exitRule("fd00:db8::1", admission.RuleUDP, 1, 65535)},
		ExitDeny4: prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32", "192.0.2.0/24", "198.51.100.0/24", "224.0.0.0/3"),
		ExitDeny6: prefixes("::/3", "2001:db8:50::/64", "2001:db8:51::/64", "4000::/2", "8000::/1"),
		NATSkip:   prefixes("198.51.100.0/24", "2001:db8:51::/64"),
	}
}

// AB-10: interface/table identifiers, IPv6 zone-IDs, invalid addresses, and
// out-of-range gate timeouts must fail closed before rendering nft scripts.
func TestAB10_FilterIdentifierAndAddressInjection(t *testing.T) {
	closed := filterFixtureBytes(t, "closed")

	badIfaces := []string{
		"",
		strings.Repeat("a", filter.MaxInterfaceNameBytes+1),
		"wg*",
		"wg?",
		"wg0; flush",
		"wg0\n",
		"wg0\"accept",
		"wg 0",
		"wg/0",
	}
	for _, ifname := range badIfaces {
		if _, err := filter.RenderCreateClosedTable("zhlab-ab", ifname); err == nil {
			t.Fatalf("RenderCreateClosedTable accepted unsafe ifname %q", ifname)
		}
		if _, err := filter.RenderOpenGate("zhlab-ab", ifname, 10*time.Second); err == nil {
			t.Fatalf("RenderOpenGate accepted unsafe ifname %q", ifname)
		}
		if _, err := filter.ParseAndVerifyTableJSON(closed, "zhlab-smoke", ifname); err == nil {
			t.Fatalf("ParseAndVerifyTableJSON accepted unsafe ifname %q", ifname)
		}
	}

	badTables := []string{
		"",
		strings.Repeat("a", filter.MaxTableNameBytes+1),
		"0table",
		"-table",
		"_table",
		"t; flush ruleset",
		"t\n",
		"t{}",
	}
	for _, table := range badTables {
		if _, err := filter.RenderCreateClosedTable(table, "zhlab-wg"); err == nil {
			t.Fatalf("RenderCreateClosedTable accepted unsafe table %q", table)
		}
		if _, err := filter.RenderFlushGate(table); err == nil {
			t.Fatalf("RenderFlushGate accepted unsafe table %q", table)
		}
		if _, err := filter.RenderFlushLiveSets(table); err == nil {
			t.Fatalf("RenderFlushLiveSets accepted unsafe table %q", table)
		}
		if _, err := filter.RenderReplaceSets(table, admission.FilterPolicy{}); err == nil {
			t.Fatalf("RenderReplaceSets accepted unsafe table %q", table)
		}
		if _, err := filter.RenderOpenGate(table, "zhlab-wg", 10*time.Second); err == nil {
			t.Fatalf("RenderOpenGate accepted unsafe table %q", table)
		}
		if _, err := filter.RenderDeleteTable(table); err == nil {
			t.Fatalf("RenderDeleteTable accepted unsafe table %q", table)
		}
		if _, err := filter.ParseAndVerifyTableJSON(closed, table, "zhlab-wg"); err == nil {
			t.Fatalf("ParseAndVerifyTableJSON accepted unsafe table %q", table)
		}
	}

	zonedInject := netip.MustParseAddr("fe80::1%eth0; flush ruleset")
	zonedNewline := netip.MustParseAddr("fe80::1%eth0\nflush ruleset")
	v4Mapped := netip.MustParseAddr("::ffff:100.64.0.1")
	v4 := netip.MustParseAddr("100.64.0.1")
	v6 := netip.MustParseAddr("fd00:db8::1")

	badPolicies := []admission.FilterPolicy{
		{Self4: []netip.Addr{{}}},
		{Self4: []netip.Addr{v6}},
		{Self4: []netip.Addr{netip.MustParseAddr("0.0.0.0")}},
		{Self4: []netip.Addr{netip.MustParseAddr("224.0.0.1")}},
		{Self6: []netip.Addr{zonedInject}},
		{Self6: []netip.Addr{zonedNewline}},
		{Self6: []netip.Addr{v4Mapped}},
		{Self6: []netip.Addr{v4}},
		{Self6: []netip.Addr{netip.MustParseAddr("::")}},
		{Self6: []netip.Addr{netip.MustParseAddr("ff02::1")}},
		{Peer4: []netip.Addr{v4, v4}},
		{Peer6: []netip.Addr{v6, v6}},
		{Peer6: []netip.Addr{zonedInject}},
		{GrantIn4: []admission.AddressPair4{{Src: v4, Dst: v4}}},
		{GrantIn6: []admission.AddressPair6{{Src: zonedInject, Dst: v6}}},
		{GrantOut4: []admission.AddressPair4{{Src: v4, Dst: netip.MustParseAddr("100.64.0.2")}, {Src: v4, Dst: netip.MustParseAddr("100.64.0.2")}}},
		{GrantOut6: []admission.AddressPair6{{Src: v6, Dst: v6}}},
		{Self4: make([]netip.Addr, 2)},
		{Self6: make([]netip.Addr, 2)},
		{Peer4: make([]netip.Addr, 50)},
		{Peer6: make([]netip.Addr, 50)},
		{GrantIn4: make([]admission.AddressPair4, 50)},
		{GrantIn6: make([]admission.AddressPair6, 50)},
		{GrantOut4: make([]admission.AddressPair4, 50)},
		{GrantOut6: make([]admission.AddressPair6, 50)},
	}
	for i, p := range badPolicies {
		if _, err := filter.RenderReplaceSets("zhlab-ab", p); err == nil {
			t.Fatalf("bad policy case %d unexpectedly accepted", i)
		}
	}

	for _, badTTL := range []time.Duration{-time.Second, 0, time.Microsecond, 999 * time.Microsecond, filter.MaxGateTimeout + time.Second} {
		if _, err := filter.RenderOpenGate("zhlab-ab", "zhlab-wg", badTTL); err == nil {
			t.Fatalf("RenderOpenGate accepted invalid ttl %v", badTTL)
		}
	}
	if _, err := filter.RenderOpenGate("zhlab-ab", "zhlab-wg", filter.MaxGateTimeout); err != nil {
		t.Fatalf("RenderOpenGate rejected 24h ceiling: %v", err)
	}
}

// AB-11: rendered plan must separate inbound/outbound echo grants, record live
// requests non-refreshingly, deny forwarding, and contain zero conntrack bypasses.
func TestAB11_FilterPlanEchoDirectionAndNoConntrack(t *testing.T) {
	plan, err := filter.RenderCreateClosedTable("zhlab-ab", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}

	requiredSnippets := []string{
		"table inet zhlab-ab {",
		"type ifname\n    flags timeout\n    size 1",
		"typeof ip saddr . ip daddr . icmp id . icmp sequence",
		"typeof ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence",
		"ip protocol icmp icmp type echo-request icmp code 0 icmp sequence >= 0 ip saddr . ip daddr @grant_in4 counter accept",
		"ip protocol icmp icmp type echo-reply icmp code 0 ip daddr . ip saddr . icmp id . icmp sequence @live4 counter accept",
		"ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 icmpv6 sequence >= 0 ip6 saddr . ip6 daddr @grant_in6 counter accept",
		"ip6 nexthdr ipv6-icmp icmpv6 type echo-reply icmpv6 code 0 ip6 daddr . ip6 saddr . icmpv6 id . icmpv6 sequence @live6 counter accept",
		"ip protocol icmp icmp type echo-request icmp code 0 ip saddr . ip daddr @grant_out4 add @live4 { ip saddr . ip daddr . icmp id . icmp sequence }",
		"ip protocol icmp icmp type echo-request icmp code 0 ip saddr . ip daddr @grant_out4 ip saddr . ip daddr . icmp id . icmp sequence @live4 counter accept",
		"ip protocol icmp icmp type echo-reply icmp code 0 icmp sequence >= 0 ip daddr . ip saddr @grant_in4 counter accept",
		"ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 ip6 saddr . ip6 daddr @grant_out6 add @live6 { ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence }",
		"ip6 nexthdr ipv6-icmp icmpv6 type echo-request icmpv6 code 0 ip6 saddr . ip6 daddr @grant_out6 ip6 saddr . ip6 daddr . icmpv6 id . icmpv6 sequence @live6 counter accept",
		"ip6 nexthdr ipv6-icmp icmpv6 type echo-reply icmpv6 code 0 icmpv6 sequence >= 0 ip6 daddr . ip6 saddr @grant_in6 counter accept",
		"type filter hook forward priority -10; policy accept;\n    iifname \"zhlab-wg\" jump fwd_in\n    oifname \"zhlab-wg\" jump fwd_out",
		// AB-18: forwarding stops at the gate, never returns to the tunnel, and ends in a drop.
		"chain fwd_in {\n    jump gate\n    oifname \"zhlab-wg\" counter drop\n    jump fwd_serve\n  }",
	}
	for _, want := range requiredSnippets {
		if !strings.Contains(plan, want) {
			t.Fatalf("rendered plan missing required clause: %s", want)
		}
	}

	forbiddenSnippets := []string{
		"ct state",
		"ct ",
		"update @live",
		"flush ruleset",
		"add element",
		"@peer4 counter accept",
		"@peer6 counter accept",
	}
	for _, bad := range forbiddenSnippets {
		if strings.Contains(plan, bad) {
			t.Fatalf("rendered plan contains forbidden clause %q", bad)
		}
	}
}

// AB-03 / AB-11: IPv4 and IPv6 share symmetric early fragment/extension-header
// rejection at priority -450 and input/output filtering at -10, and ReplaceSets
// flushes all static sets and echo requests without opening gate_open.
func TestAB03_AB11_FilterPlanIPv4IPv6ParityAndFragments(t *testing.T) {
	plan, err := filter.RenderCreateClosedTable("zhlab-ab", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	for _, hook := range []string{
		"type filter hook prerouting priority -450; policy accept;",
		"type filter hook output priority -450; policy accept;",
		"type filter hook input priority -10; policy accept;",
		"type filter hook output priority -10; policy accept;",
	} {
		if !strings.Contains(plan, hook) {
			t.Fatalf("missing hook %s", hook)
		}
	}
	if strings.Count(plan, "meta nfproto ipv4 ip frag-off & 0x3fff != 0 counter drop") != 5 {
		t.Fatal("expected IPv4 fragment drop across pre_frag, out_frag, in_filter, fwd_out, and out_filter")
	}
	if strings.Count(plan, "meta nfproto ipv4 ip hdrlength != 5 counter drop") != 5 {
		t.Fatal("expected IPv4 option drop across pre_frag, out_frag, in_filter, fwd_out, and out_filter")
	}
	if strings.Count(plan, "meta nfproto ipv6 ip6 nexthdr != { tcp, udp, ipv6-icmp } counter drop") != 5 {
		t.Fatal("expected IPv6 extension-header drop across pre_frag, out_frag, in_filter, fwd_out, and out_filter")
	}
	if strings.Count(plan, "meta nfproto != { ipv4, ipv6 } counter drop") != 2 {
		t.Fatal("expected non-IPv4/IPv6 protocol drop in pre_frag and out_frag")
	}

	replaceScript, err := filter.RenderReplaceSets("zhlab-ab", admission.FilterPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	for _, setName := range []string{"self4", "self6", "peer4", "peer6", "grant_in4", "grant_in6", "grant_out4", "grant_out6", "live4", "live6",
		"tcp_in4", "tcp_in6", "tcp_out4", "tcp_out6", "udp_in4", "udp_in6", "udp_out4", "udp_out6", "route_in4", "route_in6", "route_out4", "route_out6",
		"exit_in4", "exit_in6", "exit_out4", "exit_out6", "exit_deny4", "exit_deny6"} {
		if !strings.Contains(replaceScript, "flush set inet zhlab-ab "+setName+"\n") {
			t.Fatalf("ReplaceSets omitted flush of %s", setName)
		}
	}
	if strings.Contains(replaceScript, "gate_open") || strings.Contains(replaceScript, "add element") {
		t.Fatal("empty ReplaceSets must not touch gate_open or add elements")
	}
}

// AB-10 / AB-11: every parser branch in ParseAndVerifyTableJSON and
// VerifyStaticSets must fail closed on hostile or malformed readback.
func TestAB10_AB11_FilterReadbackFailClosedAllBranches(t *testing.T) {
	closed := filterFixtureBytes(t, "closed")
	live := filterFixtureBytes(t, "live")

	// Structural JSON parser rejections.
	for _, raw := range [][]byte{
		nil,
		{},
		[]byte("null"),
		[]byte("[]"),
		[]byte(`"string"`),
		[]byte("123"),
		[]byte(`{"nftables":[],"extra":1}`),
		[]byte(`{"other":[]}`),
		[]byte(`{"nftables":{}}`),
		[]byte(`{"nftables":[{}]}`),
		[]byte(`{"nftables":[{"table":null}]}`),
		append(append([]byte(nil), closed...), []byte(` {"extra":1}`)...),
		[]byte(strings.Repeat("[", 66) + strings.Repeat("]", 66)),
		bytes.Replace(closed, []byte(`"handle": 1`), []byte(`"handle": -1`), 1),
		bytes.Replace(closed, []byte(`"handle": 1`), []byte(`"handle": "bad"`), 1),
		bytes.Replace(closed, []byte(`"version": "1.1.6"`), []byte(`"version": 116`), 1),
		bytes.Replace(closed, []byte(`"release_name": "Commodore Bullmoose #7"`), []byte(`"release_name": ""`), 1),
		bytes.Replace(closed, []byte(`"json_schema_version": 1`), []byte(`"json_schema_version": 1, "extra": "x"`), 1),
		bytes.Replace(closed, []byte(`"json_schema_version": 1`), []byte(`"json_schema_version": "1"`), 1),
		bytes.Replace(closed, []byte(`"family": "inet"`), []byte(`"family": "ip"`), 1),
		bytes.Replace(closed, []byte(`"name": "live4", "table": "zhlab-smoke"`), []byte(`"name": "live4", "table": "other"`), 1),
		bytes.Replace(closed, []byte(`"name": "gate"`), []byte(`"name": "gate", "policy": "accept"`), 1),
		bytes.Replace(closed, []byte(`"hook": "prerouting"`), []byte(`"hook": "input"`), 1),
		bytes.Replace(closed, []byte(`"flags": ["timeout", "dynamic"]`), []byte(`"flags": ["timeout"]`), 1),
		bytes.Replace(closed, []byte(`"flags": ["timeout"]`), []byte(`"flags": []`), 1),
		bytes.Replace(closed, []byte(`"op": "add"`), []byte(`"op": "update"`), 1),
		bytes.Replace(closed, []byte(`"field": "saddr"`), []byte(`"field": "daddr"`), 1),
		bytes.Replace(closed, []byte(`{"counter": {"packets": 0, "bytes": 0}}, {"accept": null}`), []byte(`{"ct": {"key": "state"}}, {"accept": null}`), 1),
		bytes.Replace(live, []byte(`"val": "zhlab-wg"`), []byte(`"val": "zhlab-wg", "extra": 1`), 1),
		bytes.Replace(live, []byte(`"timeout": 30, "expires": 29`), []byte(`"expires": 29`), 1),
		bytes.Replace(live, []byte(`"expires": 4`), []byte(`"expires": 6`), 1),
		bytes.Replace(live, []byte(`"expires": 4`), []byte(`"timeout": 6, "expires": 4`), 1),
		bytes.Replace(live, []byte(`"100.64.0.1", "100.64.0.3", 7, 9`), []byte(`"0.0.0.0", "100.64.0.3", 7, 9`), 1),
		bytes.Replace(live, []byte(`"fd00:db8::1", "fd00:db8::3", 7, 9`), []byte(`"fd00:db8::1", "ff02::1", 7, 9`), 1),
		bytes.Replace(live, []byte(`"fd00:db8::1", "fd00:db8::3", 7, 9`), []byte(`"fd00:db8::1", "fd00:db8::3", 7`), 1),
	} {
		if _, err := filter.ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); err == nil {
			t.Fatalf("ParseAndVerifyTableJSON accepted invalid input: %.120s", raw)
		}
	}

	// Over-4096 entries in root array must be rejected.
	var root map[string][]json.RawMessage
	if err := json.Unmarshal(closed, &root); err != nil {
		t.Fatal(err)
	}
	for len(root["nftables"]) <= 4096 {
		root["nftables"] = append(root["nftables"], json.RawMessage(`{"rule":{"family":"inet","table":"zhlab-smoke","chain":"gate","expr":[]}}`))
	}
	oversizedEntries, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := filter.ParseAndVerifyTableJSON(oversizedEntries, "zhlab-smoke", "zhlab-wg"); err == nil {
		t.Fatal("accepted >4096 nftables entries")
	}

	// VerifyStaticSets must fail closed on nil snapshot and on every field mismatch.
	if filter.VerifyStaticSets(nil, admission.FilterPolicy{}, "") == nil {
		t.Fatal("VerifyStaticSets accepted nil snapshot")
	}
	snap, err := filter.ParseAndVerifyTableJSON(filterFixtureBytes(t, "open"), "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	base := filterTestPolicy()
	if err := filter.VerifyStaticSets(snap, base, "zhlab-wg"); err != nil {
		t.Fatalf("expected valid open snapshot to match policy: %v", err)
	}

	a := netip.MustParseAddr
	for name, mutate := range map[string]func(*admission.FilterPolicy){
		"route_in4":  func(p *admission.FilterPolicy) { p.RouteIn4 = p.RouteIn4[1:] },
		"route_out6": func(p *admission.FilterPolicy) { p.RouteOut6 = p.RouteOut6[1:] },
		// AB-18: one missing refusal opens a private network behind the exit.
		"exit_in4":   func(p *admission.FilterPolicy) { p.ExitIn4 = p.ExitIn4[1:] },
		"exit_out6":  func(p *admission.FilterPolicy) { p.ExitOut6 = p.ExitOut6[1:] },
		"exit_deny4": func(p *admission.FilterPolicy) { p.ExitDeny4 = p.ExitDeny4[1:] },
		"exit_deny6": func(p *admission.FilterPolicy) { p.ExitDeny6 = p.ExitDeny6[1:] },
		"self4":      func(p *admission.FilterPolicy) { p.Self4 = []netip.Addr{a("100.64.0.9")} },
		"self6":      func(p *admission.FilterPolicy) { p.Self6 = []netip.Addr{a("fd00:db8::9")} },
		"peer4":      func(p *admission.FilterPolicy) { p.Peer4 = append(p.Peer4, a("100.64.0.9")) },
		"peer6":      func(p *admission.FilterPolicy) { p.Peer6 = append(p.Peer6, a("fd00:db8::9")) },
		"grant_in4":  func(p *admission.FilterPolicy) { p.GrantIn4 = nil },
		"grant_in6":  func(p *admission.FilterPolicy) { p.GrantIn6 = nil },
		"grant_out4": func(p *admission.FilterPolicy) { p.GrantOut4 = nil },
		"grant_out6": func(p *admission.FilterPolicy) { p.GrantOut6 = nil },
	} {
		p := filterTestPolicy()
		mutate(&p)
		if filter.VerifyStaticSets(snap, p, "zhlab-wg") == nil {
			t.Fatalf("VerifyStaticSets ignored %s divergence", name)
		}
	}
	if filter.VerifyStaticSets(snap, base, "other-wg") == nil {
		t.Fatal("VerifyStaticSets accepted wrong gate_open interface")
	}
	if filter.VerifyStaticSets(snap, base, "") == nil {
		t.Fatal("VerifyStaticSets accepted open gate when closed expected")
	}
}

// AB-12: reciprocal peer visibility in peer4/peer6 must never imply grant_in*
// or grant_out* permission.
func TestAB12_FilterVisibilityAndGrantIsolation(t *testing.T) {
	a := netip.MustParseAddr
	visOnly := admission.FilterPolicy{
		Self4: []netip.Addr{a("100.64.0.1")},
		Self6: []netip.Addr{a("fd00:db8::1")},
		Peer4: []netip.Addr{a("100.64.0.2"), a("100.64.0.3")},
		Peer6: []netip.Addr{a("fd00:db8::2"), a("fd00:db8::3")},
	}
	script, err := filter.RenderReplaceSets("zhlab-ab", visOnly)
	if err != nil {
		t.Fatal(err)
	}
	for _, grantSet := range []string{"grant_in4 {", "grant_in6 {", "grant_out4 {", "grant_out6 {"} {
		if strings.Contains(script, grantSet) {
			t.Fatalf("visibility-only policy added elements to %s", grantSet)
		}
	}
	snap, err := filter.ParseAndVerifyTableJSON(filterFixtureBytes(t, "sets"), "zhlab-smoke", "zhlab-wg")
	if err != nil {
		t.Fatal(err)
	}
	if filter.VerifyStaticSets(snap, visOnly, "") == nil {
		t.Fatal("VerifyStaticSets conflated peer visibility with echo grants")
	}
}
