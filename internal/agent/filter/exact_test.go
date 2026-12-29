package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// AB-10/AB-11: a stale plan without the final echo-field read is too permissive.
func TestAB10_AB11_ReadbackRequiresEchoHeader(t *testing.T) {
	for _, family := range []string{"icmp", "icmpv6"} {
		t.Run(family, func(t *testing.T) {
			var root map[string][]map[string]any
			if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
				t.Fatal(err)
			}
			removed := false
			for _, entry := range root["nftables"] {
				rule, ok := entry["rule"].(map[string]any)
				if !ok || rule["chain"] != "echo_in" {
					continue
				}
				expr := rule["expr"].([]any)
				for i, raw := range expr {
					m, ok := raw.(map[string]any)["match"].(map[string]any)
					if !ok || m["op"] != ">=" {
						continue
					}
					p := m["left"].(map[string]any)["payload"].(map[string]any)
					if p["protocol"] == family && p["field"] == "sequence" {
						rule["expr"] = append(expr[:i:i], expr[i+1:]...)
						removed = true
						break
					}
				}
			}
			if !removed {
				t.Fatal("fixture lacks inbound echo header guard")
			}
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); err == nil {
				t.Fatal("readback without inbound echo header guard accepted")
			}
		})
	}
}

func TestCapturedReadback(t *testing.T) {
	for _, name := range []string{"closed", "sets", "open", "live"} {
		t.Run(name, func(t *testing.T) {
			s, err := ParseAndVerifyTableJSON(readFixture(t, name), "zhlab-smoke", "zhlab-wg")
			if err != nil {
				t.Fatal(err)
			}
			if name == "live" && (s.Live4Count != 1 || s.Live6Count != 1) {
				t.Fatal("missing live state")
			}
			p := fixturePolicy()
			if name == "closed" {
				p = admission.FilterPolicy{}
			}
			gate := ""
			if name == "open" || name == "live" {
				gate = "zhlab-wg"
				if s.GateTimeout != 30*time.Second {
					t.Fatal("gate timeout not preserved")
				}
			}
			if err := VerifyStaticSets(s, p, gate); err != nil {
				t.Fatal(err)
			}
			p.Peer4 = []netip.Addr{netip.MustParseAddr("100.64.0.99")}
			if VerifyStaticSets(s, p, gate) == nil {
				t.Fatal("divergent policy accepted")
			}
		})
	}
}

// ADR-055 / AB-10/11: readback must reject the older outbound reply rules
// whose address-only grant check can accept an incomplete echo header.
func TestAB10_AB11_ReadbackRequiresOutboundReplyHeader(t *testing.T) {
	for _, family := range []string{"icmp", "icmpv6"} {
		t.Run(family, func(t *testing.T) {
			var root map[string][]map[string]any
			if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
				t.Fatal(err)
			}
			for _, entry := range root["nftables"] {
				rule, ok := entry["rule"].(map[string]any)
				if !ok || rule["chain"] != "echo_out" {
					continue
				}
				expr := rule["expr"].([]any)
				for i, raw := range expr {
					m, ok := raw.(map[string]any)["match"].(map[string]any)
					if !ok || m["op"] != ">=" {
						continue
					}
					p := m["left"].(map[string]any)["payload"].(map[string]any)
					if p["protocol"] == family && p["field"] == "sequence" {
						rule["expr"] = append(expr[:i:i], expr[i+1:]...)
						break
					}
				}
			}
			raw, err := json.Marshal(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "zhlab-wg"); err == nil {
				t.Fatal("readback without outbound reply header guard accepted")
			}
		})
	}
}

func fixturePolicy() admission.FilterPolicy {
	a := netip.MustParseAddr
	sp := func(src, dst string, from, to uint16) admission.ServicePermission {
		return admission.ServicePermission{Src: netip.MustParseAddr(src), Dst: netip.MustParseAddr(dst), Ports: admission.PortRange{From: from, To: to}}
	}
	rp := func(src, first, last string, proto admission.RuleProtocol, from, to uint16) admission.RoutePermission {
		return admission.RoutePermission{Src: a(src), First: a(first), Last: a(last), Protocol: proto, Ports: admission.PortRange{From: from, To: to}}
	}
	xp := func(src string, proto admission.RuleProtocol, from, to uint16) admission.ExitPermission {
		return admission.ExitPermission{Src: a(src), Protocol: proto, Ports: admission.PortRange{From: from, To: to}}
	}
	pp := func(raw ...string) (out []netip.Prefix) {
		for _, s := range raw {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	return admission.FilterPolicy{
		Self4: []netip.Addr{a("100.64.0.1")}, Self6: []netip.Addr{a("fd00:db8::1")},
		Peer4: []netip.Addr{a("100.64.0.2"), a("100.64.0.3")}, Peer6: []netip.Addr{a("fd00:db8::2"), a("fd00:db8::3")},
		GrantIn4:  []admission.AddressPair4{{Src: a("100.64.0.2"), Dst: a("100.64.0.1")}},
		GrantIn6:  []admission.AddressPair6{{Src: a("fd00:db8::2"), Dst: a("fd00:db8::1")}},
		GrantOut4: []admission.AddressPair4{{Src: a("100.64.0.1"), Dst: a("100.64.0.3")}},
		GrantOut6: []admission.AddressPair6{{Src: a("fd00:db8::1"), Dst: a("fd00:db8::3")}},
		TCPIn4:    []admission.ServicePermission{sp("100.64.0.2", "100.64.0.1", 443, 443), sp("100.64.0.2", "100.64.0.1", 8000, 8010)},
		TCPIn6:    []admission.ServicePermission{sp("fd00:db8::2", "fd00:db8::1", 443, 443), sp("fd00:db8::2", "fd00:db8::1", 8000, 8010)},
		TCPOut4:   []admission.ServicePermission{sp("100.64.0.1", "100.64.0.3", 22, 22)},
		TCPOut6:   []admission.ServicePermission{sp("fd00:db8::1", "fd00:db8::3", 22, 22)},
		UDPIn4:    []admission.ServicePermission{sp("100.64.0.2", "100.64.0.1", 53, 53)},
		UDPIn6:    []admission.ServicePermission{sp("fd00:db8::2", "fd00:db8::1", 53, 53)},
		UDPOut4:   []admission.ServicePermission{sp("100.64.0.1", "100.64.0.3", 5000, 5100)},
		UDPOut6:   []admission.ServicePermission{sp("fd00:db8::1", "fd00:db8::3", 5000, 5100)},
		// This node is a router for 198.51.100.0/24 and a client of 192.0.2.0/24.
		RouteIn4: []admission.RoutePermission{
			rp("100.64.0.2", "198.51.100.0", "198.51.100.255", admission.RuleTCP, 8000, 8010),
			rp("100.64.0.2", "198.51.100.10", "198.51.100.10", admission.RuleUDP, 53, 53),
			rp("100.64.0.2", "198.51.100.1", "198.51.100.20", admission.RuleEcho, 0, 0),
		},
		RouteIn6: []admission.RoutePermission{
			rp("fd00:db8::2", "2001:db8:51::", "2001:db8:51:0:ffff:ffff:ffff:ffff", admission.RuleTCP, 8000, 8010),
			rp("fd00:db8::2", "2001:db8:51::10", "2001:db8:51::10", admission.RuleUDP, 53, 53),
			rp("fd00:db8::2", "2001:db8:51::1", "2001:db8:51::20", admission.RuleEcho, 0, 0),
		},
		RouteOut4: []admission.RoutePermission{
			rp("100.64.0.1", "192.0.2.0", "192.0.2.255", admission.RuleTCP, 443, 443),
			rp("100.64.0.1", "192.0.2.10", "192.0.2.10", admission.RuleUDP, 5000, 5100),
			rp("100.64.0.1", "192.0.2.10", "192.0.2.10", admission.RuleEcho, 0, 0),
		},
		RouteOut6: []admission.RoutePermission{
			rp("fd00:db8::1", "2001:db8:50::", "2001:db8:50:0:ffff:ffff:ffff:ffff", admission.RuleTCP, 443, 443),
			rp("fd00:db8::1", "2001:db8:50::10", "2001:db8:50::10", admission.RuleUDP, 5000, 5100),
			rp("fd00:db8::1", "2001:db8:50::10", "2001:db8:50::10", admission.RuleEcho, 0, 0),
		},
		// It also is an exit node, and uses another one.
		ExitIn4:   []admission.ExitPermission{xp("100.64.0.2", admission.RuleTCP, 9000, 9010), xp("100.64.0.3", admission.RuleEcho, 0, 0)},
		ExitIn6:   []admission.ExitPermission{xp("fd00:db8::2", admission.RuleTCP, 9000, 9010), xp("fd00:db8::3", admission.RuleEcho, 0, 0)},
		ExitOut4:  []admission.ExitPermission{xp("100.64.0.1", admission.RuleTCP, 9443, 9443), xp("100.64.0.1", admission.RuleUDP, 1, 65535)},
		ExitOut6:  []admission.ExitPermission{xp("fd00:db8::1", admission.RuleTCP, 9443, 9443), xp("fd00:db8::1", admission.RuleUDP, 1, 65535)},
		ExitDeny4: pp("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "168.63.129.16/32", "192.0.2.0/24", "198.51.100.0/24", "224.0.0.0/3"),
		ExitDeny6: pp("::/3", "2001:db8:50::/64", "2001:db8:51::/64", "4000::/2", "8000::/1"),
		NATSkip:   pp("198.51.100.0/24", "2001:db8:51::/64"),
	}
}

func TestReadbackBoundsAndUnknownFields(t *testing.T) {
	raw := readFixture(t, "closed")
	for _, b := range [][]byte{nil, raw[:len(raw)/2], make([]byte, MaxNFTReadbackBytes+1), []byte(`{"nftables":[],"nftables":[]}`), bytes.Replace(raw, []byte(`"flags": ["timeout"]`), []byte(`"flags": ["timeout", "interval"]`), 1), bytes.Replace(raw, []byte(`"type": "filter"`), []byte(`"type": "filter", "device": "unexpected"`), 1)} {
		if _, err := ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
			t.Fatal("malformed readback accepted")
		}
	}
	if _, err := ParseAndVerifyTableJSON(raw, "zhlab-smoke", "another-wg"); err == nil {
		t.Fatal("wrong expected interface accepted")
	}
	// P1-09: counter values and handles are observational, never policy.
	changed := bytes.ReplaceAll(raw, []byte(`"packets": 0, "bytes": 0`), []byte(`"packets": 12, "bytes": 960`))
	changed = bytes.ReplaceAll(changed, []byte(`"handle": 1`), []byte(`"handle": 9`))
	if _, err := ParseAndVerifyTableJSON(changed, "zhlab-smoke", "zhlab-wg"); err != nil {
		t.Fatal(err)
	}
}

// AB-10/11: readback must detect a missing deny rule or any widened predicate.
func TestReadbackRejectsObjectMutations(t *testing.T) {
	var root map[string][]map[string]any
	if err := json.Unmarshal(readFixture(t, "closed"), &root); err != nil {
		t.Fatal(err)
	}
	entries := root["nftables"]
	check := func(name string, es []map[string]any) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(map[string]any{"nftables": es})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
				t.Fatal("altered readback accepted")
			}
		})
	}
	for i, e := range entries {
		if e["metainfo"] != nil {
			continue
		}
		check(fmt.Sprintf("remove-%d", i), append(append([]map[string]any{}, entries[:i]...), entries[i+1:]...))
		check(fmt.Sprintf("duplicate-%d", i), append(append([]map[string]any{}, entries...), e))
		if rule, ok := e["rule"].(map[string]any); ok && i+1 < len(entries) {
			if next, ok := entries[i+1]["rule"].(map[string]any); ok && next["chain"] == rule["chain"] {
				es := append([]map[string]any{}, entries...)
				es[i], es[i+1] = es[i+1], es[i]
				check(fmt.Sprintf("swap-%d", i), es)
			}
		}
	}
	check("empty", nil)
	check("unknown", append(append([]map[string]any{}, entries...), map[string]any{"flowtable": map[string]any{"name": "extra"}}))
	for _, kind := range []string{"chain", "set"} {
		for _, e := range entries {
			if m, ok := e[kind].(map[string]any); ok {
				extra := map[string]any{}
				for k, v := range m {
					extra[k] = v
				}
				extra["name"] = "extra"
				check("extra-"+kind, append(append([]map[string]any{}, entries...), map[string]any{kind: extra}))
				break
			}
		}
	}
	raw := readFixture(t, "closed")
	for _, change := range [][2]string{{`"drop": null`, `"accept": null`}, {`"op": "=="`, `"op": "!="`}, {`"@grant_in4"`, `"@peer4"`}, {`"zhlab-wg"`, `"wrong-wg"`}, {`"prio": -450`, `"prio": -449`}, {`"policy": "accept"`, `"policy": "drop"`}, {`"ipv4_addr"`, `"ipv6_addr"`}, {`"timeout": 5`, `"timeout": 6`}, {`"gc-interval": 1`, `"gc-interval": 2`}, {`"size": 2048`, `"size": 2049`}} {
		t.Run(change[0], func(t *testing.T) {
			b := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(raw, b) {
				t.Fatal("mutation did not apply")
			}
			if _, err := ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
				t.Fatal("mutation accepted")
			}
		})
	}
}

func TestReadbackRejectsMalformedElements(t *testing.T) {
	raw := readFixture(t, "live")
	for _, c := range [][2]string{{`"timeout": 30`, `"timeout": 0`}, {`"expires": 29`, `"expires": 31`}, {`"timeout": 30`, `"timeout": 86401`}, {`"expires": 4`, `"expires": 6`}, {`7, 9`, `65536, 1`}, {`7, 9`, `7, -1`}, {`"100.64.0.1", "100.64.0.3", 7, 9`, `"fd00::1", "100.64.0.3", 7, 9`}} {
		b := bytes.Replace(raw, []byte(c[0]), []byte(c[1]), 1)
		if bytes.Equal(raw, b) {
			t.Fatalf("mutation not applied: %s", c[0])
		}
		if _, err := ParseAndVerifyTableJSON(b, "zhlab-smoke", "zhlab-wg"); err == nil {
			t.Errorf("accepted %s", c[1])
		}
	}
}

func TestReadbackRejectsHardenedParserBranches(t *testing.T) {
	closed := readFixture(t, "closed")
	live := readFixture(t, "live")
	cases := []struct {
		name string
		raw  []byte
	}{
		{"invalid-ifname-wildcard", closed},
		{"trailing-json", append(append([]byte(nil), closed...), []byte(` {"extra":1}`)...)},
		{"deep-nesting", []byte(strings.Repeat("[", 66) + strings.Repeat("]", 66))},
		{"non-integer-handle", bytes.Replace(closed, []byte(`"handle": 1`), []byte(`"handle": "1"`), 1)},
		{"metainfo-empty-version", bytes.Replace(closed, []byte(`"version": "1.1.6"`), []byte(`"version": ""`), 1)},
		{"metainfo-bad-schema", bytes.Replace(closed, []byte(`"json_schema_version": 1`), []byte(`"json_schema_version": 2`), 1)},
		{"duplicate-key-in-elem", bytes.Replace(live, []byte(`"expires": 29`), []byte(`"expires": 29, "expires": 10`), 1)},
		{"duplicate-canonical-v6-peer", bytes.Replace(live, []byte(`"fd00:db8::2", "fd00:db8::3"`), []byte(`"fd00:db8::2", "fd00:0db8::2"`), 1)},
		{"zoned-v6-in-live", bytes.Replace(live, []byte(`"fd00:db8::1", "fd00:db8::3", 7, 9`), []byte(`"fe80::1%eth0", "fd00:db8::3", 7, 9`), 1)},
		{"unspecified-v4-in-peer", bytes.Replace(live, []byte(`"100.64.0.2", "100.64.0.3"`), []byte(`"0.0.0.0", "100.64.0.3"`), 1)},
		{"multicast-v6-in-peer", bytes.Replace(live, []byte(`"fd00:db8::2", "fd00:db8::3"`), []byte(`"ff02::1", "fd00:db8::3"`), 1)},
		{"echo-out-update-instead-of-add", bytes.Replace(closed, []byte(`"op": "add"`), []byte(`"op": "update"`), 1)},
		{"regular-chain-with-hook", bytes.Replace(closed, []byte(`"name": "gate"`), []byte(`"name": "gate", "hook": "input"`), 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ifname := "zhlab-wg"
			if tc.name == "invalid-ifname-wildcard" {
				ifname = "zhlab-*"
			}
			if _, err := ParseAndVerifyTableJSON(tc.raw, "zhlab-smoke", ifname); err == nil {
				t.Fatalf("%s unexpectedly accepted", tc.name)
			}
		})
	}
}
