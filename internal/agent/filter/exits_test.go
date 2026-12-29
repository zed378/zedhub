package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func exitPerm(src string, proto admission.RuleProtocol, from, to uint16) admission.ExitPermission {
	return admission.ExitPermission{Src: netip.MustParseAddr(src), Protocol: proto, Ports: admission.PortRange{From: from, To: to}}
}

func TestAB10_AB18_ExitPermissionRefusals(t *testing.T) {
	const s4, s6 = "100.64.0.1", "fd00:db8::1"
	deny, deny6 := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, []netip.Prefix{netip.MustParsePrefix("8000::/1")}
	valid := []admission.ExitPermission{exitPerm(s4, admission.RuleTCP, 443, 443)}
	full := make([]admission.ExitPermission, admission.MaxExitPermissions+1)
	for i := range full {
		full[i] = exitPerm(s4, admission.RuleTCP, uint16(2*i+1), uint16(2*i+1)) // #nosec G115 -- below 65535.
	}
	if _, err := RenderReplaceSets("zhlab-unit", admission.FilterPolicy{ExitIn4: full[1:], ExitDeny4: deny, ExitDeny6: deny6}); err != nil {
		t.Fatalf("largest exit set refused: %v", err)
	}
	for name, p := range map[string]admission.FilterPolicy{
		"other family":           {ExitIn4: []admission.ExitPermission{exitPerm(s6, admission.RuleTCP, 1, 1)}, ExitDeny4: deny},
		"port zero":              {ExitIn4: []admission.ExitPermission{exitPerm(s4, admission.RuleTCP, 0, 1)}, ExitDeny4: deny},
		"echo with ports":        {ExitIn4: []admission.ExitPermission{exitPerm(s4, admission.RuleEcho, 1, 1)}, ExitDeny4: deny},
		"no protocol":            {ExitIn4: []admission.ExitPermission{exitPerm(s4, 0, 1, 1)}, ExitDeny4: deny},
		"overlapping ports":      {ExitIn4: []admission.ExitPermission{exitPerm(s4, admission.RuleTCP, 1, 5), exitPerm(s4, admission.RuleTCP, 5, 9)}, ExitDeny4: deny},
		"too many":               {ExitIn4: full, ExitDeny4: deny},
		"no refused destination": {ExitOut4: valid},
		"overlapping refusals":   {ExitOut4: valid, ExitDeny4: []netip.Prefix{deny[0], netip.MustParsePrefix("10.1.0.0/16")}},
		"refusal with host bits": {ExitOut4: valid, ExitDeny4: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")}},
		"refusal other family":   {ExitOut4: valid, ExitDeny4: []netip.Prefix{netip.MustParsePrefix("8000::/1")}},
	} {
		p.ExitDeny6 = deny6
		if script, err := RenderReplaceSets("zhlab-unit", p); !errors.Is(err, ErrTransactionFailed) || script != "" {
			t.Errorf("%s: %d bytes, %v", name, len(script), err)
		}
	}
}

func TestAB11_ReadbackComparesEveryExitSet(t *testing.T) {
	snap := readServiceSnapshot(t)
	for i := range exitSets(fixturePolicy()) {
		p := fixturePolicy()
		set := []*[]admission.ExitPermission{&p.ExitIn4, &p.ExitIn6, &p.ExitOut4, &p.ExitOut6}[i]
		*set = slices.Clone((*set)[1:])
		if VerifyStaticSets(snap, p, "zhlab-wg") == nil {
			t.Errorf("exit set %d with another entry verified", i)
		}
	}
	for i := range denySets(fixturePolicy()) {
		p := fixturePolicy()
		set := []*[]netip.Prefix{&p.ExitDeny4, &p.ExitDeny6}[i]
		*set = (*set)[1:]
		if VerifyStaticSets(snap, p, "zhlab-wg") == nil {
			t.Errorf("deny set %d with another entry verified", i)
		}
	}
}

// AB-10: the refusal of what is not the internet comes before the permission.
func TestAB10_AB18_ExitRuleOrder(t *testing.T) {
	_, rules := canonicalObjects("zhlab-smoke", "zhlab-wg")
	for _, chain := range []string{"route_out", "route_in", "fwd_serve", "fwd_answer"} {
		var order []string
		for _, r := range rules[chain] {
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"@route_", "@exit_deny", "@exit_in", "@exit_out"} {
				if bytes.Contains(raw, []byte(name)) {
					order = append(order, name[:6])
				}
			}
		}
		if got := strings.Join(order, " "); got != "@route @route @exit_ @exit_ @exit_ @exit_" || len(rules[chain]) != 7 {
			t.Errorf("%s: %s", chain, got)
		}
	}
}

func TestDecodeExitElementsMalformed(t *testing.T) {
	all := jsonObject{"range": []any{json.Number("0"), json.Number("65535")}}
	elem := func(v ...any) any { return jsonObject{"concat": v} }
	for name, e := range map[string]any{
		"not an object":     "bad",
		"another key":       jsonObject{"concat": []any{"100.64.0.1", "tcp", json.Number("1")}, "x": 1},
		"two fields":        elem("100.64.0.1", "tcp"),
		"other family":      elem("fd00::1", "tcp", json.Number("1")),
		"unknown protocol":  elem("100.64.0.1", "sctp", json.Number("1")),
		"echo of a port":    elem("100.64.0.1", "icmp", json.Number("1")),
		"echo other family": elem("100.64.0.1", "ipv6-icmp", all),
		"tcp port zero":     elem("100.64.0.1", "tcp", all),
	} {
		if got, err := decodeExitElements("exit_in4", []any{e}); !errors.Is(err, ErrReadbackMismatch) || got != nil {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	prefix := func(addr string, bits string) any {
		return jsonObject{"prefix": jsonObject{"addr": addr, "len": json.Number(bits)}}
	}
	for name, e := range map[string]any{
		"range":        jsonObject{"range": []any{"10.0.0.0", "10.0.0.9"}},
		"host bits":    prefix("10.0.0.1", "8"),
		"other family": prefix("fc00::", "7"),
		"everything":   prefix("0.0.0.0", "0"),
		"too long":     prefix("10.0.0.0", "33"),
		"number":       json.Number("1"),
		"text":         "ten",
	} {
		if got, err := decodeDenyElements("exit_deny4", []any{e}); !errors.Is(err, ErrReadbackMismatch) || got != nil {
			t.Errorf("deny %s: %v, %v", name, got, err)
		}
	}
}

func FuzzDecodeExitElements(f *testing.F) {
	f.Add(`[{"concat":["100.64.0.2","tcp",{"range":[1,65535]}]}]`)
	f.Add(`[{"concat":["fd00:db8::2","ipv6-icmp",{"range":[0,65535]}]}]`)
	f.Add(`[{"prefix":{"addr":"10.0.0.0","len":8}},"168.63.129.16"]`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		d := json.NewDecoder(strings.NewReader(raw))
		d.UseNumber()
		var elems []any
		if d.Decode(&elems) != nil {
			return
		}
		for _, n := range []string{"4", "6"} {
			if got, err := decodeExitElements("exit_in"+n, elems); err == nil && !validExitEntries(got, n == "4") {
				t.Fatalf("invalid entries: %+v", got)
			}
			if got, err := decodeDenyElements("exit_deny"+n, elems); err == nil && !validPrefixes(got, n == "4", admission.MaxExitDeny) {
				t.Fatalf("invalid prefixes: %v", got)
			}
		}
	})
}

func TestAB10_NATListing(t *testing.T) {
	raw := readFixture(t, "nat")
	const table, ifname = "zhlab-smoke_nat", "zhlab-wg"
	if err := verifyNATListing(raw, table, ifname, fixturePolicy()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"another client":      {`["100.64.0.2", "100.64.0.3"]`, `["100.64.0.2", "100.64.0.4"]`},
		"no skipped network":  {`, "elem": [{"prefix": {"addr": "198.51.100.0", "len": 24}}]`, ``},
		"another interface":   {`"right": "zhlab-wg"`, `"right": "eth0"`},
		"another verdict":     {`{"masquerade": null}`, `{"accept": null}`},
		"another priority":    {`"prio": 100`, `"prio": 99`},
		"another version":     {`1.1.6`, `1.1.7`},
		"another set":         {`"name": "exit_src4"`, `"name": "exit_src5"`},
		"rule of other chain": {`"chain": "post_nat", "handle": 8`, `"chain": "other", "handle": 8`},
	} {
		changed := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, changed) {
			t.Fatalf("%s: change not applied", name)
		}
		if err := verifyNATListing(changed, table, ifname, fixturePolicy()); !errors.Is(err, ErrReadbackMismatch) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	p := fixturePolicy()
	p.ExitIn6 = nil
	if verifyNATListing(raw, table, ifname, p) == nil {
		t.Error("a client without a permission is still translated")
	}
}

// The NAT table exists only while a client may use this exit.
func TestAB18_NATTableLifetime(t *testing.T) {
	ctx := context.Background()
	m, dir := testNFTManager(t, "")
	script := func(run func() error) string {
		t.Helper()
		before := helperCalls(t, dir)
		if err := run(); err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(helperCalls(t, dir), before)
	}
	const remove, create, hide = "\ndelete table inet zhlab-smoke_nat\n", "create table inet zhlab-smoke_nat {", "masquerade"
	got := script(func() error { return m.EnsureClosedTable(ctx, false) })
	if !strings.Contains(got, create) || !strings.Contains(got, remove) || strings.Contains(got, hide) {
		t.Fatal("a new table must refuse a foreign NAT table and leave none")
	}
	plain := fixturePolicy()
	plain.ExitIn4, plain.ExitIn6 = nil, nil
	replace := func(p admission.FilterPolicy) string { return script(func() error { return m.ReplaceSets(ctx, p) }) }
	if strings.Contains(replace(plain), "_nat") {
		t.Fatal("NAT table without a client")
	}
	if got := replace(fixturePolicy()); !strings.Contains(got, remove) || !strings.Contains(got, hide) {
		t.Fatal("no NAT table for a client")
	}
	if got := replace(plain); !strings.Contains(got, remove) || strings.Contains(got, hide) {
		t.Fatal("NAT table stays without a client")
	}
	if strings.Contains(replace(plain), "_nat") {
		t.Fatal("NAT table removed twice")
	}
	helperMode(t, dir, "fail")
	if m.ReplaceSets(ctx, fixturePolicy()) == nil {
		t.Fatal("failed transaction passed")
	}
	helperMode(t, dir, "")
	if got := script(func() error { return m.DeleteTable(ctx) }); !strings.Contains(got, remove) {
		t.Fatal("deletion keeps a NAT table that may exist")
	}

	m, dir = testNFTManager(t, "live")
	if got := script(func() error { return m.EnsureClosedTable(ctx, true) }); !strings.Contains(got, remove) || strings.Contains(got, create) {
		t.Fatal("a restart keeps the NAT table")
	}
}

func TestAB10_ManagerRefusesAChangedNATTable(t *testing.T) {
	ctx := context.Background()
	m, dir := testNFTManager(t, "live")
	m.owned = true
	raw := bytes.Replace(readFixture(t, "nat"), []byte(`"100.64.0.3"`), []byte(`"100.64.0.9"`), 1)
	if err := os.WriteFile(filepath.Join(dir, "nat"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.VerifyStaticSets(ctx, fixturePolicy(), "zhlab-wg"); !errors.Is(err, ErrReadbackMismatch) || m.proof != proofNone {
		t.Fatalf("changed NAT table verified: %v", err)
	}
}

func TestExitReadbackFitsTheLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"nftables": [`)
	for i := range admission.MaxExitPermissions {
		fmt.Fprintf(&b, `{"concat": ["fd00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "tcp", {"range": [%d, %d]}]}, `, 50000+i, 50001+i)
	}
	if b.Len() > MaxNFTReadbackBytes-4096 {
		t.Fatalf("a full exit set takes %d bytes", b.Len())
	}
}
