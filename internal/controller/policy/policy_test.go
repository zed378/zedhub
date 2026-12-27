package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	idA   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	idB   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	idC   = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	alice = "11111111-1111-4111-8111-111111111111"
	tagT  = "22222222-2222-4222-8222-222222222222"
	gone  = "99999999-9999-4999-8999-999999999999"

	// example is the complete example of the P3-05 specification.
	example = `{
  "version": 1,
  "groups": [{"name":"clients","users":["` + alice + `"]}],
  "allow": [
    {"sources":["user:` + alice + `","group:clients"],"destinations":["tag:` + tagT + `"],
     "protocol":"tcp","destinationPorts":[443,{"from":8000,"to":8002}]},
    {"sources":["ip:100.64.1.1","ip:fd12:3456:789a::1:0"],"destinations":["cidr:100.64.1.0/29","cidr:fd12:3456:789a::1:0/120"],
     "protocol":"udp","destinationPorts":[53]},
    {"sources":["node:` + idA + `"],"destinations":["node:` + idB + `"],"protocol":"echo","destinationPorts":[]}
  ],
  "tests": [
    {"source":"group:clients","destination":"tag:` + tagT + `","protocol":"tcp","destinationPort":443,"expect":"allow"},
    {"source":"ip:100.64.1.1","destination":"ip:100.64.1.2","protocol":"tcp","destinationPort":22,"expect":"deny"},
    {"source":"ip:fd12:3456:789a::1:0","destination":"ip:fd12:3456:789a::1:1","protocol":"udp","destinationPort":53,"expect":"allow"},
    {"source":"ip:100.64.1.2","destination":"ip:100.64.1.1","protocol":"echo","destinationPort":"none","expect":"deny"}
  ]
}`
)

func id(t testing.TB, s string) store.ID {
	t.Helper()
	v, err := store.ParseID(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// facts has A, owned by alice, and B, which has the tag.
func facts(t testing.TB) Facts {
	owner := id(t, alice)
	return Facts{
		IPv4Prefix: netip.MustParsePrefix("100.64.1.0/24"), IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/48"),
		Nodes: []Node{
			{ID: id(t, idB), Tags: []store.ID{id(t, tagT)}, IPv4: netip.MustParseAddr("100.64.1.2"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:1")},
			{ID: id(t, idA), Owner: &owner, IPv4: netip.MustParseAddr("100.64.1.1"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:0")},
		},
		Users: map[store.ID]bool{owner: true}, Tags: map[store.ID]bool{id(t, tagT): true},
	}
}

func parse(t testing.TB, s string) *Document {
	t.Helper()
	d, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse: %+v", err)
	}
	return d
}

func rule(from, to, proto, ports string) string {
	return fmt.Sprintf(`{"sources":[%q],"destinations":[%q],"protocol":%q,"destinationPorts":%s}`, from, to, proto, ports)
}

func doc(allow, tests string) string {
	return `{"version":1,"groups":[],"allow":[` + allow + `],"tests":[` + tests + `]}`
}

func wantIssue(t *testing.T, name string, err error, code Code, pointer string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code || e.Pointer != pointer {
		t.Errorf("%s: got %+v, want %s at %q", name, err, code, pointer)
	}
}

func TestAB11_PolicyInitiationMatrix(t *testing.T) {
	p, err := Check(parse(t, example), facts(t))
	if err != nil {
		t.Fatalf("Check: %+v", err)
	}
	for _, c := range []struct {
		from, to string
		family   Family
		proto    Protocol
		port     uint16
		want     bool
	}{
		{idA, idB, IPv4, TCP, 443, true}, {idA, idB, IPv6, TCP, 443, true},
		{idA, idB, IPv4, TCP, 442, false}, {idA, idB, IPv4, TCP, 444, false},
		{idA, idB, IPv4, TCP, 7999, false}, {idA, idB, IPv4, TCP, 8000, true},
		{idA, idB, IPv4, TCP, 8001, true}, {idA, idB, IPv6, TCP, 8002, true}, {idA, idB, IPv4, TCP, 8003, false},
		{idA, idB, IPv4, UDP, 443, false}, {idA, idB, IPv4, UDP, 53, true}, {idA, idB, IPv4, TCP, 53, false},
		{idA, idB, IPv4, Echo, 0, true}, {idA, idB, IPv6, Echo, 0, true},
		{idB, idA, IPv4, TCP, 443, false}, {idB, idA, IPv4, UDP, 53, false}, {idB, idA, IPv4, Echo, 0, false},
		{idA, idA, IPv4, UDP, 53, false}, {idA, idC, IPv4, UDP, 53, false}, {idC, idB, IPv4, UDP, 53, false},
		{idA, idB, Family(2), UDP, 53, false}, {idA, idB, IPv4, "icmp", 0, false},
	} {
		if got := p.Allows(id(t, c.from), id(t, c.to), c.family, c.proto, c.port); got != c.want {
			t.Errorf("%s to %s family %d %s/%d = %t", c.from[:1], c.to[:1], c.family, c.proto, c.port, got)
		}
	}
	empty, err := Check(parse(t, doc("", "")), facts(t))
	if err != nil || empty.Allows(id(t, idA), id(t, idB), IPv4, TCP, 443) {
		t.Errorf("an empty policy: %v", err)
	}
	v4, err := Check(parse(t, doc(rule("ip:100.64.1.1", "cidr:100.64.1.0/24", "tcp", "[80]"), "")), facts(t))
	if err != nil || !v4.Allows(id(t, idA), id(t, idB), IPv4, TCP, 80) || v4.Allows(id(t, idA), id(t, idB), IPv6, TCP, 80) {
		t.Errorf("an IPv4 rule must not cover IPv6: %v", err)
	}
	// The source of one rule must not combine with the port of another.
	two, err := Check(parse(t, doc(rule("node:"+idA, "node:"+idB, "tcp", "[80]")+","+rule("node:"+idB, "node:"+idA, "tcp", "[90]"), "")), facts(t))
	if err != nil || two.Allows(id(t, idA), id(t, idB), IPv4, TCP, 90) || two.Allows(id(t, idB), id(t, idA), IPv4, TCP, 80) {
		t.Errorf("rules were combined: %v", err)
	}
}

func TestPolicyAssertionUniversal(t *testing.T) {
	f := facts(t)
	f.Nodes = append(f.Nodes, Node{ID: id(t, idC), IPv4: netip.MustParseAddr("100.64.1.3"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:2")})
	allow := rule("node:"+idA, "node:"+idB, "tcp", "[443]")
	test := func(to, expect string) string {
		return fmt.Sprintf(`{"source":"node:%s","destination":%q,"protocol":"tcp","destinationPort":443,"expect":%q}`, idA, to, expect)
	}
	// A reaches B but not C, so neither expectation holds for the whole prefix.
	for _, expect := range []string{"allow", "deny"} {
		p, err := Check(parse(t, doc(allow, test("node:"+idB, "allow")+","+test("cidr:100.64.1.0/24", expect))), f)
		wantIssue(t, "mixed "+expect, err, CodeAssertionFailed, "/tests/1/expect")
		if want := []Result{{true, true}, {false, expect == "deny"}}; p == nil || !reflect.DeepEqual(p.Tests(), want) {
			t.Errorf("mixed %s: results %+v", expect, p)
		}
	}
	_, err := Check(parse(t, doc(allow, test("node:"+idA, "deny"))), f)
	wantIssue(t, "only itself", err, CodeEmptyMatch, "/tests/0")
}

func TestPolicyResolution(t *testing.T) {
	other := facts(t)
	other.Users[id(t, gone)] = true // Has an account here, but no node.
	other.Tags[id(t, gone)] = true
	withGroup := func(user string) string {
		return `{"version":1,"groups":[{"name":"g","users":["` + user + `"]}],"allow":[],"tests":[]}`
	}
	for _, c := range []struct {
		name, doc string
		facts     Facts
		code      Code
		pointer   string
	}{
		{"unknown node", doc(rule("node:"+idA, "node:"+gone, "tcp", "[1]"), ""), facts(t), CodeUnresolvedSelector, "/allow/0/destinations/0"},
		{"unknown user", doc(rule("user:"+gone, "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeUnresolvedSelector, "/allow/0/sources/0"},
		{"unknown tag", doc(rule("tag:"+gone, "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeUnresolvedSelector, "/allow/0/sources/0"},
		{"unknown group", doc(rule("group:none", "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeUnresolvedSelector, "/allow/0/sources/0"},
		{"unknown user in an unused group", withGroup(gone), facts(t), CodeUnresolvedSelector, "/groups/0/users/0"},
		{"user without a node", doc(rule("user:"+gone, "node:"+idB, "tcp", "[1]"), ""), other, CodeEmptyMatch, "/allow/0/sources/0"},
		{"tag without a node", doc(rule("tag:"+gone, "node:"+idB, "tcp", "[1]"), ""), other, CodeEmptyMatch, "/allow/0/sources/0"},
		{"address without a node", doc(rule("ip:100.64.1.9", "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeEmptyMatch, "/allow/0/sources/0"},
		{"other network", doc(rule("ip:100.64.2.1", "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeInvalidSelector, "/allow/0/sources/0"},
		{"wider than the network", doc(rule("cidr:100.64.0.0/16", "node:"+idB, "tcp", "[1]"), ""), facts(t), CodeInvalidSelector, "/allow/0/sources/0"},
		{"two families", doc(rule("ip:100.64.1.1", "ip:fd12:3456:789a::1:1", "tcp", "[1]"), ""), facts(t), CodeEmptyMatch, "/allow/0"},
	} {
		_, err := Check(parse(t, c.doc), c.facts)
		wantIssue(t, c.name, err, c.code, c.pointer)
	}
	if _, err := Check(parse(t, withGroup(gone)), other); err != nil {
		t.Errorf("an unused group of a user without nodes: %v", err)
	}
	first := facts(t) // The wider prefix starts at the same address as the network.
	first.IPv4Prefix = netip.MustParsePrefix("100.64.0.0/23")
	_, err := Check(parse(t, doc(rule("cidr:100.64.0.0/16", "node:"+idB, "tcp", "[1]"), "")), first)
	wantIssue(t, "wider with the same start", err, CodeInvalidSelector, "/allow/0/sources/0")
	bad := facts(t)
	bad.Nodes[0].IPv4 = netip.MustParseAddr("10.0.0.1")
	if _, err := Apply(parse(t, doc("", "")), bad); !errors.Is(err, ErrFacts) {
		t.Errorf("foreign address: %v", err)
	}
	bad = facts(t)
	for i := range MaxNodes {
		bad.Nodes = append(bad.Nodes, Node{ID: store.ID{1, byte(i)}, IPv4: bad.Nodes[0].IPv4, IPv6: bad.Nodes[0].IPv6})
	}
	if _, err := Apply(parse(t, doc("", "")), bad); !errors.Is(err, ErrFacts) {
		t.Errorf("too many nodes: %v", err)
	}
}

// TestPolicyLostSelectorMatchesNothing covers names that disappear after the
// policy was accepted (ADR-197).
func TestPolicyLostSelectorMatchesNothing(t *testing.T) {
	f := facts(t)
	f.Users, f.Tags = nil, nil
	p, err := Apply(parse(t, example), f)
	if err != nil {
		t.Fatal(err)
	}
	a, b := id(t, idA), id(t, idB)
	if p.Allows(a, b, IPv4, TCP, 443) || !p.Allows(a, b, IPv4, UDP, 53) || !p.Allows(a, b, IPv4, Echo, 0) {
		t.Error("the lost rule must stop and the others must stay")
	}
	got := map[string]Code{}
	for _, w := range p.Warnings() {
		got[w.Pointer] = w.Code
	}
	want := map[string]Code{
		"/groups/0/users/0": CodeUnresolvedSelector, "/allow/0/sources/0": CodeUnresolvedSelector, "/allow/0/sources/1": CodeEmptyMatch,
		"/allow/0/destinations/0": CodeUnresolvedSelector, "/allow/0": CodeEmptyMatch,
		"/tests/0/source": CodeEmptyMatch, "/tests/0/destination": CodeUnresolvedSelector, "/tests/0": CodeEmptyMatch, "/tests/0/expect": CodeAssertionFailed,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("warnings = %v", got)
	}
	if ok, err := Apply(parse(t, example), facts(t)); err != nil || len(ok.Warnings()) != 0 {
		t.Errorf("warnings without a loss: %v", err)
	}
}

func TestPolicyParserRefusals(t *testing.T) {
	ports := func(s string) string { return doc(rule("node:"+idA, "node:"+idB, "tcp", s), "") }
	source := func(s string) string { return doc(rule(s, "node:"+idB, "tcp", "[1]"), "") }
	test := func(proto, port, expect string) string {
		return doc("", fmt.Sprintf(`{"source":"node:%s","destination":"node:%s","protocol":%q,"destinationPort":%s,"expect":%s}`, idA, idB, proto, port, expect))
	}
	type refusal struct {
		name, doc string
		code      Code
		pointer   string
	}
	cases := []refusal{
		{"empty", "", CodeInvalidJSON, ""},
		{"trailing value", doc("", "") + "{}", CodeInvalidJSON, ""},
		{"byte order mark", "\ufeff" + doc("", ""), CodeInvalidJSON, ""},
		{"comment", doc("", "/**/"), CodeInvalidJSON, ""},
		{"trailing comma", `{"version":1,}`, CodeInvalidJSON, ""},
		{"invalid UTF-8", "{\"version\":\"\xff\"}", CodeInvalidJSON, ""},
		{"unpaired surrogate", `{"version":"\ud800"}`, CodeInvalidJSON, "/version"},
		{"array", "[]", CodeWrongType, ""},
		{"escaped repeat", `{"version":1,"\u0076ersion":1}`, CodeDuplicateField, "/version"},
		{"repeat of an unknown name", `{"x":1,"x":1}`, CodeDuplicateField, ""},
		{"other letter case", `{"Version":1,"groups":[],"allow":[],"tests":[]}`, CodeUnknownField, ""},
		{"missing", `{"version":1,"groups":[],"allow":[]}`, CodeMissingField, "/tests"},
		{"null", `{"version":1,"groups":null,"allow":[],"tests":[]}`, CodeWrongType, "/groups"},
		{"version 2", `{"version":2,"groups":[],"allow":[],"tests":[]}`, CodeUnsupportedVersion, "/version"},
		{"version 1.0", `{"version":1.0,"groups":[],"allow":[],"tests":[]}`, CodeUnsupportedVersion, "/version"},
		{"version text", `{"version":"1","groups":[],"allow":[],"tests":[]}`, CodeWrongType, "/version"},
		{"too deep in an unknown field", `{"x":[[[[[]]]]]}`, CodeDepthExceeded, ""},
		{"too deep below an unknown field", `{"x":{"name":[[[[]]]]}}`, CodeDepthExceeded, ""},
		{"no port", ports("[]"), CodeInvalidPort, "/allow/0/destinationPorts"},
		{"reversed range", ports(`[443,{"from":9,"to":8}]`), CodeInvalidRange, "/allow/0/destinationPorts/1/to"},
		{"range of one", ports(`[{"from":8,"to":8}]`), CodeInvalidRange, "/allow/0/destinationPorts/0/to"},
		{"overlap", ports(`[{"from":1,"to":5},5]`), CodeInvalidRange, "/allow/0/destinationPorts/1"},
		{"repeated port", ports("[5,5]"), CodeInvalidRange, "/allow/0/destinationPorts/1"},
		{"descending", ports("[6,5]"), CodeInvalidRange, "/allow/0/destinationPorts/1"},
		{"extra range field", ports(`[{"from":1,"to":5,"x":1}]`), CodeUnknownField, "/allow/0/destinationPorts/0"},
		{"protocol", doc(rule("node:"+idA, "node:"+idB, "icmp", "[]"), ""), CodeInvalidProtocol, "/allow/0/protocol"},
		{"echo with port", doc(rule("node:"+idA, "node:"+idB, "echo", "[1]"), ""), CodeInvalidPort, "/allow/0/destinationPorts"},
		{"user as destination", doc(rule("node:"+idA, "user:"+alice, "tcp", "[1]"), ""), CodeInvalidSelector, "/allow/0/destinations/0"},
		{"repeated selector", `{"version":1,"groups":[],"allow":[{"sources":["node:` + idA + `","node:` + idA + `"],"destinations":["node:` + idB + `"],"protocol":"tcp","destinationPorts":[1]}],"tests":[]}`, CodeInvalidSelector, "/allow/0/sources/1"},
		{"no source", `{"version":1,"groups":[],"allow":[{"sources":[],"destinations":["node:` + idB + `"],"protocol":"tcp","destinationPorts":[1]}],"tests":[]}`, CodeMissingField, "/allow/0/sources/0"},
		{"echo test with port", test("echo", "1", `"deny"`), CodeInvalidPort, "/tests/0/destinationPort"},
		{"TCP test without port", test("tcp", `"none"`, `"deny"`), CodeWrongType, "/tests/0/destinationPort"},
		{"expectation", test("tcp", "1", `"maybe"`), CodeWrongType, "/tests/0/expect"},
		{"group name", `{"version":1,"groups":[{"name":"Ops","users":["` + alice + `"]}],"allow":[],"tests":[]}`, CodeInvalidSelector, "/groups/0/name"},
		{"group twice", `{"version":1,"groups":[{"name":"a","users":["` + alice + `"]},{"name":"a","users":["` + alice + `"]}],"allow":[],"tests":[]}`, CodeInvalidSelector, "/groups/1/name"},
		{"group without users", `{"version":1,"groups":[{"name":"a","users":[]}],"allow":[],"tests":[]}`, CodeMissingField, "/groups/0/users/0"},
	}
	for _, p := range []string{"0", "-1", "65536", "1.0", "1e2", "99999999999999999999"} {
		cases = append(cases, refusal{"port " + p, ports("[" + p + "]"), CodeInvalidPort, "/allow/0/destinationPorts/0"})
	}
	for _, s := range []string{
		"", "node", "node:", "NODE:" + idA, "node:" + strings.ToUpper(idA), " node:" + idA, "node:00000000-0000-0000-0000-000000000000",
		"host:x", "group:", "group:A", "group:" + strings.Repeat("a", 33), "ip:100.64.1.1/32", "ip:100.64.01.1", "ip:0.0.0.0", "ip:224.0.0.1",
		"ip:::ffff:100.64.1.1", "ip:fe80::1%eth0", "ip:FD12::1", "ip:fd12:0::1", "cidr:100.64.1.1/24", "cidr:0.0.0.0/0", "cidr:::/0", "cidr:100.64.1.0",
	} {
		cases = append(cases, refusal{"selector " + s, source(s), CodeInvalidSelector, "/allow/0/sources/0"})
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.doc))
		wantIssue(t, c.name, err, c.code, c.pointer)
	}
	// The offset points at the second name.
	_, err := Parse([]byte(`{"version":1, "version":1}`))
	var e *Error
	if !errors.As(err, &e) || e.Offset != 14 {
		t.Errorf("offset = %+v", err)
	}
}

func TestAB04_PolicyParserBounds(t *testing.T) {
	list := func(n int, item func(int) string) string {
		s := make([]string, n)
		for i := range s {
			s[i] = item(i)
		}
		return strings.Join(s, ",")
	}
	uuid := func(i int) string { return fmt.Sprintf("%08x-0000-4000-8000-000000000000", i+1) }
	short := rule("group:a", "group:a", "tcp", "[1]")
	groups := func(n int) string {
		return `{"version":1,"groups":[` + list(n, func(i int) string { return fmt.Sprintf(`{"name":"g%d","users":[%q]}`, i, uuid(i)) }) + `],"allow":[],"tests":[]}`
	}
	users := func(n int) string {
		return `{"version":1,"groups":[{"name":"g","users":[` + list(n, func(i int) string { return `"` + uuid(i) + `"` }) + `]}],"allow":[],"tests":[]}`
	}
	sources := func(n int) string {
		return doc(`{"sources":[`+list(n, func(i int) string { return `"node:` + uuid(i) + `"` })+`],"destinations":["group:a"],"protocol":"tcp","destinationPorts":[1]}`, "")
	}
	ports := func(n int) string {
		return doc(rule("group:a", "group:a", "tcp", "["+list(n, func(i int) string { return fmt.Sprint(i + 1) })+"]"), "")
	}
	tests := func(n int) string {
		return doc("", list(n, func(int) string {
			return `{"source":"group:a","destination":"group:a","protocol":"tcp","destinationPort":1,"expect":"deny"}`
		}))
	}
	for _, c := range []struct {
		name    string
		build   func(int) string
		limit   int
		pointer string
	}{
		{"groups", groups, MaxGroups, "/groups/64"}, {"users", users, MaxUsers, "/groups/0/users/64"},
		{"selectors", sources, MaxSelectors, "/allow/0/sources/64"}, {"ports", ports, MaxPorts, "/allow/0/destinationPorts/64"},
		{"tests", tests, MaxTests, "/tests/256"},
	} {
		if _, err := Parse([]byte(c.build(c.limit))); err != nil {
			t.Errorf("%s at the limit: %+v", c.name, err)
		}
		_, err := Parse([]byte(c.build(c.limit + 1)))
		wantIssue(t, c.name, err, CodeLimitExceeded, c.pointer)
	}
	body := doc(list(700, func(int) string { return short }), "")
	exact := body + strings.Repeat(" ", MaxBytes-len(body))
	if _, err := Parse([]byte(exact)); err != nil {
		t.Errorf("exact size: %v", err)
	}
	if _, err := Parse([]byte(exact + " ")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("one byte more: %v", err)
	}
	// The byte limit is reached before 1000 rules, so the count needs a direct check.
	rules := &tree{kind: '[', pointer: "/allow", items: make([]*tree, MaxRules+1)}
	rules.items[MaxRules] = &tree{pointer: "/allow/1000"}
	_, err := rules.list(0, MaxRules)
	wantIssue(t, "rules", err, CodeLimitExceeded, "/allow/1000")
	_, err = Parse([]byte(`{"` + strings.Repeat("x", 129) + `":1}`))
	wantIssue(t, "long name", err, CodeLimitExceeded, "")

	// 50 nodes give 4900 pairs in both families, so 21 ports are too much work.
	f := Facts{IPv4Prefix: netip.MustParsePrefix("100.64.1.0/24"), IPv6Prefix: netip.MustParsePrefix("fd12:3456:789a::/48"), Tags: map[store.ID]bool{id(t, tagT): true}}
	v4, v6 := netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("fd12:3456:789a::1:0")
	for i := range MaxNodes {
		f.Nodes = append(f.Nodes, Node{ID: id(t, uuid(i)), Tags: []store.ID{id(t, tagT)}, IPv4: v4, IPv6: v6})
		v4, v6 = v4.Next(), v6.Next()
	}
	work := func(n int) *Document {
		return parse(t, doc(rule("tag:"+tagT, "tag:"+tagT, "tcp", "["+list(n, func(i int) string { return fmt.Sprint(i + 1) })+"]"), ""))
	}
	if _, err := Check(work(20), f); err != nil {
		t.Errorf("work below the limit: %v", err)
	}
	_, err = Check(work(21), f)
	wantIssue(t, "work", err, CodeLimitExceeded, "/allow/0")
	if p, err := Apply(work(21), f); err != nil || !p.Allows(f.Nodes[49].ID, f.Nodes[0].ID, IPv6, TCP, 21) {
		t.Errorf("an accepted policy must survive growth of a tag: %v", err)
	}
}

func TestAB11_EchoImportExactEdges(t *testing.T) {
	a, b, c := id(t, idA), id(t, idB), id(t, idC)
	f := facts(t)
	f.Nodes = append(f.Nodes, Node{ID: c, IPv4: netip.MustParseAddr("100.64.1.3"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:2")})
	for _, edges := range [][]Edge{nil, {{a, b}}, {{b, a}, {a, b}}, {{c, a}, {a, b}}} {
		raw, err := FromEchoGrants(edges)
		if err != nil {
			t.Fatal(err)
		}
		p, err := Check(parse(t, string(raw)), f)
		if err != nil {
			t.Fatalf("%v: %+v", edges, err)
		}
		want := map[Edge]bool{}
		for _, e := range edges {
			want[e] = true
		}
		for _, from := range []store.ID{a, b, c} {
			for _, to := range []store.ID{a, b, c} {
				for _, fam := range []Family{IPv4, IPv6} {
					if got := p.Allows(from, to, fam, Echo, 0); got != want[Edge{from, to}] {
						t.Errorf("%v: %s to %s = %t", edges, from, to, got)
					}
					if p.Allows(from, to, fam, TCP, 80) {
						t.Error("an echo grant opened a port")
					}
				}
			}
		}
	}
	one, _ := FromEchoGrants([]Edge{{a, b}})
	if want := doc(rule("node:"+idA, "node:"+idB, "echo", "[]"), ""); string(one) != want {
		t.Errorf("preview = %s", one)
	}
	for _, bad := range [][]Edge{{{a, a}}, {{a, b}, {a, b}}, {{store.ID{}, b}}} {
		if _, err := FromEchoGrants(bad); !errors.Is(err, ErrFacts) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	many := make([]Edge, 600)
	for i := range many {
		many[i] = Edge{store.ID{1, byte(i >> 8), byte(i)}, a}
	}
	if _, err := FromEchoGrants(many); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too many grants: %v", err)
	}
}

func FuzzPolicyDocument(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte(doc("", "")))
	f.Add([]byte(`{"version":1,"groups":[{"name":"a","users":[]}],"allow":[{"sources":["ip:::1"]}],"tests":[{}]}`))
	f.Add([]byte(`{"x":[[[[[]]]]]}`))
	network := facts(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := Parse(raw)
		d2, err2 := Parse(raw)
		if !reflect.DeepEqual(d, d2) || !reflect.DeepEqual(err, err2) {
			t.Fatal("the result is not stable")
		}
		if err != nil {
			var e *Error
			if d != nil || (!errors.Is(err, ErrTooLarge) && (!errors.As(err, &e) || e.Offset < 0 || e.Offset > len(raw))) {
				t.Fatalf("unexpected failure %+v", err)
			}
			return
		}
		if !json.Valid(raw) {
			t.Fatal("invalid JSON was accepted")
		}
		p, err := Apply(d, network)
		if err != nil {
			t.Fatal(err)
		}
		// Submission is never more generous than an accepted policy.
		if q, err := Check(d, network); err == nil && !reflect.DeepEqual(p.rules, q.rules) {
			t.Fatal("both ways to resolve differ")
		}
	})
}

func TestPolicyErrorOffsets(t *testing.T) {
	missing := `{"version":1,"groups":[],"allow":[]}`
	group := `{"name":"a","users":["` + alice + `"]}`
	twice := `{"version":1,"groups":[` + group + `,` + group + `],"allow":[],"tests":[]}`
	for name, c := range map[string]struct {
		in     string
		code   Code
		offset int
	}{
		"missing field":  {missing, CodeMissingField, len(missing) - 1},
		"repeated group": {twice, CodeInvalidSelector, strings.LastIndex(twice, `"a"`)},
		"invalid UTF-8":  {"{\"\u00e9\xff\"}", CodeInvalidJSON, 4},
		"echo port type": {strings.ReplaceAll(doc("", `{"source":"node:`+idA+`","destination":"node:`+idB+`","protocol":"echo","destinationPort":null,"expect":"deny"}`), " ", ""), CodeWrongType, -1},
	} {
		_, err := Parse([]byte(c.in))
		var e *Error
		if !errors.As(err, &e) || e.Code != c.code || (c.offset >= 0 && e.Offset != c.offset) {
			t.Errorf("%s: %+v, want %s at %d", name, err, c.code, c.offset)
		}
	}
}

func TestDocumentNamesUsers(t *testing.T) {
	user, node := Selector{Kind: KindUser}, Selector{Kind: KindNode}
	for i, tc := range []struct {
		doc  Document
		want bool
	}{
		{Document{}, false},
		{Document{Allow: []Rule{{Sources: []Selector{node}, Destinations: []Selector{node}}}, Tests: []Test{{Source: node, Destination: node}}}, false},
		{Document{Groups: []Group{{Name: "g"}}}, true},
		{Document{Allow: []Rule{{Sources: []Selector{node, user}}}}, true},
		{Document{Allow: []Rule{{Destinations: []Selector{user}}}}, true},
		{Document{Tests: []Test{{Source: user}}}, true},
		{Document{Tests: []Test{{Destination: user}}}, true},
	} {
		if got := tc.doc.NamesUsers(); got != tc.want {
			t.Errorf("document %d: %t", i, got)
		}
	}
}

func TestPolicyEnforceable(t *testing.T) {
	const v4, v6 = "cidr:100.64.1.0/24", "cidr:fd12:3456:789a::/48"
	node := func(id string) string { return "node:" + id }
	for name, tc := range map[string]struct{ rules, pointer string }{
		"echo":            {rule(node(idA), node(idB), "echo", "[]"), ""},
		"tcp":             {rule(node(idA), node(idB), "tcp", "[443]"), "/allow/0/protocol"},
		"udp second":      {rule(node(idA), node(idB), "echo", "[]") + "," + rule(node(idA), node(idB), "udp", "[53]"), "/allow/1/protocol"},
		"IPv4 only":       {rule(v4, v4, "echo", "[]"), "/allow/0"},
		"IPv6 only":       {rule(v6, v6, "echo", "[]"), "/allow/0"},
		"families joined": {rule(v4, v4, "echo", "[]") + "," + rule(v6, v6, "echo", "[]"), ""},
	} {
		p, err := Check(parse(t, doc(tc.rules, "")), facts(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		err = p.Enforceable()
		if tc.pointer == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		wantIssue(t, name, err, CodeNotEnforceable, tc.pointer)
	}
}
