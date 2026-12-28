package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func doc2(allow, tests string) string {
	return strings.Replace(doc(allow, tests), `"version":1`, `"version":2`, 1)
}

// withExit lets B be an exit in both families, next to its subnet routes.
func withExit(t testing.TB) Facts {
	f := routed(t)
	f.Exits = []Exit{{id(t, idB), IPv4}, {id(t, idB), IPv6}}
	return f
}

func exitText(rules []PeerRule) string {
	var out []string
	for _, r := range rules {
		out = append(out, fmt.Sprintf("%s %v %s %v", r.Peer.String()[:1], r.Family, r.Protocol, r.Ports))
	}
	return strings.Join(out, "; ")
}

func TestAB11_ExitRulesReachBothSides(t *testing.T) {
	p, err := Check(parse(t, doc2(rule("node:"+idA, "exit:"+idB, "tcp", "[443]"), "")), withExit(t))
	if err != nil {
		t.Fatal(err)
	}
	a, b := view(t, p, idA), view(t, p, idB)
	want := fmt.Sprintf("b %v tcp [{443 443}]; b %v tcp [{443 443}]", IPv4, IPv6)
	if got := exitText(a.ExitsOut); got != want {
		t.Errorf("client gets %q, want %q", got, want)
	}
	if got := exitText(b.ExitsIn); got != strings.ReplaceAll(want, "b ", "a ") {
		t.Errorf("exit gets %q", got)
	}
	// Neither the exit itself nor its LAN opens with it.
	if len(a.ExitsIn)+len(b.ExitsOut)+len(a.Inbound)+len(a.Outbound)+len(b.Inbound)+len(b.Outbound)+
		len(a.RoutesIn)+len(a.RoutesOut)+len(b.RoutesIn)+len(b.RoutesOut) != 0 {
		t.Errorf("more than the rule: %+v %+v", a, b)
	}
	if !slices.Equal(a.Peers, []store.ID{id(t, idB)}) || !slices.Equal(b.Peers, []store.ID{id(t, idA)}) {
		t.Errorf("peers %v and %v", a.Peers, b.Peers)
	}
	// AB-12: a node without a permission learns nothing.
	if v := view(t, p, idC); len(v.Peers)+len(v.ExitsIn)+len(v.ExitsOut) != 0 {
		t.Errorf("C sees %+v", v)
	}
}

func TestAB19_PolicyGivesNoExitWithoutApproval(t *testing.T) {
	submitted := parse(t, doc2(rule("node:"+idA, "exit:"+idB, "tcp", "[443]"), ""))
	f := withExit(t)
	f.Exits = nil
	_, err := Check(submitted, f)
	wantIssue(t, "no exit", err, CodeEmptyMatch, "/allow/0/destinations/0")
	p, err := Apply(submitted, f)
	if err != nil || len(p.Warnings()) == 0 || len(view(t, p, idA).Peers) != 0 {
		t.Errorf("accepted earlier: %v, %v", p, err)
	}
	// One approved family gives only that family.
	f.Exits = []Exit{{id(t, idB), IPv4}}
	if p, err = Check(submitted, f); err != nil {
		t.Fatal(err)
	}
	if got := view(t, p, idA).ExitsOut; len(got) != 1 || got[0].Family != IPv4 {
		t.Errorf("one family: %+v", got)
	}
	// An exit that takes no part now.
	f = withExit(t)
	f.Nodes = slices.DeleteFunc(f.Nodes, func(n Node) bool { return n.ID == id(t, idB) })
	if p, err = Apply(submitted, f); err != nil || len(view(t, p, idA).Peers) != 0 {
		t.Errorf("exit that takes no part: %v, %v", p, err)
	}
	f = withExit(t)
	f.Exits[0].Family = 7
	if _, err := Apply(submitted, f); !errors.Is(err, ErrFacts) {
		t.Errorf("unknown family: %v", err)
	}
}

// Only "exit:" opens the internet. The widest other selectors do not.
func TestAB19_OtherSelectorsNeverOpenAnExit(t *testing.T) {
	for _, to := range []string{"node:" + idB, "tag:" + tagT, "cidr:100.64.1.0/24", "cidr:192.0.2.0/24", "ip:192.0.2.1"} {
		p, err := Check(parse(t, doc2(rule("node:"+idA, to, "tcp", "[443]"), "")), withExit(t))
		if err != nil {
			t.Fatalf("%s: %+v", to, err)
		}
		if len(view(t, p, idA).ExitsOut)+len(view(t, p, idB).ExitsIn) != 0 {
			t.Errorf("%s opens the exit", to)
		}
	}
}

func TestAB19_ExitSelectorRefusals(t *testing.T) {
	exitRule := rule("node:"+idA, "exit:"+idB, "tcp", "[1]")
	for _, c := range []struct {
		name, doc string
		code      Code
		pointer   string
	}{
		{"version 1", doc(exitRule, ""), CodeInvalidSelector, "/allow/0/destinations/0"},
		{"source", doc2(rule("exit:"+idB, "node:"+idA, "tcp", "[1]"), ""), CodeInvalidSelector, "/allow/0/sources/0"},
		{"test source", doc2(exitRule, `{"source":"exit:`+idB+`","destination":"node:`+idA+`","protocol":"tcp","destinationPort":1,"expect":"deny"}`), CodeInvalidSelector, "/tests/0/source"},
		{"version 1 test", doc("", `{"source":"node:`+idA+`","destination":"exit:`+idB+`","protocol":"tcp","destinationPort":1,"expect":"deny"}`), CodeInvalidSelector, "/tests/0/destination"},
	} {
		_, err := Parse([]byte(c.doc))
		wantIssue(t, c.name, err, c.code, c.pointer)
	}
	for _, c := range []struct {
		name, from, to string
		code           Code
		pointer        string
	}{
		{"unknown node", "node:" + idA, "exit:" + alice, CodeUnresolvedSelector, "/allow/0/destinations/0"},
		{"node without an exit", "node:" + idA, "exit:" + idC, CodeEmptyMatch, "/allow/0/destinations/0"},
		{"itself", "node:" + idB, "exit:" + idB, CodeEmptyMatch, "/allow/0"},
	} {
		_, err := Check(parse(t, doc2(rule(c.from, c.to, "tcp", "[1]"), "")), withExit(t))
		wantIssue(t, c.name, err, c.code, c.pointer)
	}
}

func TestExitAssertions(t *testing.T) {
	allow := rule("node:"+idA, "exit:"+idB, "tcp", "[443]")
	test := func(from, to string, port int, expect string) string {
		return fmt.Sprintf(`{"source":"node:%s","destination":"%s:%s","protocol":"tcp","destinationPort":%d,"expect":%q}`, from, to, idB, port, expect)
	}
	for _, c := range []struct {
		name, test string
		pass       bool
	}{
		{"allowed", test(idA, "exit", 443, "allow"), true},
		{"wrong expectation", test(idA, "exit", 443, "deny"), false},
		{"port", test(idA, "exit", 80, "deny"), true},
		{"other device", test(idC, "exit", 443, "deny"), true},
		{"the exit itself", test(idA, "node", 443, "deny"), true},
	} {
		p, err := Check(parse(t, doc2(allow, c.test)), withExit(t))
		if (err == nil) != c.pass || p == nil || p.Tests()[0].Passed != c.pass {
			t.Errorf("%s: %+v, %v", c.name, p, err)
		}
	}
}
