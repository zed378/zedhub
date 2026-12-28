package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// routed adds C to facts and lets B be the router of two prefixes.
func routed(t testing.TB) Facts {
	f := facts(t)
	f.Nodes = append(f.Nodes, Node{ID: id(t, idC), IPv4: netip.MustParseAddr("100.64.1.3"), IPv6: netip.MustParseAddr("fd12:3456:789a::1:2")})
	f.Routes = []Route{
		{id(t, idB), netip.MustParsePrefix("192.0.2.0/24")},
		{id(t, idB), netip.MustParsePrefix("2001:db8:50::/64")},
	}
	return f
}

func view(t *testing.T, p *Policy, node string) *View {
	t.Helper()
	v, err := p.View(id(t, node))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func text(rules []RouteRule) string {
	var out []string
	for _, r := range rules {
		out = append(out, fmt.Sprintf("%s %s in %s %s %v", r.Peer.String()[:1], r.Destination, r.Route, r.Protocol, r.Ports))
	}
	return strings.Join(out, "; ")
}

func TestAB11_RouteRulesReachBothSides(t *testing.T) {
	for _, c := range []struct{ name, to, proto, ports, out string }{
		{"whole route", "cidr:192.0.2.0/24", "tcp", "[443]", "b 192.0.2.0/24 in 192.0.2.0/24 tcp [{443 443}]"},
		{"one host", "ip:192.0.2.7", "udp", "[53]", "b 192.0.2.7/32 in 192.0.2.0/24 udp [{53 53}]"},
		{"wider than the route", "cidr:192.0.0.0/16", "echo", "[]", "b 192.0.2.0/24 in 192.0.2.0/24 echo []"},
		{"IPv6", "cidr:2001:db8:50:0:1::/80", "echo", "[]", "b 2001:db8:50:0:1::/80 in 2001:db8:50::/64 echo []"},
	} {
		p, err := Check(parse(t, doc(rule("node:"+idA, c.to, c.proto, c.ports), "")), routed(t))
		if err != nil {
			t.Fatalf("%s: %+v", c.name, err)
		}
		a, b := view(t, p, idA), view(t, p, idB)
		if got := text(a.RoutesOut); got != c.out {
			t.Errorf("%s: client gets %q, want %q", c.name, got, c.out)
		}
		if got, want := text(b.RoutesIn), "a"+c.out[1:]; got != want {
			t.Errorf("%s: router gets %q, want %q", c.name, got, want)
		}
		// Only the direction of the rule exists, and no access to the router itself.
		if len(a.RoutesIn)+len(b.RoutesOut)+len(a.Inbound)+len(a.Outbound)+len(b.Inbound)+len(b.Outbound) != 0 {
			t.Errorf("%s: more than the rule: %+v %+v", c.name, a, b)
		}
		if !slices.Equal(a.Peers, []store.ID{id(t, idB)}) || !slices.Equal(b.Peers, []store.ID{id(t, idA)}) {
			t.Errorf("%s: peers %v and %v", c.name, a.Peers, b.Peers)
		}
		// AB-12: a node without a permission learns nothing.
		if v := view(t, p, idC); len(v.Peers)+len(v.RoutesIn)+len(v.RoutesOut) != 0 {
			t.Errorf("%s: C sees %+v", c.name, v)
		}
	}
}

func TestAB18_PolicyGivesNoRouteWithoutApproval(t *testing.T) {
	submitted := parse(t, doc(rule("node:"+idA, "cidr:192.0.2.0/24", "tcp", "[443]"), ""))
	f := routed(t)
	f.Routes = nil
	_, err := Check(submitted, f)
	wantIssue(t, "no route", err, CodeEmptyMatch, "/allow/0/destinations/0")
	p, err := Apply(submitted, f)
	if err != nil || len(p.Warnings()) == 0 || len(view(t, p, idA).Peers) != 0 {
		t.Errorf("accepted earlier: %v, %v", p, err)
	}
	f = routed(t)
	f.Nodes = slices.DeleteFunc(f.Nodes, func(n Node) bool { return n.ID == id(t, idB) })
	if p, err = Apply(submitted, f); err != nil || len(view(t, p, idA).Peers) != 0 {
		t.Errorf("router that takes no part: %v, %v", p, err)
	}
	// The rule for the router itself does not open the LAN.
	p, err = Check(parse(t, doc(rule("node:"+idA, "node:"+idB, "tcp", "[443]"), "")), routed(t))
	if err != nil || len(view(t, p, idA).RoutesOut)+len(view(t, p, idB).RoutesIn) != 0 {
		t.Errorf("node selector covers a route: %v", err)
	}
}

func TestAB18_RouteSelectorRefusals(t *testing.T) {
	for _, c := range []struct {
		name, from, to string
		code           Code
		pointer        string
	}{
		{"LAN as source", "cidr:192.0.2.0/24", "node:" + idA, CodeInvalidSelector, "/allow/0/sources/0"},
		{"overlay and more", "node:" + idA, "cidr:100.64.0.0/16", CodeInvalidSelector, "/allow/0/destinations/0"},
		{"router to its own LAN", "node:" + idB, "ip:192.0.2.1", CodeEmptyMatch, "/allow/0"},
		{"other family", "ip:100.64.1.1", "cidr:2001:db8:50::/64", CodeEmptyMatch, "/allow/0"},
		{"another LAN", "node:" + idA, "cidr:198.51.100.0/24", CodeEmptyMatch, "/allow/0/destinations/0"},
	} {
		_, err := Check(parse(t, doc(rule(c.from, c.to, "tcp", "[1]"), "")), routed(t))
		wantIssue(t, c.name, err, c.code, c.pointer)
	}
	for name, prefix := range map[string]string{"overlay": "100.64.1.128/25", "second router": "192.0.2.128/25"} {
		f := routed(t)
		f.Routes = append(f.Routes, Route{id(t, idC), netip.MustParsePrefix(prefix)})
		if _, err := Apply(parse(t, doc("", "")), f); !errors.Is(err, ErrFacts) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestRouteAssertions(t *testing.T) {
	halves := rule("node:"+idA, "cidr:192.0.2.0/25", "tcp", "[443]") + "," + rule("node:"+idA, "cidr:192.0.2.128/25", "tcp", "[443]")
	half := rule("node:"+idA, "cidr:192.0.2.128/25", "tcp", "[443]")
	test := func(from, to string, port int, expect string) string {
		return fmt.Sprintf(`{"source":"node:%s","destination":%q,"protocol":"tcp","destinationPort":%d,"expect":%q}`, from, to, port, expect)
	}
	for _, c := range []struct {
		name, allow, test string
		pass              bool
	}{
		{"both halves", halves, test(idA, "cidr:192.0.2.0/24", 443, "allow"), true},
		{"one half is not all", half, test(idA, "cidr:192.0.2.0/24", 443, "allow"), false},
		{"one half is not none", half, test(idA, "cidr:192.0.2.0/24", 443, "deny"), false},
		{"other half", half, test(idA, "ip:192.0.2.1", 443, "deny"), true},
		{"inside", half, test(idA, "ip:192.0.2.200", 443, "allow"), true},
		{"port", half, test(idA, "ip:192.0.2.200", 444, "deny"), true},
		{"other device", half, test(idC, "ip:192.0.2.200", 443, "deny"), true},
	} {
		p, err := Check(parse(t, doc(c.allow, c.test)), routed(t))
		if (err == nil) != c.pass || p == nil || p.Tests()[0].Passed != c.pass {
			t.Errorf("%s: %+v, %v", c.name, p, err)
		}
	}
}

func TestRouteRulesMergeAndLimit(t *testing.T) {
	p, err := Check(parse(t, doc(rule("node:"+idA, "ip:192.0.2.9", "tcp", "[80]")+","+
		rule("cidr:100.64.1.0/24", "ip:192.0.2.9", "tcp", `[{"from":81,"to":90}]`)+","+
		rule("node:"+idA, "cidr:192.0.2.0/24", "tcp", "[80]"), "")), routed(t))
	if err != nil {
		t.Fatal(err)
	}
	want := "b 192.0.2.0/24 in 192.0.2.0/24 tcp [{80 80}]; b 192.0.2.9/32 in 192.0.2.0/24 tcp [{80 90}]"
	if got := text(view(t, p, idA).RoutesOut); got != want {
		t.Errorf("got %q", got)
	}
	var rules []string
	for i := range MaxViewRules + 1 {
		rules = append(rules, rule("node:"+idA, fmt.Sprintf("ip:2001:db8:50::%x", i+1), "tcp", "[1]"))
	}
	for n, large := range map[int]bool{MaxViewRules: false, MaxViewRules + 1: true} {
		p, err := Apply(parse(t, doc(strings.Join(rules[:n], ","), "")), routed(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.View(id(t, idA)); errors.Is(err, ErrViewTooLarge) != large {
			t.Errorf("%d rules: %v", n, err)
		}
	}
}

// Few rules can need many segments: a narrow one repeats the ports of all wider ones.
func TestRouteRulesFitThePacketFilter(t *testing.T) {
	var rules []string
	for i := range 32 {
		var ports []string
		for k := range MaxPorts {
			ports = append(ports, fmt.Sprint(1+2*(i*MaxPorts+k)))
		}
		p := netip.PrefixFrom(netip.MustParseAddr("2001:db8:50::"), 64+i)
		rules = append(rules, rule("node:"+idA, "cidr:"+p.String(), "tcp", "["+strings.Join(ports, ",")+"]"))
	}
	submitted := parse(t, doc(strings.Join(rules, ","), ""))
	p, err := Apply(submitted, routed(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.View(id(t, idA)); !errors.Is(err, ErrViewTooLarge) {
		t.Errorf("client: %v", err)
	}
	if _, err := p.View(id(t, idB)); !errors.Is(err, ErrViewTooLarge) {
		t.Errorf("router: %v", err)
	}
}
