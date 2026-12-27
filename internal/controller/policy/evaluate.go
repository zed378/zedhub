package policy

import (
	"bytes"
	"errors"
	"math/bits"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ErrFacts means that the caller gave facts that cannot be right.
var ErrFacts = errors.New("network facts are not usable")

// Node is an active node with a valid key.
type Node struct {
	ID         store.ID
	Owner      *store.ID // nil without a verified owner
	Tags       []store.ID
	IPv4, IPv6 netip.Addr
}

// Facts is one consistent view of a network. Nodes, users and tags that may not
// match now are left out.
type Facts struct {
	IPv4Prefix, IPv6Prefix netip.Prefix
	Nodes                  []Node
	Users                  map[store.ID]bool // enabled accounts with a role in this network
	Tags                   map[store.ID]bool
}

// Family is an address family.
type Family int

// Address families.
const (
	IPv4 Family = iota
	IPv6
)

// set holds node positions for each family. MaxNodes fits in one word.
type set [2]uint64

func (s set) or(o set) set { return set{s[0] | o[0], s[1] | o[1]} }

// pairs counts directed pairs of two different nodes in one family.
func pairs(from, to set) int {
	n := 0
	for f := range from {
		n += bits.OnesCount64(from[f])*bits.OnesCount64(to[f]) - bits.OnesCount64(from[f]&to[f])
	}
	return n
}

type resolvedRule struct {
	from, to set
	protocol Protocol
	ports    []PortRange
}

func (r *resolvedRule) covers(p Protocol, port uint16) bool {
	if r.protocol != p {
		return false
	}
	return p == Echo || slices.ContainsFunc(r.ports, func(x PortRange) bool { return x.From <= port && port <= x.To })
}

// Policy is a document applied to the facts of one moment.
type Policy struct {
	nodes []Node
	index map[store.ID]int
	rules []resolvedRule
	tests []Result
	// warnings are the problems that Apply tolerated.
	warnings []Error
}

// Result is the outcome of one test. Actual is what the first pair that did not
// match the expectation got.
type Result struct {
	Passed      bool
	ActualAllow bool
}

// Check applies a document that an administrator submits. Every name must exist
// and match something. The error is an *Error. A failed test gives an *Error
// together with the policy, so that the caller can show all results.
func Check(doc *Document, facts Facts) (*Policy, error) {
	p, err := apply(doc, facts, true)
	if err != nil {
		return nil, err
	}
	for i, r := range p.tests {
		if !r.Passed {
			return p, issue(CodeAssertionFailed, join("/tests", i)+"/expect", -1)
		}
	}
	return p, nil
}

// Apply uses a document that was accepted earlier. A name that is gone matches
// nothing and never stops the rest of the policy (ADR-197). Rules only allow, so
// this can only take access away.
func Apply(doc *Document, facts Facts) (*Policy, error) { return apply(doc, facts, false) }

type resolver struct {
	facts    Facts
	nodes    []Node
	groups   map[string]set
	strict   bool
	warnings []Error
}

// report returns the problem for a submitted document and notes it otherwise.
func (r *resolver) report(code Code, pointer string) error {
	e := issue(code, pointer, -1)
	if r.strict {
		return e
	}
	r.warnings = append(r.warnings, *e)
	return nil
}

func apply(doc *Document, facts Facts, strict bool) (*Policy, error) {
	nodes := slices.Clone(facts.Nodes)
	slices.SortFunc(nodes, func(a, b Node) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	p := &Policy{nodes: nodes, index: make(map[store.ID]int, len(nodes))}
	if len(nodes) > MaxNodes || !facts.IPv4Prefix.Addr().Is4() || !facts.IPv6Prefix.Addr().Is6() {
		return nil, ErrFacts
	}
	for i, n := range nodes {
		if _, twice := p.index[n.ID]; twice || !facts.IPv4Prefix.Contains(n.IPv4) || !facts.IPv6Prefix.Contains(n.IPv6) {
			return nil, ErrFacts
		}
		p.index[n.ID] = i
	}
	r := &resolver{facts: facts, nodes: nodes, groups: map[string]set{}, strict: strict}
	for i, g := range doc.Groups {
		var s set
		for j, u := range g.Users {
			if !facts.Users[u] {
				if err := r.report(CodeUnresolvedSelector, join(join("/groups", i)+"/users", j)); err != nil {
					return nil, err
				}
				continue
			}
			s = s.or(r.owned(u))
		}
		r.groups[g.Name] = s
	}
	work := 0
	spend := func(n int, pointer string) error {
		if work += n; strict && work > MaxWork {
			return issue(CodeLimitExceeded, pointer, -1)
		}
		return nil
	}
	for i, rule := range doc.Allow {
		at := join("/allow", i)
		from, err := r.union(rule.Sources, at+"/sources")
		if err != nil {
			return nil, err
		}
		to, err := r.union(rule.Destinations, at+"/destinations")
		if err != nil {
			return nil, err
		}
		n := pairs(from, to)
		if n == 0 {
			if err := r.report(CodeEmptyMatch, at); err != nil {
				return nil, err
			}
		}
		if err := spend(n*max(len(rule.Ports), 1), at); err != nil {
			return nil, err
		}
		p.rules = append(p.rules, resolvedRule{from: from, to: to, protocol: rule.Protocol, ports: rule.Ports})
	}
	for i, t := range doc.Tests {
		at := join("/tests", i)
		from, err := r.selector(t.Source, at+"/source")
		if err != nil {
			return nil, err
		}
		to, err := r.selector(t.Destination, at+"/destination")
		if err != nil {
			return nil, err
		}
		n := pairs(from, to)
		if n == 0 {
			if err := r.report(CodeEmptyMatch, at); err != nil {
				return nil, err
			}
		}
		if err := spend(n, at); err != nil {
			return nil, err
		}
		result := p.test(t, from, to)
		if !result.Passed && !strict {
			_ = r.report(CodeAssertionFailed, at+"/expect")
		}
		p.tests = append(p.tests, result)
	}
	p.warnings = r.warnings
	return p, nil
}

func (r *resolver) where(match func(*Node) bool) set {
	var s set
	for i := range r.nodes {
		if match(&r.nodes[i]) {
			s[IPv4] |= 1 << i
			s[IPv6] |= 1 << i
		}
	}
	return s
}

func (r *resolver) owned(user store.ID) set {
	return r.where(func(n *Node) bool { return n.Owner != nil && *n.Owner == user })
}

func (r *resolver) union(selectors []Selector, pointer string) (set, error) {
	var all set
	for i, sel := range selectors {
		s, err := r.selector(sel, join(pointer, i))
		if err != nil {
			return set{}, err
		}
		all = all.or(s)
	}
	return all, nil
}

func (r *resolver) selector(sel Selector, pointer string) (set, error) {
	var s set
	known := true
	switch sel.Kind {
	case KindNode:
		s = r.where(func(n *Node) bool { return n.ID == sel.ID })
		known = s != set{}
	case KindUser:
		if known = r.facts.Users[sel.ID]; known {
			s = r.owned(sel.ID)
		}
	case KindTag:
		if known = r.facts.Tags[sel.ID]; known {
			s = r.where(func(n *Node) bool { return slices.Contains(n.Tags, sel.ID) })
		}
	case KindGroup:
		s, known = r.groups[sel.Group]
	case KindCIDR:
		network, family := r.facts.IPv4Prefix, IPv4
		if sel.Prefix.Addr().Is6() {
			network, family = r.facts.IPv6Prefix, IPv6
		}
		if sel.Prefix.Bits() < network.Bits() || !network.Contains(sel.Prefix.Addr()) {
			return set{}, r.report(CodeInvalidSelector, pointer)
		}
		for i, n := range r.nodes {
			// A match on one address never covers the other family.
			if sel.Prefix.Contains([]netip.Addr{n.IPv4, n.IPv6}[family]) {
				s[family] |= 1 << i
			}
		}
	default:
		known = false
	}
	switch {
	case !known:
		return set{}, r.report(CodeUnresolvedSelector, pointer)
	case s == set{}:
		return set{}, r.report(CodeEmptyMatch, pointer)
	}
	return s, nil
}

// reach returns the nodes that node i may contact with one rule. Rules are never
// combined.
func (p *Policy) reach(i int, f Family, proto Protocol, port uint16) uint64 {
	var to uint64
	for k := range p.rules {
		if r := &p.rules[k]; r.from[f]&(1<<i) != 0 && r.covers(proto, port) {
			to |= r.to[f]
		}
	}
	return to &^ (1 << i)
}

func (p *Policy) test(t Test, from, to set) Result {
	matched := false
	for _, f := range []Family{IPv4, IPv6} {
		for i := range p.nodes {
			want := to[f] &^ (1 << i)
			if from[f]&(1<<i) == 0 || want == 0 {
				continue
			}
			matched = true
			reach := p.reach(i, f, t.Protocol, t.Port)
			if t.Allow && want&^reach != 0 {
				return Result{ActualAllow: false}
			}
			if !t.Allow && want&reach != 0 {
				return Result{ActualAllow: true}
			}
		}
	}
	// A test without a pair proves nothing, also not a denial.
	return Result{Passed: matched, ActualAllow: matched && t.Allow}
}

// Allows decides about a new connection between two nodes. Port is ignored for echo.
func (p *Policy) Allows(from, to store.ID, f Family, proto Protocol, port uint16) bool {
	i, ok := p.index[from]
	j, ok2 := p.index[to]
	return ok && ok2 && (f == IPv4 || f == IPv6) && p.reach(i, f, proto, port)&(1<<j) != 0
}

// AllowsEcho decides about a ping in both address families, because a peer view
// has one permission for both. One family alone gives nothing.
func (p *Policy) AllowsEcho(from, to store.ID) bool {
	return p.Allows(from, to, IPv4, Echo, 0) && p.Allows(from, to, IPv6, Echo, 0)
}

// Tests returns the result of every test in the order of the document.
func (p *Policy) Tests() []Result { return slices.Clone(p.tests) }

// Warnings returns what Apply tolerated, in the order of the document.
func (p *Policy) Warnings() []Error { return slices.Clone(p.warnings) }
