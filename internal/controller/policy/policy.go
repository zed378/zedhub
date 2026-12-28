// Package policy reads and evaluates network ACL policies of version 1 and 2 (ADR-131,
// ADR-197, ADR-216). It is pure: it reads no database, clock or network.
package policy

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ExitVersion is the first document version that knows exit nodes (ADR-216).
// Version 1 stays valid, also for a new document.
const ExitVersion = 2

// Limits of one document. All are initial values.
const (
	MaxBytes     = 64 << 10
	MaxRules     = 1000
	MaxGroups    = 64
	MaxUsers     = 64
	MaxSelectors = 64
	MaxPorts     = 64
	MaxTests     = 256
	MaxNodes     = 50
	MaxWork      = 100_000

	maxDepth     = 5
	maxText      = 128
	maxGroupName = 32
)

// Code names a kind of failure. It is part of the REST contract.
type Code string

// Failures of a document.
const (
	CodeInvalidJSON        Code = "invalidJson"
	CodeDuplicateField     Code = "duplicateField"
	CodeUnknownField       Code = "unknownField"
	CodeDepthExceeded      Code = "depthExceeded"
	CodeUnsupportedVersion Code = "unsupportedVersion"
	CodeMissingField       Code = "missingField"
	CodeWrongType          Code = "wrongType"
	CodeInvalidSelector    Code = "invalidSelector"
	CodeUnresolvedSelector Code = "unresolvedSelector"
	CodeEmptyMatch         Code = "emptyMatch"
	CodeInvalidProtocol    Code = "invalidProtocol"
	CodeInvalidPort        Code = "invalidPort"
	CodeInvalidRange       Code = "invalidRange"
	CodeLimitExceeded      Code = "limitExceeded"
	CodeAssertionFailed    Code = "assertionFailed"
)

// ErrTooLarge refuses a body before it is read as JSON.
var ErrTooLarge = errors.New("policy document is too large")

// Error locates a failure. It never holds text of the document (AB-21).
type Error struct {
	Code    Code
	Pointer string // RFC 6901
	Offset  int    // byte offset, or -1 when only the pointer is known
}

func (e *Error) Error() string { return "invalid policy: " + string(e.Code) }

func issue(code Code, pointer string, offset int) *Error {
	return &Error{Code: code, Pointer: pointer, Offset: offset}
}

func join(pointer string, index int) string { return pointer + "/" + strconv.Itoa(index) }

// Protocol is what a rule permits.
type Protocol string

// Protocols of version 1. Echo is an ICMP echo request in both families (ADR-043).
const (
	TCP  Protocol = "tcp"
	UDP  Protocol = "udp"
	Echo Protocol = "echo"
)

// Kind tells what a selector names.
type Kind string

// Selector kinds. An "ip:" selector is read as a prefix with one address.
const (
	KindNode  Kind = "node"
	KindUser  Kind = "user"
	KindGroup Kind = "group"
	KindTag   Kind = "tag"
	KindCIDR  Kind = "cidr"
	// KindExit names the internet behind an exit node, not the node (ADR-216).
	KindExit Kind = "exit"
)

// NamesUsers tells whether the document needs to know the users of the network.
func (d *Document) NamesUsers() bool {
	user := func(s Selector) bool { return s.Kind == KindUser }
	return len(d.Groups) > 0 ||
		slices.ContainsFunc(d.Allow, func(r Rule) bool {
			return slices.ContainsFunc(r.Sources, user) || slices.ContainsFunc(r.Destinations, user)
		}) ||
		slices.ContainsFunc(d.Tests, func(t Test) bool { return user(t.Source) || user(t.Destination) })
}

// Selector names a side of a rule or test. Only the field of its kind is set.
type Selector struct {
	Kind   Kind
	ID     store.ID
	Group  string
	Prefix netip.Prefix
}

// PortRange includes both ends.
type PortRange struct{ From, To uint16 }

// Group is a named list of users.
type Group struct {
	Name  string
	Users []store.ID
}

// Rule permits new connections from the sources to the destinations.
type Rule struct {
	Sources, Destinations []Selector
	Protocol              Protocol
	Ports                 []PortRange // empty for echo
}

// Test states what the policy must decide for every matching pair.
type Test struct {
	Source, Destination Selector
	Protocol            Protocol
	Port                uint16 // 0 for echo
	Allow               bool
}

// Document is a policy whose form is correct. Its names are not resolved.
type Document struct {
	Version int
	Groups  []Group
	Allow   []Rule
	Tests   []Test
}

// Parse reads one document. Its error is ErrTooLarge or an *Error.
func Parse(data []byte) (*Document, error) {
	if len(data) > MaxBytes {
		return nil, ErrTooLarge
	}
	root, err := readTree(data)
	if err != nil {
		return nil, err
	}
	f, err := root.fields("version", "groups", "allow", "tests")
	if err != nil {
		return nil, err
	}
	if f[0].kind != 'n' {
		return nil, issue(CodeWrongType, f[0].pointer, f[0].offset)
	}
	doc := &Document{}
	switch f[0].text {
	case "1":
		doc.Version = 1
	case "2":
		doc.Version = ExitVersion
	default:
		return nil, issue(CodeUnsupportedVersion, f[0].pointer, f[0].offset)
	}
	if doc.Groups, err = each(f[1], 0, MaxGroups, readGroup); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for i, g := range doc.Groups {
		if names[g.Name] {
			name, _ := f[1].items[i].fields("name", "users")
			return nil, issue(CodeInvalidSelector, name[0].pointer, name[0].offset)
		}
		names[g.Name] = true
	}
	if doc.Allow, err = each(f[2], 0, MaxRules, doc.readRule); err != nil {
		return nil, err
	}
	if doc.Tests, err = each(f[3], 0, MaxTests, doc.readTest); err != nil {
		return nil, err
	}
	return doc, nil
}

func each[T any](t *tree, low, high int, read func(*tree) (T, error)) ([]T, error) {
	items, err := t.list(low, high)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		v, err := read(item)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// unique refuses a second item with the same text.
func unique(t *tree) error {
	seen := map[string]bool{}
	for _, item := range t.items {
		if seen[item.text] {
			return issue(CodeInvalidSelector, item.pointer, item.offset)
		}
		seen[item.text] = true
	}
	return nil
}

func readGroup(t *tree) (Group, error) {
	f, err := t.fields("name", "users")
	if err != nil {
		return Group{}, err
	}
	name, err := f[0].str()
	if err != nil {
		return Group{}, err
	}
	if !validGroupName(name) {
		return Group{}, issue(CodeInvalidSelector, f[0].pointer, f[0].offset)
	}
	users, err := each(f[1], 1, MaxUsers, func(u *tree) (store.ID, error) {
		s, err := u.str()
		if err != nil {
			return store.ID{}, err
		}
		return readID(s, u)
	})
	if err != nil {
		return Group{}, err
	}
	return Group{Name: name, Users: users}, unique(f[1])
}

func validGroupName(s string) bool {
	if s == "" || len(s) > maxGroupName || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func readID(s string, at *tree) (store.ID, error) {
	id, err := store.ParseID(s)
	if err != nil || id.IsZero() {
		return store.ID{}, issue(CodeInvalidSelector, at.pointer, at.offset)
	}
	return id, nil
}

func readSelector(t *tree) (Selector, error) {
	s, err := t.str()
	if err != nil {
		return Selector{}, err
	}
	invalid := issue(CodeInvalidSelector, t.pointer, t.offset)
	kind, value, _ := strings.Cut(s, ":")
	switch k := Kind(kind); k {
	case KindNode, KindUser, KindTag, KindExit:
		id, err := readID(value, t)
		return Selector{Kind: k, ID: id}, err
	case KindGroup:
		if !validGroupName(value) {
			return Selector{}, invalid
		}
		return Selector{Kind: k, Group: value}, nil
	case KindCIDR:
		p, err := netip.ParsePrefix(value)
		if err != nil || p.String() != value || p != p.Masked() || p.Bits() == 0 || !unicast(p.Addr()) {
			return Selector{}, invalid
		}
		return Selector{Kind: k, Prefix: p}, nil
	case "ip":
		a, err := netip.ParseAddr(value)
		if err != nil || a.String() != value || !unicast(a) {
			return Selector{}, invalid
		}
		return Selector{Kind: KindCIDR, Prefix: netip.PrefixFrom(a, a.BitLen())}, nil
	}
	return Selector{}, invalid
}

func unicast(a netip.Addr) bool {
	return a.Zone() == "" && !a.Is4In6() && !a.IsUnspecified() && !a.IsMulticast()
}

// readSource refuses "exit:", which is a destination only (ADR-216).
func readSource(t *tree) (Selector, error) {
	s, err := readSelector(t)
	if err == nil && s.Kind == KindExit {
		return Selector{}, issue(CodeInvalidSelector, t.pointer, t.offset)
	}
	return s, err
}

// readDestination refuses "user:", which is a source only (ADR-197).
func (d *Document) readDestination(t *tree) (Selector, error) {
	s, err := readSelector(t)
	if err == nil && (s.Kind == KindUser || s.Kind == KindExit && d.Version < ExitVersion) {
		return Selector{}, issue(CodeInvalidSelector, t.pointer, t.offset)
	}
	return s, err
}

func readProtocol(t *tree) (Protocol, error) {
	s, err := t.str()
	if err != nil {
		return "", err
	}
	switch p := Protocol(s); p {
	case TCP, UDP, Echo:
		return p, nil
	}
	return "", issue(CodeInvalidProtocol, t.pointer, t.offset)
}

func (d *Document) readRule(t *tree) (Rule, error) {
	f, err := t.fields("sources", "destinations", "protocol", "destinationPorts")
	if err != nil {
		return Rule{}, err
	}
	var r Rule
	if r.Sources, err = each(f[0], 1, MaxSelectors, readSource); err != nil {
		return Rule{}, err
	}
	if err := unique(f[0]); err != nil {
		return Rule{}, err
	}
	if r.Destinations, err = each(f[1], 1, MaxSelectors, d.readDestination); err != nil {
		return Rule{}, err
	}
	if err := unique(f[1]); err != nil {
		return Rule{}, err
	}
	if r.Protocol, err = readProtocol(f[2]); err != nil {
		return Rule{}, err
	}
	if r.Ports, err = each(f[3], 0, MaxPorts, readPorts); err != nil {
		return Rule{}, err
	}
	// An empty list must never read as "all ports".
	if (r.Protocol == Echo) != (len(r.Ports) == 0) {
		return Rule{}, issue(CodeInvalidPort, f[3].pointer, f[3].offset)
	}
	for i := 1; i < len(r.Ports); i++ {
		if r.Ports[i].From <= r.Ports[i-1].To {
			return Rule{}, issue(CodeInvalidRange, f[3].items[i].pointer, f[3].items[i].offset)
		}
	}
	return r, nil
}

func readPorts(t *tree) (PortRange, error) {
	if t.kind != '{' {
		p, err := readPort(t)
		return PortRange{p, p}, err
	}
	f, err := t.fields("from", "to")
	if err != nil {
		return PortRange{}, err
	}
	from, err := readPort(f[0])
	if err != nil {
		return PortRange{}, err
	}
	to, err := readPort(f[1])
	if err != nil {
		return PortRange{}, err
	}
	if from >= to {
		return PortRange{}, issue(CodeInvalidRange, f[1].pointer, f[1].offset)
	}
	return PortRange{from, to}, nil
}

func readPort(t *tree) (uint16, error) {
	if t.kind != 'n' {
		return 0, issue(CodeWrongType, t.pointer, t.offset)
	}
	// ParseUint refuses signs, fractions and exponents. JSON has no leading zeros.
	p, err := strconv.ParseUint(t.text, 10, 16)
	if err != nil || p == 0 {
		return 0, issue(CodeInvalidPort, t.pointer, t.offset)
	}
	return uint16(p), nil
}

func (d *Document) readTest(t *tree) (Test, error) {
	f, err := t.fields("source", "destination", "protocol", "destinationPort", "expect")
	if err != nil {
		return Test{}, err
	}
	var out Test
	if out.Source, err = readSource(f[0]); err != nil {
		return Test{}, err
	}
	if out.Destination, err = d.readDestination(f[1]); err != nil {
		return Test{}, err
	}
	if out.Protocol, err = readProtocol(f[2]); err != nil {
		return Test{}, err
	}
	if out.Protocol == Echo {
		if f[3].kind != 's' && f[3].kind != 'n' {
			return Test{}, issue(CodeWrongType, f[3].pointer, f[3].offset)
		}
		if f[3].kind != 's' || f[3].text != "none" {
			return Test{}, issue(CodeInvalidPort, f[3].pointer, f[3].offset)
		}
	} else if out.Port, err = readPort(f[3]); err != nil {
		return Test{}, err
	}
	expect, err := f[4].str()
	if err != nil {
		return Test{}, err
	}
	if expect != "allow" && expect != "deny" {
		return Test{}, issue(CodeWrongType, f[4].pointer, f[4].offset)
	}
	out.Allow = expect == "allow"
	return out, nil
}
