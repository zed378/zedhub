package filter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/subnet"
)

// Diagnostics holds bounded packet/byte counters parsed from nft -j readback (DET-03).
type Diagnostics struct {
	ChainDrops   map[string]uint64
	ChainAccepts map[string]uint64
}

// TableSnapshot represents the verified kernel nftables state for one table.
type TableSnapshot struct {
	TableName   string
	GateOpen    []string
	GateTimeout time.Duration
	Self4       []netip.Addr
	Self6       []netip.Addr
	Peer4       []netip.Addr
	Peer6       []netip.Addr
	GrantIn4    []admission.AddressPair4
	GrantIn6    []admission.AddressPair6
	GrantOut4   []admission.AddressPair4
	GrantOut6   []admission.AddressPair6
	Live4Count  int
	Live6Count  int
	// Services holds the TCP and UDP permissions by set name (ADR-204).
	Services map[string][]admission.ServicePermission
	// Routes holds the permissions through subnet routers by set name (ADR-214).
	Routes map[string][]admission.RoutePermission
	// Exits and ExitDeny hold the exit traffic by set name (ADR-216).
	Exits    map[string][]admission.ExitPermission
	ExitDeny map[string][]netip.Prefix
	// FlowCount counts the entries of all flow sets.
	FlowCount   int
	Diagnostics Diagnostics
}

type nftJSONRoot struct {
	NFTables []nftJSONEntry `json:"nftables"`
}

type nftJSONEntry struct {
	Table *nftJSONTable `json:"table,omitempty"`
	Chain *nftJSONChain `json:"chain,omitempty"`
	Set   *nftJSONSet   `json:"set,omitempty"`
	Rule  *nftJSONRule  `json:"rule,omitempty"`
}

type nftJSONTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
}

type nftJSONChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Prio   *int   `json:"prio"`
	Policy string `json:"policy"`
}

type nftJSONSet struct {
	Family     string            `json:"family"`
	Table      string            `json:"table"`
	Name       string            `json:"name"`
	Flags      []string          `json:"flags"`
	Timeout    *int              `json:"timeout"`
	GCInterval *int              `json:"gc-interval"`
	Size       *int              `json:"size"`
	Elem       []json.RawMessage `json:"elem"`
}

type nftJSONRule struct {
	Family string            `json:"family"`
	Table  string            `json:"table"`
	Chain  string            `json:"chain"`
	Expr   []json.RawMessage `json:"expr"`
}

type expectedBaseChain struct {
	hook string
	prio int
}

var expectedBaseChains = map[string]expectedBaseChain{
	"pre_frag":   {hook: "prerouting", prio: -450},
	"out_frag":   {hook: "output", prio: -450},
	"in_filter":  {hook: "input", prio: -10},
	"fwd_filter": {hook: "forward", prio: -10},
	"out_filter": {hook: "output", prio: -10},
}

var expectedRegularChains = []string{"gate", "echo_in", "echo_out", "tcp_in", "tcp_track", "tcp_out", "udp_in", "udp_track", "udp_out",
	"route_open", "route_reply", "route_serve", "route_answer", "route_out", "route_in", "fwd_serve", "fwd_answer", "fwd_in", "fwd_out"}

var expectedSets = map[string]int{
	"gate_open":  1,
	"self4":      1,
	"self6":      1,
	"peer4":      49,
	"peer6":      49,
	"grant_in4":  49,
	"grant_in6":  49,
	"grant_out4": 49,
	"grant_out6": 49,
	"live4":      LiveSetMaxEntriesPerFamily,
	"live6":      LiveSetMaxEntriesPerFamily,
	"tcp_in4":    MaxServicePermissions,
	"tcp_in6":    MaxServicePermissions,
	"tcp_out4":   MaxServicePermissions,
	"tcp_out6":   MaxServicePermissions,
	"udp_in4":    MaxServicePermissions,
	"udp_in6":    MaxServicePermissions,
	"udp_out4":   MaxServicePermissions,
	"udp_out6":   MaxServicePermissions,
	"route_in4":  subnet.MaxSegments,
	"route_in6":  subnet.MaxSegments,
	"route_out4": subnet.MaxSegments,
	"route_out6": subnet.MaxSegments,
	"exit_in4":   admission.MaxExitPermissions,
	"exit_in6":   admission.MaxExitPermissions,
	"exit_out4":  admission.MaxExitPermissions,
	"exit_out6":  admission.MaxExitPermissions,
	"exit_deny4": admission.MaxExitDeny,
	"exit_deny6": admission.MaxExitDeny,
	"tcp_flow4":  FlowSetMaxEntries,
	"tcp_flow6":  FlowSetMaxEntries,
	"tcp_fin4":   FlowSetMaxEntries,
	"tcp_fin6":   FlowSetMaxEntries,
	"udp_flow4":  FlowSetMaxEntries,
	"udp_flow6":  FlowSetMaxEntries,
}

func isFlowSet(name string) bool { return slices.Contains(flowSetNames, name) }

func isServiceSet(name string) bool {
	return slices.ContainsFunc(serviceSets(admission.FilterPolicy{}), func(s serviceSet) bool { return s.name == name })
}

// staticSetNames are the sets that hold the policy and the gate.
func staticSetNames() []string {
	names := []string{"gate_open", "self4", "self6", "peer4", "peer6", "grant_in4", "grant_in6", "grant_out4", "grant_out6"}
	for _, s := range serviceSets(admission.FilterPolicy{}) {
		names = append(names, s.name)
	}
	for _, s := range routeSets(admission.FilterPolicy{}) {
		names = append(names, s.name)
	}
	return append(names, exitSetNames()...)
}

// stateSetNames are the sets that packets of this node fill.
func stateSetNames() []string { return append([]string{"live4", "live6"}, flowSetNames...) }

// ParseAndVerifyTableJSON parses bounded `nft -j list table inet <table>` output
// and verifies the complete ADR-055/056 schema and ordered rule expressions
// for the trusted table/interface. Counter values and handles are observational.
func ParseAndVerifyTableJSON(raw []byte, expectedTable, expectedInterface string) (*TableSnapshot, error) {
	if err := ValidateTableName(expectedTable); err != nil {
		return nil, err
	}
	if err := ValidateInterfaceName(expectedInterface); err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > MaxNFTReadbackBytes {
		return nil, fmt.Errorf("%w: nft json size %d out of bounds", ErrReadbackMismatch, len(raw))
	}

	if err := verifyCanonical(raw, expectedTable, expectedInterface); err != nil {
		return nil, err
	}

	var root nftJSONRoot
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("%w: invalid nft json: %w", ErrReadbackMismatch, err)
	}
	if len(root.NFTables) > 4096 {
		return nil, fmt.Errorf("%w: too many nft json entries", ErrReadbackMismatch)
	}

	foundTable := false
	seenChains := make(map[string]nftJSONChain, 8)
	seenSets := make(map[string]nftJSONSet, 11)
	diag := Diagnostics{
		ChainDrops:   make(map[string]uint64),
		ChainAccepts: make(map[string]uint64),
	}

	for _, entry := range root.NFTables {
		if entry.Table != nil {
			if entry.Table.Family == "inet" && entry.Table.Name == expectedTable {
				foundTable = true
			}
		}
		if entry.Chain != nil && entry.Chain.Family == "inet" && entry.Chain.Table == expectedTable {
			seenChains[entry.Chain.Name] = *entry.Chain
		}
		if entry.Set != nil && entry.Set.Family == "inet" && entry.Set.Table == expectedTable {
			seenSets[entry.Set.Name] = *entry.Set
		}
		if entry.Rule != nil && entry.Rule.Family == "inet" && entry.Rule.Table == expectedTable {
			recordRuleCounters(&diag, entry.Rule)
		}
	}

	if !foundTable {
		return nil, fmt.Errorf("%w: table inet %s missing", ErrReadbackMismatch, expectedTable)
	}

	for name, spec := range expectedBaseChains {
		ch, ok := seenChains[name]
		if !ok {
			return nil, fmt.Errorf("%w: missing chain %s", ErrReadbackMismatch, name)
		}
		if ch.Type != "filter" || ch.Hook != spec.hook || ch.Prio == nil || *ch.Prio != spec.prio || ch.Policy != "accept" {
			return nil, fmt.Errorf("%w: chain %s hook/priority/policy mismatch", ErrReadbackMismatch, name)
		}
	}
	for _, name := range expectedRegularChains {
		ch, ok := seenChains[name]
		if !ok {
			return nil, fmt.Errorf("%w: missing regular chain %s", ErrReadbackMismatch, name)
		}
		if ch.Hook != "" || ch.Type != "" {
			return nil, fmt.Errorf("%w: regular chain %s must not have a hook", ErrReadbackMismatch, name)
		}
	}

	for name, maxSize := range expectedSets {
		s, ok := seenSets[name]
		if !ok {
			return nil, fmt.Errorf("%w: missing set %s", ErrReadbackMismatch, name)
		}
		if s.Size == nil || *s.Size != maxSize {
			return nil, fmt.Errorf("%w: set %s size mismatch", ErrReadbackMismatch, name)
		}
		if len(s.Elem) > maxSize {
			return nil, fmt.Errorf("%w: set %s element count exceeds %d", ErrReadbackMismatch, name, maxSize)
		}
		if name == "gate_open" && !slices.Contains(s.Flags, "timeout") {
			return nil, fmt.Errorf("%w: gate_open missing timeout flag", ErrReadbackMismatch)
		}
		if name == "live4" || name == "live6" {
			if !slices.Contains(s.Flags, "dynamic") || !slices.Contains(s.Flags, "timeout") {
				return nil, fmt.Errorf("%w: %s missing dynamic/timeout flags", ErrReadbackMismatch, name)
			}
			if s.Timeout == nil || *s.Timeout != LiveSetTimeoutSeconds || s.GCInterval == nil || *s.GCInterval != LiveSetGCIntervalSeconds {
				return nil, fmt.Errorf("%w: %s timeout/gc-interval mismatch", ErrReadbackMismatch, name)
			}
		}
	}

	snap := &TableSnapshot{TableName: expectedTable, Diagnostics: diag}
	if err := snap.fill(seenSets); err != nil {
		return nil, err
	}
	return snap, nil
}

// parseAndVerifyStructureJSON verifies a listing made without set elements.
// Elements in it are refused, because nobody would compare them.
func parseAndVerifyStructureJSON(raw []byte, table, ifname string) (*TableSnapshot, error) {
	snap, err := ParseAndVerifyTableJSON(raw, table, ifname)
	if err != nil {
		return nil, err
	}
	var root nftJSONRoot
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, ErrReadbackMismatch
	}
	for _, entry := range root.NFTables {
		if entry.Set != nil && len(entry.Set.Elem) != 0 {
			return nil, fmt.Errorf("%w: elements in a structure listing", ErrReadbackMismatch)
		}
	}
	return snap, nil
}

// parseAndVerifySetJSON verifies the listing of one set.
func parseAndVerifySetJSON(raw []byte, table, ifname, name string) (nftJSONSet, error) {
	if len(raw) == 0 || len(raw) > MaxNFTReadbackBytes {
		return nftJSONSet{}, fmt.Errorf("%w: nft json size %d out of bounds", ErrReadbackMismatch, len(raw))
	}
	if err := verifyCanonicalSet(raw, table, ifname, name); err != nil {
		return nftJSONSet{}, err
	}
	var root nftJSONRoot
	if err := json.Unmarshal(raw, &root); err != nil || len(root.NFTables) != 2 || root.NFTables[1].Set == nil {
		return nftJSONSet{}, ErrReadbackMismatch
	}
	return *root.NFTables[1].Set, nil
}

// fill takes over the elements of verified sets. An absent set counts as empty.
func (snap *TableSnapshot) fill(seenSets map[string]nftJSONSet) error {
	snap.Live4Count = len(seenSets["live4"].Elem)
	snap.Live6Count = len(seenSets["live6"].Elem)
	snap.FlowCount = 0
	for _, name := range flowSetNames {
		snap.FlowCount += len(seenSets[name].Elem)
	}

	var err error
	if snap.GateOpen, err = parseStringSetElems(seenSets["gate_open"].Elem); err != nil {
		return err
	}
	snap.GateTimeout = 0
	if len(snap.GateOpen) == 1 {
		var element struct {
			Elem struct {
				Timeout int `json:"timeout"`
			} `json:"elem"`
		}
		if err := json.Unmarshal(seenSets["gate_open"].Elem[0], &element); err != nil {
			return ErrReadbackMismatch
		}
		snap.GateTimeout = time.Duration(element.Elem.Timeout) * time.Second
	}
	if snap.Self4, err = parseAddrSetElems(seenSets["self4"].Elem, true); err != nil {
		return err
	}
	if snap.Self6, err = parseAddrSetElems(seenSets["self6"].Elem, false); err != nil {
		return err
	}
	if snap.Peer4, err = parseAddrSetElems(seenSets["peer4"].Elem, true); err != nil {
		return err
	}
	if snap.Peer6, err = parseAddrSetElems(seenSets["peer6"].Elem, false); err != nil {
		return err
	}
	if snap.GrantIn4, err = parsePair4SetElems(seenSets["grant_in4"].Elem); err != nil {
		return err
	}
	if snap.GrantIn6, err = parsePair6SetElems(seenSets["grant_in6"].Elem); err != nil {
		return err
	}
	if snap.GrantOut4, err = parsePair4SetElems(seenSets["grant_out4"].Elem); err != nil {
		return err
	}
	if snap.GrantOut6, err = parsePair6SetElems(seenSets["grant_out6"].Elem); err != nil {
		return err
	}
	snap.Services = make(map[string][]admission.ServicePermission)
	for _, set := range serviceSets(admission.FilterPolicy{}) {
		elems, err := decodeElements(seenSets[set.name].Elem)
		if err != nil {
			return err
		}
		if snap.Services[set.name], err = decodeServiceElements(set.name, elems); err != nil {
			return err
		}
	}
	snap.Routes = make(map[string][]admission.RoutePermission)
	for _, set := range routeSets(admission.FilterPolicy{}) {
		elems, err := decodeElements(seenSets[set.name].Elem)
		if err != nil {
			return err
		}
		if snap.Routes[set.name], err = decodeRouteElements(set.name, elems); err != nil {
			return err
		}
	}
	return snap.fillExits(seenSets)
}

// VerifyStaticSets checks that the kernel static sets equal expectedPolicy and
// that gate_open matches the expected state (empty when gateOpenIF == "").
func VerifyStaticSets(snap *TableSnapshot, policy admission.FilterPolicy, gateOpenIF string) error {
	if snap == nil {
		return ErrReadbackMismatch
	}
	if gateOpenIF == "" {
		if len(snap.GateOpen) != 0 {
			return fmt.Errorf("%w: gate_open expected empty, got %d elements", ErrReadbackMismatch, len(snap.GateOpen))
		}
	} else {
		if len(snap.GateOpen) != 1 || snap.GateOpen[0] != gateOpenIF {
			return fmt.Errorf("%w: gate_open mismatch", ErrReadbackMismatch)
		}
	}
	if !equalAddrs(snap.Self4, policy.Self4) ||
		!equalAddrs(snap.Self6, policy.Self6) ||
		!equalAddrs(snap.Peer4, policy.Peer4) ||
		!equalAddrs(snap.Peer6, policy.Peer6) ||
		!equalPair4(snap.GrantIn4, policy.GrantIn4) ||
		!equalPair6(snap.GrantIn6, policy.GrantIn6) ||
		!equalPair4(snap.GrantOut4, policy.GrantOut4) ||
		!equalPair6(snap.GrantOut6, policy.GrantOut6) {
		return fmt.Errorf("%w: static filter sets diverge from policy", ErrReadbackMismatch)
	}
	for _, set := range serviceSets(policy) {
		want := slices.Clone(set.entries)
		slices.SortFunc(want, compareService)
		if !slices.Equal(snap.Services[set.name], want) {
			return fmt.Errorf("%w: static filter sets diverge from policy", ErrReadbackMismatch)
		}
	}
	for _, set := range routeSets(policy) {
		want := slices.Clone(set.entries)
		slices.SortFunc(want, admission.CompareRoutes)
		if !slices.Equal(snap.Routes[set.name], want) {
			return fmt.Errorf("%w: static filter sets diverge from policy", ErrReadbackMismatch)
		}
	}
	if !snap.exitsEqual(policy) {
		return fmt.Errorf("%w: static filter sets diverge from policy", ErrReadbackMismatch)
	}
	return nil
}

func recordRuleCounters(diag *Diagnostics, rule *nftJSONRule) {
	var packets uint64
	hasCounter := false
	isDrop := false
	isAccept := false
	for _, rawExpr := range rule.Expr {
		var m map[string]json.RawMessage
		if json.Unmarshal(rawExpr, &m) != nil {
			continue
		}
		if cRaw, ok := m["counter"]; ok {
			var c struct {
				Packets uint64 `json:"packets"`
			}
			if json.Unmarshal(cRaw, &c) == nil {
				packets = c.Packets
				hasCounter = true
			}
		}
		if _, ok := m["drop"]; ok {
			isDrop = true
		}
		if _, ok := m["accept"]; ok {
			isAccept = true
		}
	}
	if !hasCounter {
		return
	}
	if isDrop {
		diag.ChainDrops[rule.Chain] += packets
	} else if isAccept {
		diag.ChainAccepts[rule.Chain] += packets
	}
}

func unwrapElemVal(raw json.RawMessage) json.RawMessage {
	var wrapper struct {
		Elem *struct {
			Val json.RawMessage `json:"val"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &wrapper) == nil && wrapper.Elem != nil && len(wrapper.Elem.Val) > 0 {
		return wrapper.Elem.Val
	}
	return raw
}

func parseStringSetElems(elems []json.RawMessage) ([]string, error) {
	out := make([]string, 0, len(elems))
	for _, raw := range elems {
		val := unwrapElemVal(raw)
		var s string
		if err := json.Unmarshal(val, &s); err != nil {
			return nil, fmt.Errorf("%w: invalid string element", ErrReadbackMismatch)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out, nil
}

func parseAddrSetElems(elems []json.RawMessage, wantV4 bool) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(elems))
	for _, raw := range elems {
		val := unwrapElemVal(raw)
		var s string
		if err := json.Unmarshal(val, &s); err != nil {
			return nil, fmt.Errorf("%w: invalid address element", ErrReadbackMismatch)
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !validFilterAddr(addr, wantV4) {
			return nil, fmt.Errorf("%w: invalid address", ErrReadbackMismatch)
		}
		out = append(out, addr)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out, nil
}

func parsePairStrings(raw json.RawMessage) (string, string, error) {
	val := unwrapElemVal(raw)
	var c struct {
		Concat []string `json:"concat"`
	}
	if err := json.Unmarshal(val, &c); err != nil || len(c.Concat) != 2 {
		return "", "", fmt.Errorf("%w: invalid concat pair element", ErrReadbackMismatch)
	}
	return c.Concat[0], c.Concat[1], nil
}

func parsePair4SetElems(elems []json.RawMessage) ([]admission.AddressPair4, error) {
	out := make([]admission.AddressPair4, 0, len(elems))
	for _, raw := range elems {
		s1, s2, err := parsePairStrings(raw)
		if err != nil {
			return nil, err
		}
		a1, err1 := netip.ParseAddr(s1)
		a2, err2 := netip.ParseAddr(s2)
		if err1 != nil || err2 != nil || !validFilterAddr(a1, true) || !validFilterAddr(a2, true) || a1 == a2 {
			return nil, fmt.Errorf("%w: invalid ipv4 pair", ErrReadbackMismatch)
		}
		out = append(out, admission.AddressPair4{Src: a1, Dst: a2})
	}
	slices.SortFunc(out, func(a, b admission.AddressPair4) int {
		if c := a.Src.Compare(b.Src); c != 0 {
			return c
		}
		return a.Dst.Compare(b.Dst)
	})
	return out, nil
}

func parsePair6SetElems(elems []json.RawMessage) ([]admission.AddressPair6, error) {
	out := make([]admission.AddressPair6, 0, len(elems))
	for _, raw := range elems {
		s1, s2, err := parsePairStrings(raw)
		if err != nil {
			return nil, err
		}
		a1, err1 := netip.ParseAddr(s1)
		a2, err2 := netip.ParseAddr(s2)
		if err1 != nil || err2 != nil || !validFilterAddr(a1, false) || !validFilterAddr(a2, false) || a1 == a2 {
			return nil, fmt.Errorf("%w: invalid ipv6 pair", ErrReadbackMismatch)
		}
		out = append(out, admission.AddressPair6{Src: a1, Dst: a2})
	}
	slices.SortFunc(out, func(a, b admission.AddressPair6) int {
		if c := a.Src.Compare(b.Src); c != 0 {
			return c
		}
		return a.Dst.Compare(b.Dst)
	})
	return out, nil
}

func equalAddrs(a, b []netip.Addr) bool {
	return slices.Equal(canonicalSortedAddrs(a), canonicalSortedAddrs(b))
}

func canonicalSortedAddrs(in []netip.Addr) []netip.Addr {
	out := slices.Clone(in)
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

func equalPair4(a, b []admission.AddressPair4) bool {
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	cmp4 := func(x, y admission.AddressPair4) int {
		if c := x.Src.Compare(y.Src); c != 0 {
			return c
		}
		return x.Dst.Compare(y.Dst)
	}
	slices.SortFunc(sa, cmp4)
	slices.SortFunc(sb, cmp4)
	return slices.Equal(sa, sb)
}

func equalPair6(a, b []admission.AddressPair6) bool {
	sa := slices.Clone(a)
	sb := slices.Clone(b)
	cmp6 := func(x, y admission.AddressPair6) int {
		if c := x.Src.Compare(y.Src); c != 0 {
			return c
		}
		return x.Dst.Compare(y.Dst)
	}
	slices.SortFunc(sa, cmp6)
	slices.SortFunc(sb, cmp6)
	return slices.Equal(sa, sb)
}

// Manager is the packet-filter contract driven by the P1-09 deny barrier.
type Manager interface {
	EnsureClosedTable(ctx context.Context, allowExistingOwned bool) error
	CloseGate(ctx context.Context) error
	FlushLiveSets(ctx context.Context) error
	ReplaceSets(ctx context.Context, policy admission.FilterPolicy) error
	VerifyStaticSets(ctx context.Context, policy admission.FilterPolicy, gateOpenIF string) (*TableSnapshot, error)
	OpenGate(ctx context.Context, ttl time.Duration) error
	DeleteTable(ctx context.Context) error
}

// IsSupported reports whether the host OS supports the nftables filter backend.
func IsSupported() bool {
	return isLinuxPlatform
}
