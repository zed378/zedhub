// Package candidate maintains the agent-local, volatile candidate inventory
// for P2-01. It performs no network I/O, holds no private keys, and never
// publishes candidates to the controller (P2-03).
package candidate

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// MaxCandidates caps active candidates per node (ADR-127, PG-13, initial value).
	MaxCandidates = 8
	// MaxReflexiveCandidates caps retained reflexive entries so a symmetric NAT
	// cannot evict every local candidate (initial value).
	MaxReflexiveCandidates = 4
	// ReflexiveTTL is the monotonic lifetime of a reflexive observation
	// (P2-01 section 07, Q-P201-9, initial value).
	ReflexiveTTL = 120 * time.Second
	// maxSTUNServerObservations bounds internal per-server tracking to the
	// P2-01 section 07 STUN endpoint limit (initial value, Q-P201-9).
	maxSTUNServerObservations = 8
)

var (
	broadcastV4    = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	prefixCGNAT    = netip.MustParsePrefix("100.64.0.0/10")
	prefixRFC1918A = netip.MustParsePrefix("10.0.0.0/8")
	prefixRFC1918B = netip.MustParsePrefix("172.16.0.0/12")
	prefixRFC1918C = netip.MustParsePrefix("192.168.0.0/16")
	prefixULA      = netip.MustParsePrefix("fc00::/7")
)

// Class identifies how a candidate was obtained. Ordering encodes the fixed
// retention priority of P2-01 section 12: reflexive, relay, local.
type Class uint8

const (
	ClassUnknown Class = iota
	ClassReflexive
	// ClassRelay reserves the relay slot between reflexive and local. It has
	// no producer and holds no address in P2-01.
	ClassRelay
	ClassLocal
)

// String returns the fixed class category name.
func (c Class) String() string {
	switch c {
	case ClassReflexive:
		return "reflexive"
	case ClassRelay:
		return "relay"
	case ClassLocal:
		return "local"
	default:
		return "unknown"
	}
}

// Candidate is one canonical, bounded entry in the local inventory. It stores
// no keys, errors, or interface names (AB-21).
type Candidate struct {
	Class      Class
	AddrPort   netip.AddrPort
	ObservedAt time.Time
	ExpiresAt  time.Time
}

// String redacts candidate addresses and ports (AB-21).
func (c Candidate) String() string {
	return "candidate(class=" + c.Class.String() + ")"
}

// LogValue emits only the candidate class category (AB-21).
func (c Candidate) LogValue() slog.Value {
	return slog.GroupValue(slog.String("class", c.Class.String()))
}

// Snapshot is an immutable view of the active candidate inventory.
type Snapshot struct {
	Version    uint64
	Candidates []Candidate
}

// String redacts all candidate addresses and ports (AB-21).
func (s Snapshot) String() string {
	return fmt.Sprintf("candidates(version=%d,count=%d)", s.Version, len(s.Candidates))
}

// LogValue emits only version and count metadata (AB-21).
func (s Snapshot) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("version", s.Version),
		slog.Int("count", len(s.Candidates)),
	)
}

type reflexiveObs struct {
	addr       netip.AddrPort
	observedAt time.Time
	expiresAt  time.Time
	seq        uint64
}

type entryKey struct {
	class Class
	addr  netip.AddrPort
}

// Inventory stores bounded, canonical, deduplicated candidates in memory and
// expires reflexive entries on monotonic time. All methods are safe for
// concurrent use.
type Inventory struct {
	mu      sync.Mutex
	now     func() time.Time
	ttl     time.Duration
	seq     uint64
	version uint64
	changes chan struct{}
	local   []Candidate
	servers map[netip.AddrPort]reflexiveObs
	mapped  Candidate // router mapping; a zero AddrPort means none
	active  []Candidate
}

// New returns an empty Inventory using now for monotonic timestamps and TTL
// expiry. When now is nil, time.Now is used.
func New(now func() time.Time) *Inventory {
	if now == nil {
		now = time.Now
	}
	return &Inventory{
		now:     now,
		ttl:     ReflexiveTTL,
		changes: make(chan struct{}, 1),
		servers: make(map[netip.AddrPort]reflexiveObs, maxSTUNServerObservations),
	}
}

// Changes returns a capacity-1 coalesced notification channel signaled only
// when the active set of (class, addrPort) tuples changes.
func (inv *Inventory) Changes() <-chan struct{} {
	return inv.changes
}

// String redacts all stored addresses and ports (AB-21).
func (inv *Inventory) String() string {
	inv.mu.Lock()
	v, n := inv.version, len(inv.active)
	inv.mu.Unlock()
	return fmt.Sprintf("candidate-inventory(version=%d,count=%d)", v, n)
}

// LogValue emits only version and count metadata (AB-21).
func (inv *Inventory) LogValue() slog.Value {
	inv.mu.Lock()
	v, n := inv.version, len(inv.active)
	inv.mu.Unlock()
	return slog.GroupValue(
		slog.Uint64("version", v),
		slog.Int("count", n),
	)
}

// ObserveReflexive records a validated STUN observation from server. Invalid or
// excluded addr or server values are refused and return false without altering
// the inventory.
func (inv *Inventory) ObserveReflexive(addr, server netip.AddrPort) bool {
	normAddr, ok := normalizeReflexiveAddrPort(addr)
	if !ok {
		return false
	}
	normServer, ok := normalizeServerAddrPort(server)
	if !ok {
		return false
	}

	inv.mu.Lock()
	defer inv.mu.Unlock()

	now := inv.now()
	inv.seq++

	if _, exists := inv.servers[normServer]; !exists && len(inv.servers) >= maxSTUNServerObservations {
		inv.evictOldestServerLocked()
	}
	inv.servers[normServer] = reflexiveObs{
		addr:       normAddr,
		observedAt: now,
		expiresAt:  now.Add(inv.ttl),
		seq:        inv.seq,
	}
	inv.recomputeLocked(now)
	return true
}

// SetMapped sets the address that the local router forwards to this node until
// expires (ADR-187). It is published like a reflexive one. An unusable address
// clears the entry.
func (inv *Inventory) SetMapped(addr netip.AddrPort, expires time.Time) {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	now := inv.now()
	inv.mapped = Candidate{}
	if norm, ok := normalizeReflexiveAddrPort(addr); ok {
		inv.mapped = Candidate{Class: ClassReflexive, AddrPort: norm, ObservedAt: now, ExpiresAt: expires}
	}
	inv.recomputeLocked(now)
}

// DropReflexive removes everything that belongs to the NAT of a network that the
// host left (ADR-189).
func (inv *Inventory) DropReflexive() {
	inv.mu.Lock()
	defer inv.mu.Unlock()
	clear(inv.servers)
	inv.mapped = Candidate{}
	inv.recomputeLocked(inv.now())
}

// SetLocal replaces the current local candidate addresses using port. A zero
// port clears local candidates. Addresses are canonicalized, deduplicated,
// filtered with section 12 exclusions, and bounded in retention order.
func (inv *Inventory) SetLocal(addrs []netip.Addr, port uint16) {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	now := inv.now()
	if port == 0 {
		inv.local = nil
		inv.recomputeLocked(now)
		return
	}

	// Keep at most MaxCandidates in section 12 priority order without
	// allocating a map proportional to caller input size (AB-04, AB-07).
	next := make([]Candidate, 0, min(len(addrs), MaxCandidates))
	for _, raw := range addrs {
		a, ok := normalizeLocalAddr(raw)
		if !ok {
			continue
		}
		cand := Candidate{
			Class:      ClassLocal,
			AddrPort:   netip.AddrPortFrom(a, port),
			ObservedAt: now,
		}
		next = insertLocalBounded(next, cand)
	}
	inv.local = next
	inv.recomputeLocked(now)
}

// Snapshot expires stale reflexive entries and returns a sorted copy with the
// current version.
func (inv *Inventory) Snapshot() Snapshot {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	inv.recomputeLocked(inv.now())
	var out []Candidate
	if len(inv.active) > 0 {
		out = slices.Clone(inv.active)
	}
	return Snapshot{
		Version:    inv.version,
		Candidates: out,
	}
}

// NextExpiry applies expiry at the current monotonic time and returns the
// earliest expiry of the active reflexive candidates, if any.
func (inv *Inventory) NextExpiry() (time.Time, bool) {
	inv.mu.Lock()
	defer inv.mu.Unlock()

	inv.recomputeLocked(inv.now())
	var earliest time.Time
	var found bool
	for _, c := range inv.active {
		if c.Class != ClassReflexive {
			continue
		}
		if !found || c.ExpiresAt.Before(earliest) {
			earliest = c.ExpiresAt
			found = true
		}
	}
	return earliest, found
}

func (inv *Inventory) evictOldestServerLocked() {
	var oldestSrv netip.AddrPort
	var oldestSeq uint64
	first := true
	for srv, obs := range inv.servers {
		if first || obs.seq < oldestSeq {
			oldestSrv = srv
			oldestSeq = obs.seq
			first = false
		}
	}
	if !first {
		delete(inv.servers, oldestSrv)
	}
}

func (inv *Inventory) recomputeLocked(now time.Time) {
	// Drop expired server observations first.
	for srv, obs := range inv.servers {
		if !now.Before(obs.expiresAt) {
			delete(inv.servers, srv)
		}
	}

	if !now.Before(inv.mapped.ExpiresAt) {
		inv.mapped = Candidate{}
	}
	limit := MaxReflexiveCandidates
	if inv.mapped.AddrPort.IsValid() {
		limit--
	}

	// Deduplicate active reflexive observations by canonical AddrPort, keeping
	// the newest timestamp and insertion sequence per address.
	best := make(map[netip.AddrPort]reflexiveObs, len(inv.servers))
	for _, obs := range inv.servers {
		prev, exists := best[obs.addr]
		if !exists || newerObs(obs, prev) {
			best[obs.addr] = obs
		}
	}

	refl := make([]reflexiveObs, 0, len(best))
	for _, obs := range best {
		if obs.addr != inv.mapped.AddrPort {
			refl = append(refl, obs)
		}
	}
	slices.SortFunc(refl, func(a, b reflexiveObs) int {
		if newerObs(a, b) {
			return -1
		}
		if newerObs(b, a) {
			return 1
		}
		return a.addr.Compare(b.addr)
	})

	if len(refl) > limit {
		refl = refl[:limit]
		kept := make(map[netip.AddrPort]struct{}, len(refl)+1)
		kept[inv.mapped.AddrPort] = struct{}{} // still valid when the mapping ends
		for _, obs := range refl {
			kept[obs.addr] = struct{}{}
		}
		// Drop evicted observations so NextExpiry never wakes for a hidden entry.
		for srv, obs := range inv.servers {
			if _, ok := kept[obs.addr]; !ok {
				delete(inv.servers, srv)
			}
		}
	}

	next := make([]Candidate, 0, min(1+len(refl)+len(inv.local), MaxCandidates))
	if inv.mapped.AddrPort.IsValid() {
		next = append(next, inv.mapped)
	}
	for _, obs := range refl {
		next = append(next, Candidate{
			Class:      ClassReflexive,
			AddrPort:   obs.addr,
			ObservedAt: obs.observedAt,
			ExpiresAt:  obs.expiresAt,
		})
	}
	// Reserved ClassRelay slot sits between ClassReflexive and ClassLocal.
	// P2-01 has no relay producer and emits no relay entries here.
	for _, lc := range inv.local {
		if len(next) >= MaxCandidates {
			break
		}
		next = append(next, lc)
	}

	if !sameCandidateSet(inv.active, next) {
		inv.version++
		select {
		case inv.changes <- struct{}{}:
		default:
		}
	}
	inv.active = next
}

func newerObs(a, b reflexiveObs) bool {
	if a.observedAt.After(b.observedAt) {
		return true
	}
	if a.observedAt.Before(b.observedAt) {
		return false
	}
	return a.seq > b.seq
}

func sameCandidateSet(a, b []Candidate) bool {
	if len(a) != len(b) {
		return false
	}
	var ka, kb [MaxCandidates]entryKey
	n := len(a)
	for i := range n {
		ka[i] = entryKey{class: a[i].Class, addr: a[i].AddrPort}
		kb[i] = entryKey{class: b[i].Class, addr: b[i].AddrPort}
	}
	cmp := func(x, y entryKey) int {
		if x.class != y.class {
			if x.class < y.class {
				return -1
			}
			return 1
		}
		return x.addr.Compare(y.addr)
	}
	slices.SortFunc(ka[:n], cmp)
	slices.SortFunc(kb[:n], cmp)
	return slices.Equal(ka[:n], kb[:n])
}

func insertLocalBounded(dst []Candidate, cand Candidate) []Candidate {
	for i, existing := range dst {
		if existing.AddrPort == cand.AddrPort {
			return dst
		}
		if compareLocalAddr(cand.AddrPort.Addr(), existing.AddrPort.Addr()) < 0 {
			if len(dst) < MaxCandidates {
				dst = append(dst, Candidate{})
			}
			copy(dst[i+1:], dst[i:len(dst)-1])
			dst[i] = cand
			return dst
		}
	}
	if len(dst) < MaxCandidates {
		return append(dst, cand)
	}
	return dst
}

// localPriority returns the P2-01 section 12 local retention tier:
// 0: IPv4 outside 100.64.0.0/10 and RFC 1918
// 1: global IPv6
// 2: IPv6 ULA (fc00::/7)
// 3: RFC 1918 IPv4
// 4: 100.64.0.0/10
func localPriority(a netip.Addr) int {
	if a.Is4() {
		if prefixCGNAT.Contains(a) {
			return 4
		}
		if isRFC1918(a) {
			return 3
		}
		return 0
	}
	if prefixULA.Contains(a) {
		return 2
	}
	return 1
}

func compareLocalAddr(a, b netip.Addr) int {
	pa, pb := localPriority(a), localPriority(b)
	if pa != pb {
		if pa < pb {
			return -1
		}
		return 1
	}
	return a.Compare(b)
}

func isRFC1918(a netip.Addr) bool {
	return prefixRFC1918A.Contains(a) || prefixRFC1918B.Contains(a) || prefixRFC1918C.Contains(a)
}

// normalizeAddr canonicalizes IPv4-mapped IPv6 to IPv4 and refuses invalid or
// zoned addresses (ADR-090).
func normalizeAddr(a netip.Addr) (netip.Addr, bool) {
	if !a.IsValid() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func normalizeLocalAddr(raw netip.Addr) (netip.Addr, bool) {
	a, ok := normalizeAddr(raw)
	if !ok {
		return netip.Addr{}, false
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a == broadcastV4 {
		return netip.Addr{}, false
	}
	return a, true
}

func normalizeReflexiveAddrPort(ap netip.AddrPort) (netip.AddrPort, bool) {
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	a, ok := normalizeLocalAddr(ap.Addr())
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, ap.Port()), true
}

func normalizeServerAddrPort(ap netip.AddrPort) (netip.AddrPort, bool) {
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	a, ok := normalizeAddr(ap.Addr())
	if !ok || a.IsUnspecified() || a.IsMulticast() || a == broadcastV4 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a, ap.Port()), true
}
