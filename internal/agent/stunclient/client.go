// Package stunclient implements the agent's single-goroutine STUN Binding
// discovery loop, deterministic retry/backoff schedule, and two-server NAT
// mapping observation (P2-01 sections 05, 07, 11, 12, 13, 19).
//
// STUN responses are unauthenticated hints only. This package holds no keys,
// performs no DNS resolution, and never modifies WireGuard peer endpoints
// (ADR-039, FR-12, FR-16).
package stunclient

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/stun"
)

const (
	// MaxServers caps distinct numeric STUN targets queried per cycle
	// (P2-01 section 07, initial value, Q-P201-9).
	MaxServers = 8
	// MaxPending caps concurrent in-flight STUN transactions
	// (P2-01 section 07, initial value, Q-P201-9).
	MaxPending = 16
	// RefreshInterval is the cadence after a cycle with at least one answer or
	// an empty server source (P2-01 section 07, initial value, Q-P201-9).
	RefreshInterval = 30 * time.Second
	// MinTriggerInterval rate-limits early cycles started via Trigger.
	MinTriggerInterval = time.Second
)

// Retry delays after attempts 1..4 (cumulative 3.75 s timeout, initial value,
// Q-P201-9). The same bytes and transaction ID are reused per RFC 8489 §6.2.1.
var retryWaits = [...]time.Duration{
	250 * time.Millisecond,
	500 * time.Millisecond,
	1000 * time.Millisecond,
	2000 * time.Millisecond,
}

// Backoff delays after consecutive cycles with no valid answer (initial value,
// Q-P201-9).
var backoffSchedule = [...]time.Duration{
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	40 * time.Second,
	60 * time.Second,
}

// ErrNilTransport is returned when New is called without a Transport.
var ErrNilTransport = errors.New("stunclient: transport is required")

// Packet is a single STUN datagram delivered by the shared socket bind.
type Packet struct {
	From netip.AddrPort
	Data []byte
}

// Transport sends and receives STUN packets over the WireGuard UDP socket.
type Transport interface {
	SendSTUN(dst netip.AddrPort, packet []byte) error
	STUNPackets() <-chan Packet
}

// Source supplies numeric STUN server endpoints (at most MaxServers).
type Source interface {
	STUNServers() []netip.AddrPort
}

// Observer receives every accepted reflexive answer. Implementations must not
// block or call Run.
type Observer interface {
	ObserveReflexive(addr netip.AddrPort, server netip.AddrPort)
}

// Clock provides monotonic time and timers so tests can drive schedules
// deterministically without sleeps or wall-clock drift (P2-01 section 12).
type Clock interface {
	Now() time.Time
	NewTimer(d time.Duration) Timer
}

// Timer is the narrow timer contract used by the event loop.
type Timer interface {
	C() <-chan time.Time
	Reset(d time.Duration) bool
	Stop() bool
}

// Mapping is the two-server mapping observation for one address family
// (P2-01 section 12). It describes only the observed pair and never proves
// inbound filtering behavior.
type Mapping string

// Mapping observations reported by Snapshot.
const (
	MappingIndeterminate       Mapping = "indeterminate"
	MappingEndpointIndependent Mapping = "endpoint-independent"
	MappingPortDependent       Mapping = "port-dependent"
	MappingAddressDependent    Mapping = "address-dependent"
)

// CycleCounts summarizes the outcome of a completed cycle without raw errors,
// addresses, or transaction IDs (AB-21).
type CycleCounts struct {
	Servers    int
	Answered   int
	TimedOut   int
	SendErrors int
	Deferred   int
	Rejected   int
}

// Snapshot is an immutable view of the client's last completed cycle and
// cumulative rejection counter. It contains no raw error text (AB-21).
type Snapshot struct {
	IPv4          Mapping
	IPv6          Mapping
	LastCycle     CycleCounts
	Cycles        uint64
	TotalRejected uint64
	// LastRTTs holds the measured round-trip time per server address from the
	// last completed cycle, or no entry when a server did not answer, failed its
	// initial send, or required retransmission (Karn's rule, P2-06 U2).
	// Derived from the monotonic clock readings returned by Clock.Now.
	LastRTTs map[netip.AddrPort]time.Duration
	// LastAnswers holds the mapped address observed by each server that answered
	// in the last completed cycle, including answers to retransmissions.
	LastAnswers map[netip.AddrPort]netip.AddrPort
}

// Option configures a Client.
type Option func(*Client)

// WithClock overrides the clock and timer source.
func WithClock(clock Clock) Option {
	return func(c *Client) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithObserver registers an observer called for every accepted answer.
func WithObserver(obs Observer) Option {
	return func(c *Client) {
		c.observer = obs
	}
}

// WithAllowLoopbackMappedForTest permits loopback XOR-MAPPED-ADDRESS values.
// Production callers must not enable this option (P2-01 section 13).
func WithAllowLoopbackMappedForTest() Option {
	return func(c *Client) {
		c.allowLoopbackMapped = true
	}
}

// WithOnRound registers a callback invoked once after each completed STUN
// round with a copy of Snapshot.LastRTTs (empty non-nil map when no server
// produced a valid RTT). The callback must not block or call Run; it is never
// called under a lock or after Run returns.
func WithOnRound(fn func(map[netip.AddrPort]time.Duration)) Option {
	return func(c *Client) {
		c.onRound = fn
	}
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) Timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realTimer) Stop() bool                 { return r.t.Stop() }

type pendingTx struct {
	server      netip.AddrPort
	id          stun.TransactionID
	packet      []byte
	attempts    int
	nextAt      time.Time
	sentAt      time.Time
	rttEligible bool
}

type cycleState struct {
	servers []netip.AddrPort
	answers map[netip.AddrPort]netip.AddrPort
	rtts    map[netip.AddrPort]time.Duration
	counts  CycleCounts
}

// Client runs bounded STUN discovery on a single event-loop goroutine.
// Snapshot and Trigger are safe for concurrent use; Run must be called by at
// most one owner goroutine at a time.
type Client struct {
	transport           Transport
	source              Source
	observer            Observer
	onRound             func(map[netip.AddrPort]time.Duration)
	clock               Clock
	allowLoopbackMapped bool

	triggerCh chan struct{}

	// Event-loop owned state (touched only inside Run).
	pending         []*pendingTx
	cycle           *cycleState
	hasStartedCycle bool
	lastCycleStart  time.Time
	nextCycleAt     time.Time
	failStreak      int
	triggerPending  bool

	mu       sync.RWMutex
	snapshot Snapshot
}

// New constructs a STUN discovery client. A nil source is treated as empty
// (Q-P201-1); a nil transport is refused.
func New(transport Transport, source Source, opts ...Option) (*Client, error) {
	if transport == nil {
		return nil, ErrNilTransport
	}
	c := &Client{
		transport: transport,
		source:    source,
		clock:     realClock{},
		triggerCh: make(chan struct{}, 1),
		snapshot: Snapshot{
			IPv4: MappingIndeterminate,
			IPv6: MappingIndeterminate,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// Trigger requests an early discovery cycle. It never blocks and coalesces
// bursts so at most one cycle starts per MinTriggerInterval.
func (c *Client) Trigger() {
	select {
	case c.triggerCh <- struct{}{}:
	default:
	}
}

// Snapshot returns the last completed cycle's mapping observations, counts,
// and total rejected packet count.
func (c *Client) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	snap := c.snapshot
	snap.LastRTTs = maps.Clone(c.snapshot.LastRTTs)
	snap.LastAnswers = maps.Clone(c.snapshot.LastAnswers)
	return snap
}

// Run executes the discovery event loop until ctx is cancelled. It spawns no
// goroutines and returns ctx.Err() on cancellation.
func (c *Client) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var timer Timer
	defer func() {
		stopTimer(timer)
		c.pending = nil
		c.cycle = nil
	}()

	packets := c.transport.STUNPackets()
	c.startCycle(c.clock.Now())

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		now := c.clock.Now()
		wait := c.nextWake(now).Sub(now)
		if wait < 0 {
			wait = 0
		}
		if timer == nil {
			timer = c.clock.NewTimer(wait)
		} else {
			stopTimer(timer)
			timer.Reset(wait)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()

		case pkt, ok := <-packets:
			if !ok {
				// Avoid busy-spinning if the transport closes its receive channel
				// before the owner cancels ctx.
				packets = nil
				continue
			}
			c.handlePacket(c.clock.Now(), pkt)

		case <-c.triggerCh:
			now = c.clock.Now()
			if c.canTrigger(now) {
				c.triggerPending = false
				c.restartCycle(now)
			} else {
				c.triggerPending = true
			}

		case <-timer.C():
			now = c.clock.Now()
			if c.triggerPending && c.canTrigger(now) {
				c.triggerPending = false
				c.restartCycle(now)
				continue
			}
			c.handleTimer(now)
		}
	}
}

func (c *Client) canTrigger(now time.Time) bool {
	return !c.hasStartedCycle || now.Sub(c.lastCycleStart) >= MinTriggerInterval
}

func (c *Client) nextWake(now time.Time) time.Time {
	var wake time.Time
	if len(c.pending) > 0 {
		wake = c.pending[0].nextAt
		for _, tx := range c.pending[1:] {
			if tx.nextAt.Before(wake) {
				wake = tx.nextAt
			}
		}
	} else {
		wake = c.nextCycleAt
	}
	if c.triggerPending {
		due := c.lastCycleStart.Add(MinTriggerInterval)
		if due.Before(wake) {
			wake = due
		}
	}
	if wake.Before(now) {
		return now
	}
	return wake
}

func (c *Client) restartCycle(now time.Time) {
	if c.cycle != nil {
		// Unanswered transactions from the interrupted cycle count as timed out
		// so pending stays strictly bounded and no old transaction ID lingers.
		c.cycle.counts.TimedOut += len(c.pending)
		c.pending = nil
		c.finishCycle(now)
	}
	c.startCycle(now)
}

func (c *Client) startCycle(now time.Time) {
	c.hasStartedCycle = true
	c.lastCycleStart = now
	c.pending = nil

	var raw []netip.AddrPort
	if c.source != nil {
		raw = c.source.STUNServers()
	}
	servers := validateServers(raw)
	if len(servers) == 0 {
		// Empty source is not a failure: send nothing and poll again on the
		// normal refresh cadence (Q-P201-1).
		c.cycle = nil
		c.failStreak = 0
		c.nextCycleAt = now.Add(RefreshInterval)
		c.storeSnapshot(MappingIndeterminate, MappingIndeterminate, CycleCounts{}, nil, nil)
		return
	}

	cs := &cycleState{
		servers: servers,
		answers: make(map[netip.AddrPort]netip.AddrPort, len(servers)),
		rtts:    make(map[netip.AddrPort]time.Duration, len(servers)),
		counts:  CycleCounts{Servers: len(servers)},
	}
	c.cycle = cs

	for _, srv := range servers {
		if len(c.pending) >= MaxPending {
			cs.counts.Deferred++
			continue
		}
		id, err := stun.NewTransactionID()
		if err != nil {
			// Refuse to fall back to a predictable transaction ID.
			cs.counts.SendErrors++
			continue
		}
		// Bare Binding request without FINGERPRINT keeps responses minimal (Q-P201-2).
		pkt := stun.AppendRequest(make([]byte, 0, stun.HeaderBytes), id, false)
		tx := &pendingTx{
			server:   srv,
			id:       id,
			packet:   pkt,
			attempts: 1,
			nextAt:   now.Add(retryWaits[0]),
		}
		sentAt := c.clock.Now()
		sendErr := c.transport.SendSTUN(srv, bytes.Clone(tx.packet))
		if sendErr != nil {
			// A send error counts as a lost attempt; retry stays on schedule.
			cs.counts.SendErrors++
		}
		tx.sentAt = sentAt
		// Karn's rule (P2-06 U2): only an unretried, cleanly sent attempt has an
		// unambiguous transmission timestamp.
		tx.rttEligible = sendErr == nil
		c.pending = append(c.pending, tx)
	}

	if len(c.pending) == 0 {
		c.finishCycle(now)
	}
}

func (c *Client) handleTimer(now time.Time) {
	if len(c.pending) == 0 {
		if !now.Before(c.nextCycleAt) {
			c.startCycle(now)
		}
		return
	}

	kept := c.pending[:0]
	for _, tx := range c.pending {
		if tx.nextAt.After(now) {
			kept = append(kept, tx)
			continue
		}
		if tx.attempts < len(retryWaits) {
			if c.transport.SendSTUN(tx.server, bytes.Clone(tx.packet)) != nil {
				c.cycle.counts.SendErrors++
			}
			// Retries reuse the same transaction ID per RFC 8489 §6.2.1, so Karn's
			// rule forbids taking an RTT once retransmitted (P2-06 U2).
			tx.rttEligible = false
			tx.nextAt = now.Add(retryWaits[tx.attempts])
			tx.attempts++
			kept = append(kept, tx)
			continue
		}
		c.cycle.counts.TimedOut++
	}
	clear(c.pending[len(kept):])
	c.pending = kept

	if len(c.pending) == 0 {
		c.finishCycle(now)
	}
}

func (c *Client) handlePacket(now time.Time, pkt Packet) {
	resp, err := stun.ParseResponse(pkt.Data)
	if err != nil {
		c.recordRejected()
		return
	}

	idx := -1
	for i, tx := range c.pending {
		if tx.server == pkt.From && tx.id == resp.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		c.recordRejected()
		return
	}

	tx := c.pending[idx]
	if resp.Mapped.Addr().IsLoopback() && !c.allowLoopbackMapped {
		c.recordRejected()
		return
	}
	// Refuse cross-family answers so per-family mapping checks stay coherent
	// with one socket per family (Q-P201-10).
	if resp.Mapped.Addr().Is4() != tx.server.Addr().Is4() {
		c.recordRejected()
		return
	}

	// Remove matched transaction while preserving order of the remaining ones.
	copy(c.pending[idx:], c.pending[idx+1:])
	c.pending[len(c.pending)-1] = nil
	c.pending = c.pending[:len(c.pending)-1]

	c.cycle.answers[tx.server] = resp.Mapped
	c.cycle.counts.Answered++
	// time.Time.Sub uses monotonic clock readings when both timestamps carry one.
	if tx.rttEligible && tx.attempts == 1 {
		if rtt := now.Sub(tx.sentAt); rtt >= 0 {
			c.cycle.rtts[tx.server] = rtt
		}
	}

	if c.observer != nil {
		c.observer.ObserveReflexive(resp.Mapped, tx.server)
	}

	if len(c.pending) == 0 {
		c.finishCycle(now)
	}
}

func (c *Client) recordRejected() {
	if c.cycle != nil {
		c.cycle.counts.Rejected++
	}
	c.mu.Lock()
	c.snapshot.TotalRejected++
	c.mu.Unlock()
}

func (c *Client) finishCycle(now time.Time) {
	cs := c.cycle
	c.cycle = nil

	v4 := observeFamilyMapping(cs.servers, cs.answers, true)
	v6 := observeFamilyMapping(cs.servers, cs.answers, false)

	var delay time.Duration
	if cs.counts.Answered > 0 {
		c.failStreak = 0
		delay = RefreshInterval
	} else {
		idx := c.failStreak
		if idx >= len(backoffSchedule) {
			idx = len(backoffSchedule) - 1
		}
		delay = backoffSchedule[idx]
		if c.failStreak < len(backoffSchedule) {
			c.failStreak++
		}
	}
	c.nextCycleAt = now.Add(delay)
	var rtts map[netip.AddrPort]time.Duration
	if len(cs.rtts) > 0 {
		rtts = cs.rtts
	}
	var answers map[netip.AddrPort]netip.AddrPort
	if len(cs.answers) > 0 {
		answers = cs.answers
	}
	c.storeSnapshot(v4, v6, cs.counts, rtts, answers)
	if c.onRound != nil {
		// Pass a fresh non-nil copy outside c.mu so callers may read Snapshot
		// or mutate the map without deadlocking or corrupting client state.
		copied := make(map[netip.AddrPort]time.Duration, len(rtts))
		maps.Copy(copied, rtts)
		c.onRound(copied)
	}
}

func (c *Client) storeSnapshot(
	v4, v6 Mapping,
	counts CycleCounts,
	rtts map[netip.AddrPort]time.Duration,
	answers map[netip.AddrPort]netip.AddrPort,
) {
	c.mu.Lock()
	c.snapshot.IPv4 = v4
	c.snapshot.IPv6 = v6
	c.snapshot.LastCycle = counts
	c.snapshot.LastRTTs = rtts
	c.snapshot.LastAnswers = answers
	c.snapshot.Cycles++
	c.mu.Unlock()
}

// observeFamilyMapping compares the answers of the first two validated servers
// of the requested family (P2-01 section 12).
func observeFamilyMapping(servers []netip.AddrPort, answers map[netip.AddrPort]netip.AddrPort, wantV4 bool) Mapping {
	var pair [2]netip.AddrPort
	found := 0
	for _, srv := range servers {
		if srv.Addr().Is4() != wantV4 {
			continue
		}
		pair[found] = srv
		found++
		if found == 2 {
			break
		}
	}
	if found < 2 {
		return MappingIndeterminate
	}
	m1, ok1 := answers[pair[0]]
	m2, ok2 := answers[pair[1]]
	if !ok1 || !ok2 {
		return MappingIndeterminate
	}
	if m1 == m2 {
		return MappingEndpointIndependent
	}
	if m1.Addr() == m2.Addr() {
		return MappingPortDependent
	}
	return MappingAddressDependent
}

func validateServers(raw []netip.AddrPort) []netip.AddrPort {
	if len(raw) == 0 {
		return nil
	}
	var out []netip.AddrPort
	for _, ap := range raw {
		if !validServer(ap) {
			continue
		}
		dup := false
		for _, seen := range out {
			if seen == ap {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		out = append(out, ap)
		if len(out) == MaxServers {
			break
		}
	}
	return out
}

func validServer(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	a := ap.Addr()
	if a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return true
}

func stopTimer(t Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C():
		default:
		}
	}
}
