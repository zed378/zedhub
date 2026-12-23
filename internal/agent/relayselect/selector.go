// Package relayselect measures relays from a validated RelayMap and selects
// the agent's home relay (P2-06 sections 05, 07, 11, 13, 20; ADR-177, ADR-181,
// ADR-183).
//
// Home-relay selection and relaying are part of an unreleased phase.
package relayselect

import (
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// Initial values per P2-06 section 07 & 13 and ADR-183.
const (
	// SmoothingRounds is the number of recent rounds over which the minimum
	// RTT per relay is taken (initial value, ADR-183).
	SmoothingRounds = 3
	// SwitchBetterPercent is the minimum percentage improvement required to
	// switch for speed (initial value, ADR-183, ADR-127).
	SwitchBetterPercent = 20
	// SwitchBetterMinDelta is the minimum absolute RTT improvement required to
	// switch for speed (initial value, ADR-183).
	SwitchBetterMinDelta = 10 * time.Millisecond
	// SwitchStreakRequired is the number of consecutive rounds a challenger
	// must meet both speed thresholds (initial value, ADR-183).
	SwitchStreakRequired = 3
	// MinSpeedSwitchInterval is the minimum duration between speed-motivated
	// home relay changes (initial value, ADR-183).
	MinSpeedSwitchInterval = 5 * time.Minute
	// HomeDownFailoverDelay is how long the home connection must stay down
	// before failing over to another relay that answered in the last round
	// (initial value, ADR-183).
	HomeDownFailoverDelay = 15 * time.Second
	// ProbeConcurrency caps simultaneous TCP/CONNECT relay probes
	// (initial value, ADR-183).
	ProbeConcurrency = 4
	// ProbeTimeout bounds a single TCP/CONNECT probe (initial value, ADR-183).
	ProbeTimeout = 3 * time.Second
	// ProbeInterval is the minimum duration between probes to the same relay
	// (initial value, ADR-183).
	ProbeInterval = 5 * time.Minute
	// RoundInterval is the default cadence between measurement rounds when
	// probing without STUN triggers (initial value, ADR-183, P2-01 §07).
	RoundInterval = 30 * time.Second
	// MaxEnabledRelays mirrors controlproto.MaxEnabledRelays
	// (initial value, ADR-183, P2-04 §13.7).
	MaxEnabledRelays = controlproto.MaxEnabledRelays
)

// EventCategory is the fixed log category for home-relay events (P2-06 §11, AB-09).
const EventCategory = "home_relay"

// EventKind identifies a sanitized home-relay lifecycle action (P2-06 §11, AB-09).
type EventKind string

const (
	EventNone     EventKind = ""
	EventSelected EventKind = "selected"
	EventChanged  EventKind = "changed"
	EventLost     EventKind = "lost"
	EventRefused  EventKind = "refused"
)

func (k EventKind) String() string             { return string(k) }
func (k EventKind) GoString() string           { return diag.Redacted }
func (k EventKind) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, string(k)) }
func (k EventKind) LogValue() slog.Value       { return slog.StringValue(string(k)) }

// Event holds only fixed category and action strings, never relay IDs,
// hostnames, or addresses (AB-09, AB-21).
type Event struct {
	Category string
	Kind     EventKind
}

func (e Event) String() string {
	return e.Category + ":" + string(e.Kind)
}

func (e Event) GoString() string {
	return e.String()
}

func (e Event) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, e.String())
}

func (e Event) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("category", e.Category),
		slog.String("action", string(e.Kind)),
	)
}

// HomeState reports whether the current home relay connection is up or down.
type HomeState uint8

const (
	HomeStateUnknown HomeState = iota
	HomeStateUp
	HomeStateDown
)

func (h HomeState) String() string {
	switch h {
	case HomeStateUp:
		return "up"
	case HomeStateDown:
		return "down"
	default:
		return "unknown"
	}
}

func (h HomeState) GoString() string           { return h.String() }
func (h HomeState) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, h.String()) }
func (h HomeState) LogValue() slog.Value       { return slog.StringValue(h.String()) }

// HomeConnState carries the state of the agent's home relay connection.
type HomeConnState struct {
	State HomeState
	// DownSince is when the home connection went down, from the injected clock.
	// Ignored unless State == HomeStateDown; a zero value is treated as unknown.
	DownSince time.Time
}

func (h HomeConnState) String() string             { return h.State.String() }
func (h HomeConnState) GoString() string           { return h.State.String() }
func (h HomeConnState) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, h.State.String()) }
func (h HomeConnState) LogValue() slog.Value {
	return slog.GroupValue(slog.String("home_state", h.State.String()))
}

// RoundInput supplies one measurement round to Selector.EvaluateRound.
// Formatting redacts all relay IDs, hostnames, and addresses (AB-09, AB-21).
type RoundInput struct {
	RelayMap   *controlv1.RelayMap
	STUN       map[netip.AddrPort]time.Duration
	Probes     map[string]time.Duration
	UsingProxy bool
	Home       HomeConnState
}

func (RoundInput) String() string             { return diag.Redacted }
func (RoundInput) GoString() string           { return diag.Redacted }
func (RoundInput) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (RoundInput) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Decision is the result of a Selector evaluation. Formatting redacts relay IDs
// so logs and errors never expose which relay a node uses (AB-09, AB-21).
type Decision struct {
	RelayID         string
	PreviousRelayID string
	Changed         bool
	Event           Event
}

func (Decision) String() string             { return diag.Redacted }
func (Decision) GoString() string           { return diag.Redacted }
func (Decision) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Decision) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type sample struct {
	rtt time.Duration
	ok  bool
}

type relayHistory struct {
	samples [SmoothingRounds]sample
	head    int
	count   int
	last    sample
}

func (h *relayHistory) push(s sample) {
	h.last = s
	h.samples[h.head] = s
	h.head = (h.head + 1) % SmoothingRounds
	if h.count < SmoothingRounds {
		h.count++
	}
}

func (h *relayHistory) smoothed() (time.Duration, bool) {
	var (
		best  time.Duration
		found bool
	)
	for i := range h.count {
		s := h.samples[i]
		if !s.ok {
			continue
		}
		if !found || s.rtt < best {
			best = s.rtt
			found = true
		}
	}
	return best, found
}

// Selector is the pure, single-owner decision core for home-relay selection
// (P2-06 sections 05, 07, 13; ADR-181, ADR-183). Callers serialize access.
type Selector struct {
	now func() time.Time

	inMap map[string]struct{}
	order []string // sorted relay IDs from validated map

	history map[string]*relayHistory

	current         string
	streakRelay     string
	streakCount     int
	hasSpeedSwitch  bool
	lastSpeedSwitch time.Time
}

// NewSelector constructs a Selector using the injected clock. If now is nil,
// time.Now is used.
func NewSelector(now func() time.Time) *Selector {
	if now == nil {
		now = time.Now
	}
	return &Selector{
		now:     now,
		inMap:   make(map[string]struct{}),
		history: make(map[string]*relayHistory),
	}
}

func (*Selector) String() string             { return diag.Redacted }
func (*Selector) GoString() string           { return diag.Redacted }
func (*Selector) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*Selector) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Current returns the currently selected home relay ID, or ("", false) when none.
func (s *Selector) Current() (string, bool) {
	if s.current == "" {
		return "", false
	}
	return s.current, true
}

// SetRelayMap updates the known relay map. A current home relay that is no
// longer present (or when the map is nil, empty, or invalid) is dropped at once.
func (s *Selector) SetRelayMap(m *controlv1.RelayMap) Decision {
	prev := s.current
	if !s.applyMap(m) {
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}
	return s.decision(prev, EventLost)
}

func (s *Selector) applyMap(m *controlv1.RelayMap) (dropped bool) {
	next := make(map[string]struct{})
	var order []string
	if m != nil && len(m.Relays) > 0 && controlproto.ValidateRelayMap(m) == nil {
		order = make([]string, 0, len(m.Relays))
		for _, entry := range m.Relays {
			next[entry.RelayId] = struct{}{}
			order = append(order, entry.RelayId)
		}
	}
	s.inMap = next
	s.order = order

	for id := range s.history {
		if _, ok := next[id]; !ok {
			delete(s.history, id)
		}
	}
	if _, ok := next[s.streakRelay]; !ok {
		s.streakRelay = ""
		s.streakCount = 0
	}
	if s.current != "" {
		if _, ok := next[s.current]; !ok {
			s.current = ""
			s.streakRelay = ""
			s.streakCount = 0
			return true
		}
	}
	return false
}

// EvaluateRound applies the round's relay map and measurements, updates each
// relay's 3-round sliding window, and computes the next home relay decision.
func (s *Selector) EvaluateRound(in RoundInput) Decision {
	prev := s.current
	dropped := s.applyMap(in.RelayMap)
	if len(s.order) == 0 {
		if dropped {
			return s.decision(prev, EventLost)
		}
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}

	var stunByRelay map[string]time.Duration
	if !in.UsingProxy {
		stunByRelay = STUNRTTsByRelay(in.RelayMap, in.STUN)
	}

	anyAnswered := false
	for _, id := range s.order {
		h := s.history[id]
		if h == nil {
			h = &relayHistory{}
			s.history[id] = h
		}
		samp := pickRoundSample(id, in.UsingProxy, stunByRelay, in.Probes)
		if samp.ok {
			anyAnswered = true
		}
		h.push(samp)
	}

	now := s.now()

	// No relay selected yet (first choice or previous home left the map).
	if s.current == "" {
		bestID, _, ok := s.bestSmoothed("", false)
		if !ok {
			if dropped {
				return s.decision(prev, EventLost)
			}
			return Decision{RelayID: "", PreviousRelayID: prev}
		}
		s.current = bestID
		s.streakRelay = ""
		s.streakCount = 0
		if dropped {
			return s.decision(prev, EventChanged)
		}
		return s.decision(prev, EventSelected)
	}

	// Home connection down >= 15 s overrides the 5-minute speed-switch cooldown.
	if d, failedOver := s.tryFailover(now, prev, in.Home); failedOver {
		return d
	}

	// No relay answered in this round: keep the current choice and break any streak.
	if !anyAnswered {
		s.streakRelay = ""
		s.streakCount = 0
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}

	curRTT, curOK := s.history[s.current].smoothed()
	if !curOK {
		// Current relay is still in the map and not reported down >= 15 s;
		// without a smoothed time for it, we cannot evaluate the speed rule.
		s.streakRelay = ""
		s.streakCount = 0
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}

	bestID, bestRTT, ok := s.bestSmoothed(s.current, false)
	if !ok || !isFasterEnough(curRTT, bestRTT) {
		s.streakRelay = ""
		s.streakCount = 0
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}

	if s.streakRelay == bestID {
		if s.streakCount < SwitchStreakRequired {
			s.streakCount++
		}
	} else {
		s.streakRelay = bestID
		s.streakCount = 1
	}

	if s.streakCount < SwitchStreakRequired {
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}
	if s.hasSpeedSwitch && now.Sub(s.lastSpeedSwitch) < MinSpeedSwitchInterval {
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}

	s.current = bestID
	s.streakRelay = ""
	s.streakCount = 0
	s.hasSpeedSwitch = true
	s.lastSpeedSwitch = now
	return s.decision(prev, EventChanged)
}

// EvaluateHome checks whether the current home relay has been down for at least
// HomeDownFailoverDelay without advancing the round counter or sliding windows.
func (s *Selector) EvaluateHome(home HomeConnState) Decision {
	prev := s.current
	if s.current == "" || len(s.order) == 0 {
		return Decision{RelayID: s.current, PreviousRelayID: prev}
	}
	if d, failedOver := s.tryFailover(s.now(), prev, home); failedOver {
		return d
	}
	return Decision{RelayID: s.current, PreviousRelayID: prev}
}

func (s *Selector) tryFailover(now time.Time, prev string, home HomeConnState) (Decision, bool) {
	if home.State != HomeStateDown || home.DownSince.IsZero() {
		return Decision{}, false
	}
	if now.Sub(home.DownSince) < HomeDownFailoverDelay {
		return Decision{}, false
	}
	bestID, _, ok := s.bestSmoothed(s.current, true)
	if !ok {
		return Decision{}, false
	}
	s.current = bestID
	s.streakRelay = ""
	s.streakCount = 0
	return s.decision(prev, EventChanged), true
}

func (s *Selector) bestSmoothed(exclude string, requireLastRound bool) (string, time.Duration, bool) {
	var (
		bestID  string
		bestRTT time.Duration
		found   bool
	)
	for _, id := range s.order {
		if id == exclude {
			continue
		}
		h := s.history[id]
		if h == nil {
			continue
		}
		if requireLastRound && !h.last.ok {
			continue
		}
		rtt, ok := h.smoothed()
		if !ok {
			continue
		}
		if !found || rtt < bestRTT || (rtt == bestRTT && id < bestID) {
			bestID = id
			bestRTT = rtt
			found = true
		}
	}
	return bestID, bestRTT, found
}

func (s *Selector) decision(prev string, kind EventKind) Decision {
	return Decision{
		RelayID:         s.current,
		PreviousRelayID: prev,
		Changed:         s.current != prev,
		Event: Event{
			Category: EventCategory,
			Kind:     kind,
		},
	}
}

func pickRoundSample(relayID string, usingProxy bool, stunByRelay, probes map[string]time.Duration) sample {
	if !usingProxy {
		if rtt, ok := stunByRelay[relayID]; ok && rtt >= 0 {
			return sample{rtt: rtt, ok: true}
		}
	}
	if rtt, ok := probes[relayID]; ok && rtt >= 0 {
		return sample{rtt: rtt, ok: true}
	}
	return sample{}
}

// STUNRTTsByRelay maps per-server STUN RTTs onto relay IDs using m. When a relay
// has both an IPv4 and an IPv6 address that answered, the smaller RTT is used.
func STUNRTTsByRelay(m *controlv1.RelayMap, stunRTTs map[netip.AddrPort]time.Duration) map[string]time.Duration {
	if m == nil || len(m.Relays) == 0 || len(stunRTTs) == 0 {
		return nil
	}
	out := make(map[string]time.Duration, len(m.Relays))
	for _, entry := range m.Relays {
		if entry == nil || entry.UdpStunPort == 0 || entry.UdpStunPort > 65535 {
			continue
		}
		port := uint16(entry.UdpStunPort)
		var (
			best  time.Duration
			found bool
		)
		for _, raw := range entry.Addresses {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				continue
			}
			rtt, ok := stunRTTs[netip.AddrPortFrom(addr, port)]
			if !ok || rtt < 0 {
				continue
			}
			if !found || rtt < best {
				best = rtt
				found = true
			}
		}
		if found {
			out[entry.RelayId] = best
		}
	}
	return out
}

// isFasterEnough checks diff >= SwitchBetterMinDelta AND diff >= cur*SwitchBetterPercent/100
// using 128-bit multiplication to avoid float rounding and int64 overflow.
func isFasterEnough(cur, cand time.Duration) bool {
	if cand >= cur || cur <= 0 || cand < 0 {
		return false
	}
	diff := cur - cand
	if diff < SwitchBetterMinDelta {
		return false
	}
	dHi, dLo := bits.Mul64(uint64(diff), 100)
	cHi, cLo := bits.Mul64(uint64(cur), SwitchBetterPercent)
	if dHi != cHi {
		return dHi > cHi
	}
	return dLo >= cLo
}
