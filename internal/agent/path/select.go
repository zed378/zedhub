package path

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/diag"
)

// Initial values of ADR-127, ADR-170 and ADR-185, to be measured in P2-11.
const (
	trialHold = 5 * time.Second
	// The second probe of a trial leaves time for its answer before the hold ends.
	trialCheckAfter = trialHold - prober.ProbeTimeout
	// Another direct path must be this much faster, in percent and absolute.
	switchGainPercent = 20
	switchGainMin     = 5 * time.Millisecond
	switchCooldown    = 15 * time.Second
	lostCooldown      = 30 * time.Second
	movedGrace        = 10 * time.Second // ADR-189
	stallAfter        = 5 * time.Second
)

// selectEvent is a fixed category for the log (AB-21).
type selectEvent uint8

const (
	selectNone     selectEvent = iota
	selectUpgraded             // relay to direct
	selectSwitched             // direct to another direct path
	selectFallback             // direct path lost
)

// traffic holds the WireGuard byte counters of one peer.
type traffic struct{ received, sent uint64 }

// decision is what the manager has to do after a step.
type decision struct {
	direct  netip.AddrPort // valid while the peer uses a direct path
	check   netip.AddrPort // valid when this path needs a probe now
	refresh bool           // ask for new probes of all candidates of the peer
	// relayedSeen asks the manager to watch for relayed packets anew.
	relayedSeen bool
	event       selectEvent
}

// trial is a path on its way to becoming the active one.
type trial struct {
	remote  netip.AddrPort
	since   time.Time
	checked time.Time // zero until the second probe was requested
}

// selector decides between the relay and the confirmed direct paths of one peer
// (P2-07 section 05). It holds no lock, clock or goroutine: the manager calls
// step at least once per second while the peer has a confirmed path.
type selector struct {
	active     netip.AddrPort // invalid while the peer uses the relay
	next       trial
	switchedAt time.Time
	// A path that was lost waits here. Losing one takes at least trialHold, so
	// lostCooldown/trialHold bounds the size.
	lost map[netip.AddrPort]time.Time
	// Until then a lost path says nothing about the path, only that this host moved.
	movedUntil time.Time

	seen         traffic
	seenValid    bool
	stalledSince time.Time
	relayCheckAt time.Time // earliest check because of relayed packets
}

func (*selector) String() string             { return diag.Redacted }
func (*selector) GoString() string           { return diag.Redacted }
func (*selector) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*selector) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// step advances the state. confirmed holds the usable confirmed paths, sorted by
// RTT; counters is nil when no reading is available; relayed reports that the
// peer sent through the relay.
func (s *selector) step(now time.Time, confirmed []prober.ConfirmedPath, counters *traffic, relayed bool) decision {
	for remote, until := range s.lost {
		if !now.Before(until) {
			delete(s.lost, remote)
		}
	}
	var d decision
	active, activeOK := find(confirmed, s.active)
	if s.active.IsValid() && !activeOK {
		if !now.Before(s.movedUntil) {
			if s.lost == nil {
				s.lost = make(map[netip.AddrPort]time.Time)
			}
			s.lost[s.active] = now.Add(lostCooldown)
		}
		s.active, s.next = netip.AddrPort{}, trial{}
		d.refresh, d.event = true, selectFallback
	}

	candidate, ok := s.candidate(now, confirmed, active, activeOK)
	switch {
	case !ok:
		s.next = trial{}
	case candidate.Remote != s.next.remote:
		s.next = trial{remote: candidate.Remote, since: now}
	case s.next.checked.IsZero():
		if now.Sub(s.next.since) >= trialCheckAfter {
			s.next.checked = now
			d.check = candidate.Remote
		}
	case now.Sub(s.next.since) >= trialHold && candidate.ConfirmedAt.After(s.next.checked):
		d.event = selectUpgraded
		if activeOK {
			d.event = selectSwitched
			s.switchedAt = now
		}
		s.active, s.next = candidate.Remote, trial{}
		s.seenValid, s.stalledSince = false, time.Time{}
		// The peer finishes its own trial a little later.
		s.relayCheckAt, d.relayedSeen = now.Add(stallAfter), true
	}

	if s.active.IsValid() && s.stalled(now, counters) && !d.check.IsValid() {
		d.check = s.active
		// The answer proves the path, a miss removes it from confirmed. Either
		// way the next check needs a new stall.
		s.stalledSince = time.Time{}
	}
	// A peer that lost the path answers through the relay, which hides the stall
	// on this side. The wait bounds what a dishonest relay can cause (AB-07).
	if s.active.IsValid() && relayed && !d.relayedSeen && !now.Before(s.relayCheckAt) {
		s.relayCheckAt, d.relayedSeen = now.Add(stallAfter), true
		if !d.check.IsValid() {
			d.check = s.active
		}
	}
	d.direct = s.active
	return d
}

// networkChanged ends the waiting times: they were measured in another network
// (ADR-189). The trial of a path stays.
func (s *selector) networkChanged(now time.Time) {
	clear(s.lost)
	s.next, s.switchedAt = trial{}, time.Time{}
	s.movedUntil = now.Add(movedGrace)
}

// candidate returns the path to try next. A trial keeps its path while that is
// usable, so that small RTT changes do not restart it.
func (s *selector) candidate(now time.Time, confirmed []prober.ConfirmedPath, active prober.ConfirmedPath, onDirect bool) (prober.ConfirmedPath, bool) {
	if onDirect && !s.switchedAt.IsZero() && now.Sub(s.switchedAt) < switchCooldown {
		return prober.ConfirmedPath{}, false
	}
	usable := func(c prober.ConfirmedPath) bool {
		_, waiting := s.lost[c.Remote]
		return !waiting && c.Remote != s.active && (!onDirect || clearlyFaster(c.RTT, active.RTT))
	}
	if c, ok := find(confirmed, s.next.remote); ok && usable(c) {
		return c, true
	}
	for _, c := range confirmed {
		if usable(c) {
			return c, true
		}
	}
	return prober.ConfirmedPath{}, false
}

// clearlyFaster ignores the relay on purpose: a stable direct path replaces it at
// any RTT (ADR-170).
func clearlyFaster(rtt, active time.Duration) bool {
	return rtt*100 <= active*(100-switchGainPercent) && active-rtt >= switchGainMin
}

// stalled reports that the peer was sent traffic and nothing authenticated came
// back for stallAfter.
func (s *selector) stalled(now time.Time, counters *traffic) bool {
	if counters == nil {
		return false
	}
	prev, valid := s.seen, s.seenValid
	s.seen, s.seenValid = *counters, true
	switch {
	case !valid, counters.received != prev.received, counters.sent < prev.sent:
		s.stalledSince = time.Time{}
	case counters.sent > prev.sent && s.stalledSince.IsZero():
		s.stalledSince = now
	}
	return !s.stalledSince.IsZero() && now.Sub(s.stalledSince) >= stallAfter
}

func find(paths []prober.ConfirmedPath, remote netip.AddrPort) (prober.ConfirmedPath, bool) {
	if remote.IsValid() {
		for _, p := range paths {
			if p.Remote == remote {
				return p, true
			}
		}
	}
	return prober.ConfirmedPath{}, false
}
