package path

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/prober"
	"github.com/zed378/zedhub/internal/diag"
)

var (
	pathA = netip.MustParseAddrPort("198.18.1.1:41641")
	pathB = netip.MustParseAddrPort("198.18.2.2:41641")
)

// selectSim plays the prober and the manager for one selector.
type selectSim struct {
	t       *testing.T
	s       selector
	now     time.Time
	rtt     map[netip.AddrPort]time.Duration
	last    map[netip.AddrPort]time.Time
	dead    map[netip.AddrPort]bool // does not answer checks
	checks  []netip.AddrPort
	events  []selectEvent
	counter *traffic
	relayed bool // the peer sent through the relay since the last check
	direct  netip.AddrPort
	refresh int
}

func newSelectSim(t *testing.T) *selectSim {
	return &selectSim{
		t: t, now: time.Unix(1_770_000_000, 0),
		rtt:  make(map[netip.AddrPort]time.Duration),
		last: make(map[netip.AddrPort]time.Time),
		dead: make(map[netip.AddrPort]bool),
	}
}

func (m *selectSim) confirm(p netip.AddrPort, rtt time.Duration) {
	m.rtt[p], m.last[p] = rtt, m.now
}

func (m *selectSim) lose(p netip.AddrPort) { delete(m.rtt, p) }

func (m *selectSim) step() {
	var paths []prober.ConfirmedPath
	for p, rtt := range m.rtt {
		c := prober.ConfirmedPath{Remote: p, RTT: rtt, ConfirmedAt: m.last[p]}
		if len(paths) > 0 && paths[0].RTT > rtt {
			paths = append([]prober.ConfirmedPath{c}, paths...)
		} else {
			paths = append(paths, c)
		}
	}
	d := m.s.step(m.now, paths, m.counter, m.relayed)
	if d.relayedSeen {
		m.relayed = false
	}
	m.direct = d.direct
	if d.refresh {
		m.refresh++
	}
	if d.event != selectNone {
		m.events = append(m.events, d.event)
	}
	if d.check.IsValid() {
		m.checks = append(m.checks, d.check)
		if m.dead[d.check] {
			m.lose(d.check)
		} else {
			m.last[d.check] = m.now.Add(10 * time.Millisecond)
		}
	}
}

// run steps once per second, as the manager does.
func (m *selectSim) run(d time.Duration) {
	for range int(d / time.Second) {
		m.now = m.now.Add(time.Second)
		m.step()
	}
}

func (m *selectSim) want(direct netip.AddrPort, events ...selectEvent) {
	m.t.Helper()
	if m.direct != direct {
		m.t.Fatalf("on the wrong path (direct=%t, want direct=%t)", m.direct.IsValid(), direct.IsValid())
	}
	if !slices.Equal(m.events, events) {
		m.t.Fatalf("events = %v, want %v", m.events, events)
	}
}

// onA returns a sim that already uses path A.
func onA(t *testing.T, rtt time.Duration) *selectSim {
	m := newSelectSim(t)
	m.confirm(pathA, rtt)
	m.step()
	m.run(trialHold)
	m.want(pathA, selectUpgraded)
	m.events, m.checks = nil, nil
	return m
}

func TestPathSelect_RelayToDirectUpgrade(t *testing.T) {
	m := newSelectSim(t)
	m.step()
	m.want(netip.AddrPort{})
	m.confirm(pathA, 900*time.Millisecond) // slow paths count too (ADR-170)
	m.step()
	m.run(trialHold - time.Second)
	m.want(netip.AddrPort{})
	if len(m.checks) != 1 || m.checks[0] != pathA {
		t.Fatalf("%d checks during the trial, want 1", len(m.checks))
	}
	m.run(time.Second)
	m.want(pathA, selectUpgraded)
	m.run(time.Minute)
	m.want(pathA, selectUpgraded)
	if len(m.checks) != 1 {
		t.Fatalf("%d checks on a quiet direct path, want 1", len(m.checks))
	}
}

func TestPathSelect_TrialNeedsSecondAnswer(t *testing.T) {
	m := newSelectSim(t)
	m.dead[pathA] = true
	m.confirm(pathA, time.Millisecond)
	m.step()
	m.run(time.Minute)
	m.want(netip.AddrPort{})

	// A delayed answer delays the upgrade and does not skip it.
	m = newSelectSim(t)
	m.confirm(pathA, time.Millisecond)
	m.step()
	m.run(trialCheckAfter)
	m.last[pathA] = m.now.Add(-time.Second)
	m.run(10 * time.Second)
	m.want(netip.AddrPort{})
	m.last[pathA] = m.now
	m.run(time.Second)
	m.want(pathA, selectUpgraded)
}

func TestPathSelect_TrialKeepsItsPath(t *testing.T) {
	m := newSelectSim(t)
	m.confirm(pathA, 20*time.Millisecond)
	m.step()
	m.run(2 * time.Second)
	m.confirm(pathB, 10*time.Millisecond)
	m.run(3 * time.Second)
	m.want(pathA, selectUpgraded)
}

func TestPathSelect_DirectToDirectHysteresis(t *testing.T) {
	for _, tc := range []struct {
		name     string
		a, b     time.Duration
		switches bool
	}{
		{"19 percent", 100 * time.Millisecond, 81 * time.Millisecond, false},
		{"20 percent", 100 * time.Millisecond, 80 * time.Millisecond, true},
		{"half but under 5 ms", 8 * time.Millisecond, 4 * time.Millisecond, false},
		{"slower", 100 * time.Millisecond, 200 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := onA(t, tc.a)
			m.confirm(pathB, tc.b)
			m.run(trialHold)
			m.want(pathA) // the first step starts the trial
			m.run(time.Minute)
			if tc.switches {
				m.want(pathB, selectSwitched)
			} else {
				m.want(pathA)
			}
		})
	}
}

func TestPathSelect_SwitchNeedsLastingGainAndCooldown(t *testing.T) {
	m := onA(t, 100*time.Millisecond)
	for range 10 {
		m.confirm(pathB, 50*time.Millisecond)
		m.run(4 * time.Second)
		m.confirm(pathB, 95*time.Millisecond)
		m.run(time.Second)
	}
	m.want(pathA)

	m.confirm(pathB, 50*time.Millisecond)
	m.run(trialHold + time.Second)
	m.want(pathB, selectSwitched)
	m.confirm(pathA, 10*time.Millisecond)
	m.run(switchCooldown - time.Second)
	m.want(pathB, selectSwitched)
	m.run(trialHold + time.Second)
	m.want(pathA, selectSwitched, selectSwitched)
}

func TestPathSelect_LostPathReturnsToRelay(t *testing.T) {
	m := onA(t, 20*time.Millisecond)
	m.lose(pathA)
	m.step()
	m.want(netip.AddrPort{}, selectFallback)
	if m.refresh != 1 {
		t.Fatalf("refresh requested %d times, want 1", m.refresh)
	}
	// The path is back at once but has to wait, then pass a new trial.
	m.confirm(pathA, 20*time.Millisecond)
	m.run(lostCooldown + trialHold - time.Second)
	m.want(netip.AddrPort{}, selectFallback)
	m.run(2 * time.Second)
	m.want(pathA, selectFallback, selectUpgraded)
}

func TestPathSelect_LostPathTriesAnotherAtOnce(t *testing.T) {
	m := onA(t, 20*time.Millisecond)
	m.confirm(pathB, 30*time.Millisecond)
	m.run(time.Second)
	m.lose(pathA)
	m.step()
	m.want(netip.AddrPort{}, selectFallback)
	m.run(trialHold)
	m.want(pathB, selectFallback, selectUpgraded)
}

func TestPathSelect_FlappingPathIsBounded(t *testing.T) {
	m := newSelectSim(t)
	for i := range 600 {
		if i%7 == 6 {
			m.lose(pathA)
		} else {
			m.confirm(pathA, 20*time.Millisecond)
		}
		m.run(time.Second)
		if len(m.s.lost) > int(lostCooldown/trialHold) {
			t.Fatalf("%d waiting paths", len(m.s.lost))
		}
	}
	// 10 minutes hold at most one cycle per lostCooldown.
	if got, limit := len(m.events), 2*int(600*time.Second/lostCooldown); got == 0 || got > limit {
		t.Fatalf("%d changes, want 1 to %d", got, limit)
	}
}

func TestPathSelect_StalledTraffic(t *testing.T) {
	start := func(t *testing.T) *selectSim {
		m := onA(t, 20*time.Millisecond)
		m.counter = &traffic{received: 1000, sent: 1000}
		m.run(2 * time.Second)
		return m
	}
	t.Run("idle", func(t *testing.T) {
		m := start(t)
		m.run(time.Minute)
		if len(m.checks) != 0 {
			t.Fatalf("%d checks without traffic", len(m.checks))
		}
	})
	t.Run("answered", func(t *testing.T) {
		m := start(t)
		for range 60 {
			m.counter.sent += 100
			m.counter.received++
			m.run(time.Second)
		}
		if len(m.checks) != 0 {
			t.Fatalf("%d checks with two-way traffic", len(m.checks))
		}
	})
	t.Run("one packet without an answer", func(t *testing.T) {
		m := start(t)
		m.counter.sent += 100
		m.run(time.Minute)
		if len(m.checks) != 1 {
			t.Fatalf("%d checks, want 1", len(m.checks))
		}
		m.want(pathA)
	})
	t.Run("dead path", func(t *testing.T) {
		m := start(t)
		m.dead[pathA] = true
		m.counter.sent += 100
		// One step sees the traffic, stallAfter later the check, then the miss.
		m.run(time.Second + stallAfter + time.Second)
		m.want(netip.AddrPort{}, selectFallback)
	})
	t.Run("new device", func(t *testing.T) {
		m := start(t)
		m.counter.sent += 100
		m.run(3 * time.Second)
		*m.counter = traffic{}
		m.run(time.Minute)
		if len(m.checks) != 0 {
			t.Fatalf("%d checks after the counters restarted", len(m.checks))
		}
	})
}

// The peer noticed a dead path first and answers through the relay, so the
// counters show no stall here.
func TestPathSelect_PeerFallsBackFirst(t *testing.T) {
	t.Run("dead path", func(t *testing.T) {
		m := onA(t, 20*time.Millisecond)
		m.run(time.Minute)
		m.dead[pathA], m.relayed = true, true
		m.run(2 * time.Second)
		m.want(netip.AddrPort{}, selectFallback)
	})
	t.Run("one-way relay use is bounded", func(t *testing.T) {
		m := onA(t, 20*time.Millisecond)
		for range 60 {
			m.relayed = true
			m.run(time.Second)
		}
		if limit := int(time.Minute / stallAfter); len(m.checks) == 0 || len(m.checks) > limit {
			t.Fatalf("%d checks, want 1 to %d", len(m.checks), limit)
		}
		m.want(pathA)
	})
}

func TestAB21_PathSelect_Redacted(t *testing.T) {
	m := onA(t, time.Millisecond)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, &m.s); got != diag.Redacted {
			t.Fatalf("%s prints %q", verb, got)
		}
	}
}

// After a move the same peer address needs only a new trial: the loss came from
// this host, not from the path (ADR-189).
func TestPathSelect_NetworkChangeEndsTheWait(t *testing.T) {
	for name, lostFirst := range map[string]bool{"lost before the change": true, "lost after the change": false} {
		t.Run(name, func(t *testing.T) {
			m := onA(t, 20*time.Millisecond)
			lose := func() { m.lose(pathA); m.step() }
			if lostFirst {
				lose()
			}
			m.s.networkChanged(m.now)
			if !lostFirst {
				m.run(2 * time.Second)
				lose()
			}
			m.want(netip.AddrPort{}, selectFallback)
			m.confirm(pathA, 20*time.Millisecond)
			m.run(trialHold - time.Second)
			m.want(netip.AddrPort{}, selectFallback)
			m.run(2 * time.Second)
			m.want(pathA, selectFallback, selectUpgraded)

			// Later losses wait again.
			m.run(movedGrace)
			lose()
			m.confirm(pathA, 20*time.Millisecond)
			m.run(lostCooldown - time.Second)
			m.want(netip.AddrPort{}, selectFallback, selectUpgraded, selectFallback)
		})
	}
}
