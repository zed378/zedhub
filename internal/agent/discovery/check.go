package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ErrNotRunning is returned by Check when Run is not active or ends while waiting.
var ErrNotRunning = errors.New("discovery: service not running")

// RelayReport says whether a STUN server of the relay answered in the round.
// RTT is 0 when it was not measured.
type RelayReport struct {
	RelayID  string
	Answered bool
	RTT      time.Duration
}

func (RelayReport) String() string             { return diag.Redacted }
func (RelayReport) GoString() string           { return diag.Redacted }
func (RelayReport) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (RelayReport) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// FamilyReport holds the mapping observation and selected reflexive address for
// one address family. An invalid Address means none was observed.
type FamilyReport struct {
	Mapping stunclient.Mapping
	Address netip.AddrPort
}

func (FamilyReport) String() string             { return diag.Redacted }
func (FamilyReport) GoString() string           { return diag.Redacted }
func (FamilyReport) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (FamilyReport) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Report is the outcome of one on-demand STUN round (ADR-191). It holds
// addresses and relay IDs, so formatting and logging redact it (AB-21).
type Report struct {
	IPv4, IPv6 FamilyReport
	Relays     []RelayReport
}

func (Report) String() string             { return diag.Redacted }
func (Report) GoString() string           { return diag.Redacted }
func (Report) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Report) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Check starts one STUN round after this call and returns its outcome. It uses
// Trigger and respects stunclient.MinTriggerInterval, so concurrent callers may
// share one round that started after each call.
func (s *Service) Check(ctx context.Context) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	s.mu.Lock()
	rs := s.active
	s.mu.Unlock()
	if rs == nil {
		return Report{}, ErrNotRunning
	}

	if isNilValue(s.cfg.RelayMaps) || len(RelayMapTargets(s.cfg.RelayMaps.RelayMap())) == 0 {
		return emptyReport(), nil
	}

	w := &checkWaiter{ch: make(chan Report, 1)}
	if !rs.register(w) {
		return Report{}, ErrNotRunning
	}
	rs.client.Trigger()

	select {
	case rep := <-w.ch:
		return rep, nil
	case <-rs.closed:
		select {
		case rep := <-w.ch:
			return rep, nil
		default:
			return Report{}, ErrNotRunning
		}
	case <-ctx.Done():
		rs.unregister(w)
		return Report{}, ctx.Err()
	}
}

type checkWaiter struct {
	ch      chan Report // capacity 1
	started bool
	roundID uint64
}

type activeRun struct {
	client *stunclient.Client
	closed chan struct{}

	mu       sync.Mutex
	isClosed bool
	curRound uint64
	curMeta  roundMeta
	waiters  map[*checkWaiter]struct{}
}

func newActiveRun() *activeRun {
	return &activeRun{
		closed:  make(chan struct{}),
		waiters: make(map[*checkWaiter]struct{}),
	}
}

func (rs *activeRun) register(w *checkWaiter) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.isClosed {
		return false
	}
	rs.waiters[w] = struct{}{}
	return true
}

func (rs *activeRun) unregister(w *checkWaiter) {
	rs.mu.Lock()
	delete(rs.waiters, w)
	rs.mu.Unlock()
}

func (rs *activeRun) startRound(meta roundMeta) {
	var empty []*checkWaiter
	rs.mu.Lock()
	rs.curRound++
	roundID := rs.curRound
	rs.curMeta = meta
	if len(meta.targets) == 0 {
		// stunclient skips onRound for empty rounds, so resolve waiters here.
		for w := range rs.waiters {
			if !w.started {
				empty = append(empty, w)
				delete(rs.waiters, w)
			}
		}
	} else {
		for w := range rs.waiters {
			if !w.started {
				w.started = true
				w.roundID = roundID
			}
		}
	}
	rs.mu.Unlock()

	if len(empty) > 0 {
		rep := emptyReport()
		for _, w := range empty {
			w.ch <- rep
		}
	}
}

func (rs *activeRun) finishRound() {
	var (
		done []*checkWaiter
		meta roundMeta
	)
	rs.mu.Lock()
	roundID := rs.curRound
	meta = rs.curMeta
	for w := range rs.waiters {
		if w.started && w.roundID == roundID {
			done = append(done, w)
			delete(rs.waiters, w)
		}
	}
	rs.mu.Unlock()

	if len(done) == 0 {
		return
	}
	rep := buildReport(rs.client.Snapshot(), meta)
	for _, w := range done {
		w.ch <- rep
	}
}

func (rs *activeRun) close() {
	rs.mu.Lock()
	if rs.isClosed {
		rs.mu.Unlock()
		return
	}
	rs.isClosed = true
	clear(rs.waiters)
	close(rs.closed)
	rs.mu.Unlock()
}

type roundTrackingSource struct {
	inner RelayMapReader
	rs    *activeRun
}

func (t *roundTrackingSource) STUNServers() []netip.AddrPort {
	var rm *controlv1.RelayMap
	if !isNilValue(t.inner) {
		rm = t.inner.RelayMap()
	}
	meta := relayMapTargetsWithMeta(rm)
	t.rs.startRound(meta)
	return meta.targets
}

func emptyReport() Report {
	return Report{
		IPv4: FamilyReport{Mapping: stunclient.MappingIndeterminate},
		IPv6: FamilyReport{Mapping: stunclient.MappingIndeterminate},
	}
}

func buildReport(snap stunclient.Snapshot, meta roundMeta) Report {
	v4Mapping := snap.IPv4
	if v4Mapping == "" {
		v4Mapping = stunclient.MappingIndeterminate
	}
	v6Mapping := snap.IPv6
	if v6Mapping == "" {
		v6Mapping = stunclient.MappingIndeterminate
	}

	relays := make([]RelayReport, 0, len(meta.relays))
	for _, rts := range meta.relays {
		var (
			answered bool
			hasRTT   bool
			minRTT   time.Duration
		)
		for _, ap := range rts.targets {
			if _, ok := snap.LastAnswers[ap]; ok {
				answered = true
			}
			if rtt, ok := snap.LastRTTs[ap]; ok {
				if !hasRTT || rtt < minRTT {
					hasRTT = true
					minRTT = rtt
				}
			}
		}
		relays = append(relays, RelayReport{
			RelayID:  rts.id,
			Answered: answered,
			RTT:      minRTT,
		})
	}

	return Report{
		IPv4:   FamilyReport{Mapping: v4Mapping, Address: pickFamilyAddress(snap, true)},
		IPv6:   FamilyReport{Mapping: v6Mapping, Address: pickFamilyAddress(snap, false)},
		Relays: relays,
	}
}

// pickFamilyAddress prefers the fastest measured answer for the family and
// breaks ties (or chooses among unmeasured answers) by smallest address.
func pickFamilyAddress(snap stunclient.Snapshot, wantV4 bool) netip.AddrPort {
	var (
		hasBest    bool
		bestHasRTT bool
		bestRTT    time.Duration
		bestAddr   netip.AddrPort
	)
	for srv, mapped := range snap.LastAnswers {
		if !mapped.IsValid() || mapped.Addr().Is4() != wantV4 {
			continue
		}
		rtt, hasRTT := snap.LastRTTs[srv]
		better := !hasBest
		if !better {
			if hasRTT != bestHasRTT {
				better = hasRTT
			} else if hasRTT && rtt != bestRTT {
				better = rtt < bestRTT
			} else {
				better = mapped.Compare(bestAddr) < 0
			}
		}
		if better {
			hasBest = true
			bestHasRTT = hasRTT
			bestRTT = rtt
			bestAddr = mapped
		}
	}
	return bestAddr
}
