package relayselect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// ErrAlreadyRunning is returned when Run is called while another Run is active.
var ErrAlreadyRunning = errors.New("relayselect: service already running")

// RelayMapReader returns the current validated relay map, or nil when absent.
type RelayMapReader interface {
	RelayMap() *controlv1.RelayMap
}

// ProbeFunc measures the TCP connect or HTTP CONNECT RTT for one relay entry.
// Implementations must respect ctx cancellation and return no error text
// containing sensitive values.
type ProbeFunc func(ctx context.Context, entry *controlv1.RelayEntry) (time.Duration, error)

// Config configures a Service. Formatting redacts embedded interfaces, proxy
// config, and callbacks (AB-09, AB-21).
type Config struct {
	// RelayMaps returns the current netmap relay map, or nil when absent.
	RelayMaps RelayMapReader
	// Clock provides monotonic time and timers. Defaults to time.Now / time.NewTimer.
	Clock stunclient.Clock
	// Proxy, when non-nil, enforces HTTP CONNECT probing for every relay and
	// prohibits direct TCP probes (ADR-177, ADR-181, AB-10).
	Proxy *control.ProxyConfig
	// ProxyConfigured forces proxy-only probing even when Proxy is nil (e.g.
	// when a caller supplies ProbeProxy directly). If true with neither Proxy
	// nor ProbeProxy set, probes fail closed with no direct dial (AB-10).
	ProxyConfigured bool
	// ProbeTCP measures a direct TCP connect RTT when no proxy is configured
	// and a relay gave no STUN answer in the round.
	ProbeTCP ProbeFunc
	// ProbeProxy measures an HTTP CONNECT RTT when a proxy is configured.
	// Defaults to control.DialHTTPConnect when Proxy != nil.
	ProbeProxy ProbeFunc
	// Logger receives fixed-category home_relay events without identifiers (AB-09).
	Logger *slog.Logger
	// OnEvent receives fixed-category home_relay events. Must not block.
	OnEvent func(Event)
}

func (Config) String() string             { return diag.Redacted }
func (Config) GoString() string           { return diag.Redacted }
func (Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Config) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Service runs home-relay measurement and selection around Selector.
// Only one Run may be active at a time; all goroutines are joined before Run returns.
type Service struct {
	cfg        Config
	clock      stunclient.Clock
	usingProxy bool

	running atomic.Bool
	changes chan struct{} // capacity 1; coalesced

	mapCh   chan struct{} // capacity 1; coalesced
	stunCh  chan struct{} // capacity 1; coalesced
	homeCh  chan struct{} // capacity 1; coalesced
	refuseC chan struct{} // capacity 1; coalesced

	inputMu  sync.Mutex
	lastSTUN map[netip.AddrPort]time.Duration
	home     HomeConnState

	curMu   sync.RWMutex
	current string

	// Event-loop owned state (touched only inside Run).
	sel         *Selector
	lastProbeAt map[string]time.Time
}

// NewService constructs a Service.
func NewService(cfg Config) *Service {
	clk := cfg.Clock
	if clk == nil {
		clk = realClock{}
	}
	usingProxy := cfg.Proxy != nil || cfg.ProxyConfigured
	if usingProxy {
		// AB-10: drop any direct probe reference once proxy mode is enabled.
		cfg.ProbeTCP = nil
		if cfg.ProbeProxy == nil && cfg.Proxy != nil {
			cfg.ProbeProxy = makeProxyProbe(cfg.Proxy, clk.Now)
		}
	} else if cfg.ProbeTCP == nil {
		cfg.ProbeTCP = makeTCPProbe(clk.Now)
	}
	return &Service{
		cfg:         cfg,
		clock:       clk,
		usingProxy:  usingProxy,
		changes:     make(chan struct{}, 1),
		mapCh:       make(chan struct{}, 1),
		stunCh:      make(chan struct{}, 1),
		homeCh:      make(chan struct{}, 1),
		refuseC:     make(chan struct{}, 1),
		sel:         NewSelector(clk.Now),
		lastProbeAt: make(map[string]time.Time),
	}
}

func (*Service) String() string             { return diag.Redacted }
func (*Service) GoString() string           { return diag.Redacted }
func (*Service) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (*Service) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Changes returns a coalesced signal channel notified whenever the selected
// home relay changes or is lost.
func (s *Service) Changes() <-chan struct{} {
	return s.changes
}

// Current returns the currently selected home relay ID, or ("", false) when none.
func (s *Service) Current() (string, bool) {
	s.curMu.RLock()
	cur := s.current
	s.curMu.RUnlock()
	if cur == "" {
		return "", false
	}
	return cur, true
}

// NotifyRelayMapChanged notifies the service that RelayMaps may have changed.
// It never blocks and coalesces bursts.
func (s *Service) NotifyRelayMapChanged() {
	signal(s.mapCh)
}

// NotifySTUNRound delivers per-server STUN RTTs from a completed round.
// It clones the map, never blocks, and coalesces bursts.
func (s *Service) NotifySTUNRound(rtts map[netip.AddrPort]time.Duration) {
	s.inputMu.Lock()
	s.lastSTUN = maps.Clone(rtts)
	s.inputMu.Unlock()
	signal(s.stunCh)
}

// SetHomeConnState updates the observed state of the current home connection.
// It never blocks and coalesces bursts.
func (s *Service) SetHomeConnState(state HomeConnState) {
	s.inputMu.Lock()
	s.home = state
	s.inputMu.Unlock()
	signal(s.homeCh)
}

// NotifyRefused records that the controller refused the selected home relay.
// It never blocks and emits only the fixed home_relay/refused event (AB-09).
func (s *Service) NotifyRefused() {
	signal(s.refuseC)
}

// Run executes the selection loop until ctx is cancelled. At most one Run may
// execute at a time; all spawned probe goroutines are joined before Run returns.
func (s *Service) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer s.running.Store(false)

	if err := ctx.Err(); err != nil {
		return err
	}

	var timer stunclient.Timer
	defer func() { stopTimer(timer) }()

	var nextProxyProbe time.Time
	var lastFailedDownCheck time.Time
	hasMap := false

	// Check initial map state; without a map, no probe and no choice occur.
	rm := s.readRelayMap()
	if rm != nil {
		hasMap = true
		if s.usingProxy {
			s.runRound(ctx, rm, nil)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			nextProxyProbe = s.clock.Now().Add(ProbeInterval)
		}
	} else {
		s.applyDecision(s.sel.SetRelayMap(nil))
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		now := s.clock.Now()
		wake, hasWake := s.nextWake(hasMap, nextProxyProbe, lastFailedDownCheck)
		if hasWake {
			wait := wake.Sub(now)
			if wait < 0 {
				wait = 0
			}
			if timer == nil {
				timer = s.clock.NewTimer(wait)
			} else {
				stopTimer(timer)
				timer.Reset(wait)
			}
		} else if timer != nil {
			stopTimer(timer)
		}

		var timerC <-chan time.Time
		if hasWake && timer != nil {
			timerC = timer.C()
		}

		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-s.refuseC:
			s.emit(Event{Category: EventCategory, Kind: EventRefused})

		case <-s.mapCh:
			rm = s.readRelayMap()
			s.pruneProbeHistory(rm)
			wasEmpty := !hasMap
			hasMap = rm != nil
			s.applyDecision(s.sel.SetRelayMap(rm))
			if hasMap && s.usingProxy && wasEmpty {
				s.runRound(ctx, rm, nil)
				if ctx.Err() != nil {
					return ctx.Err()
				}
				nextProxyProbe = s.clock.Now().Add(ProbeInterval)
			}

		case <-s.homeCh:
			home := s.takeHome()
			if home.State != HomeStateDown {
				lastFailedDownCheck = time.Time{}
			}
			d := s.sel.EvaluateHome(home)
			if d.Changed {
				lastFailedDownCheck = time.Time{}
			} else if home.State == HomeStateDown && !home.DownSince.IsZero() && !s.clock.Now().Before(home.DownSince.Add(HomeDownFailoverDelay)) {
				lastFailedDownCheck = home.DownSince
			}
			s.applyDecision(d)

		case <-s.stunCh:
			stunRTTs := s.takeSTUN()
			rm = s.readRelayMap()
			s.pruneProbeHistory(rm)
			hasMap = rm != nil
			if !hasMap {
				s.applyDecision(s.sel.SetRelayMap(nil))
				continue
			}
			s.runRound(ctx, rm, stunRTTs)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if s.usingProxy {
				nextProxyProbe = s.clock.Now().Add(ProbeInterval)
			}

		case <-timerC:
			now = s.clock.Now()
			home := s.takeHome()
			d := s.sel.EvaluateHome(home)
			if d.Changed {
				lastFailedDownCheck = time.Time{}
			} else if home.State == HomeStateDown && !home.DownSince.IsZero() && !now.Before(home.DownSince.Add(HomeDownFailoverDelay)) {
				// Avoid busy-spinning on Reset(0) when no other relay answered in
				// the last round; a subsequent round re-evaluates failover.
				lastFailedDownCheck = home.DownSince
			}
			s.applyDecision(d)
			if s.usingProxy && hasMap && !now.Before(nextProxyProbe) {
				rm = s.readRelayMap()
				s.pruneProbeHistory(rm)
				hasMap = rm != nil
				if hasMap {
					s.runRound(ctx, rm, nil)
					if ctx.Err() != nil {
						return ctx.Err()
					}
					nextProxyProbe = s.clock.Now().Add(ProbeInterval)
				}
			}
		}
	}
}

func (s *Service) nextWake(hasMap bool, nextProxyProbe, lastFailedDownCheck time.Time) (time.Time, bool) {
	var (
		wake time.Time
		ok   bool
	)
	home := s.takeHome()
	if cur, hasCur := s.sel.Current(); hasCur && cur != "" && home.State == HomeStateDown && !home.DownSince.IsZero() && home.DownSince != lastFailedDownCheck {
		wake = home.DownSince.Add(HomeDownFailoverDelay)
		ok = true
	}
	if s.usingProxy && hasMap && !nextProxyProbe.IsZero() {
		if !ok || nextProxyProbe.Before(wake) {
			wake = nextProxyProbe
			ok = true
		}
	}
	return wake, ok
}

func (s *Service) runRound(ctx context.Context, rm *controlv1.RelayMap, stunRTTs map[netip.AddrPort]time.Duration) {
	if rm == nil || len(rm.Relays) == 0 {
		s.applyDecision(s.sel.SetRelayMap(nil))
		return
	}
	var stunByRelay map[string]time.Duration
	if !s.usingProxy {
		stunByRelay = STUNRTTsByRelay(rm, stunRTTs)
	}
	probes := s.runProbes(ctx, rm, stunByRelay)
	if ctx.Err() != nil {
		return
	}
	d := s.sel.EvaluateRound(RoundInput{
		RelayMap:   rm,
		STUN:       stunRTTs,
		Probes:     probes,
		UsingProxy: s.usingProxy,
		Home:       s.takeHome(),
	})
	s.applyDecision(d)
}

func (s *Service) runProbes(ctx context.Context, rm *controlv1.RelayMap, stunByRelay map[string]time.Duration) map[string]time.Duration {
	var fn ProbeFunc
	if s.usingProxy {
		// AB-10: never use direct TCP when a proxy is configured.
		fn = s.cfg.ProbeProxy
	} else {
		fn = s.cfg.ProbeTCP
	}
	if fn == nil {
		return nil
	}

	now := s.clock.Now()
	var targets []*controlv1.RelayEntry
	for _, entry := range rm.Relays {
		if !s.usingProxy {
			if _, answered := stunByRelay[entry.RelayId]; answered {
				continue
			}
		}
		if last, ok := s.lastProbeAt[entry.RelayId]; ok && now.Sub(last) < ProbeInterval {
			continue
		}
		// Record attempt time before dialing so failed probes also honor ProbeInterval.
		s.lastProbeAt[entry.RelayId] = now
		targets = append(targets, proto.Clone(entry).(*controlv1.RelayEntry))
	}
	if len(targets) == 0 {
		return nil
	}

	workers := len(targets)
	if workers > ProbeConcurrency {
		workers = ProbeConcurrency
	}
	jobs := make(chan *controlv1.RelayEntry, len(targets))
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	var (
		mu      sync.Mutex
		results = make(map[string]time.Duration, len(targets))
		wg      sync.WaitGroup
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for entry := range jobs {
				if ctx.Err() != nil {
					return
				}
				rtt, ok := s.runOneProbe(ctx, fn, entry)
				if ok {
					mu.Lock()
					results[entry.RelayId] = rtt
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil || len(results) == 0 {
		return nil
	}
	return results
}

func (s *Service) runOneProbe(ctx context.Context, fn ProbeFunc, entry *controlv1.RelayEntry) (time.Duration, bool) {
	probeCtx, cancel := context.WithCancel(ctx)
	timer := s.clock.NewTimer(ProbeTimeout)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-timer.C():
			cancel()
		case <-probeCtx.Done():
		}
	}()

	rtt, err := fn(probeCtx, entry)
	timedOut := probeCtx.Err() != nil
	cancel()
	stopTimer(timer)
	<-done

	if err != nil || timedOut || rtt < 0 {
		return 0, false
	}
	return rtt, true
}

func (s *Service) readRelayMap() *controlv1.RelayMap {
	if s.cfg.RelayMaps == nil {
		return nil
	}
	rm := s.cfg.RelayMaps.RelayMap()
	if rm == nil || len(rm.Relays) == 0 {
		return nil
	}
	if controlproto.ValidateRelayMap(rm) != nil {
		return nil
	}
	return proto.Clone(rm).(*controlv1.RelayMap)
}

func (s *Service) pruneProbeHistory(rm *controlv1.RelayMap) {
	if rm == nil || len(rm.Relays) == 0 {
		clear(s.lastProbeAt)
		return
	}
	keep := make(map[string]struct{}, len(rm.Relays))
	for _, entry := range rm.Relays {
		keep[entry.RelayId] = struct{}{}
	}
	for id := range s.lastProbeAt {
		if _, ok := keep[id]; !ok {
			delete(s.lastProbeAt, id)
		}
	}
}

func (s *Service) takeSTUN() map[netip.AddrPort]time.Duration {
	s.inputMu.Lock()
	rtts := s.lastSTUN
	s.lastSTUN = nil
	s.inputMu.Unlock()
	return rtts
}

func (s *Service) takeHome() HomeConnState {
	s.inputMu.Lock()
	h := s.home
	s.inputMu.Unlock()
	return h
}

func (s *Service) applyDecision(d Decision) {
	s.curMu.Lock()
	s.current = d.RelayID
	s.curMu.Unlock()
	if d.Changed {
		// Previous home's connection state does not apply to the newly selected relay.
		s.inputMu.Lock()
		s.home = HomeConnState{State: HomeStateUnknown}
		s.inputMu.Unlock()
		signal(s.changes)
	}
	if d.Event.Kind != EventNone {
		s.emit(d.Event)
	}
}

func (s *Service) emit(ev Event) {
	if s.cfg.Logger != nil {
		s.cfg.Logger.Info(ev.Category,
			slog.String("category", ev.Category),
			slog.String("action", string(ev.Kind)),
		)
	}
	if s.cfg.OnEvent != nil {
		s.cfg.OnEvent(ev)
	}
}

func makeProxyProbe(proxy *control.ProxyConfig, now func() time.Time) ProbeFunc {
	return func(ctx context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
		if err := controlproto.ValidateRelayEntry(entry); err != nil {
			return 0, err
		}
		target := net.JoinHostPort(entry.Hostname, strconv.Itoa(int(entry.TcpPort)))
		start := now()
		conn, err := control.DialHTTPConnect(ctx, proxy, target)
		if err != nil {
			return 0, err
		}
		rtt := now().Sub(start)
		_ = conn.Close()
		return rtt, nil
	}
}

func makeTCPProbe(now func() time.Time) ProbeFunc {
	return func(ctx context.Context, entry *controlv1.RelayEntry) (time.Duration, error) {
		if err := controlproto.ValidateRelayEntry(entry); err != nil {
			return 0, err
		}
		port := strconv.Itoa(int(entry.TcpPort))
		d := bypass.Dialer(0)
		start := now()
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(entry.Hostname, port))
		if err == nil {
			rtt := now().Sub(start)
			_ = conn.Close()
			return rtt, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		for _, addr := range entry.Addresses {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			start = now()
			conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(addr, port))
			if err == nil {
				rtt := now().Sub(start)
				_ = conn.Close()
				return rtt, nil
			}
		}
		return 0, err
	}
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) NewTimer(d time.Duration) stunclient.Timer {
	return realTimer{t: time.NewTimer(d)}
}

type realTimer struct {
	t *time.Timer
}

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realTimer) Stop() bool                 { return r.t.Stop() }

func stopTimer(t stunclient.Timer) {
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

func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
