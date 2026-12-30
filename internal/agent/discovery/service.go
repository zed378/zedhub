package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/candidate"
	"github.com/zed378/zedhub/internal/agent/stunclient"
)

// LocalRefreshInterval is the cadence for re-scanning host interfaces for local
// candidate addresses (P2-01 section 12, initial value).
const LocalRefreshInterval = 30 * time.Second

// ErrAlreadyRunning is returned when Run is called while another Run is active.
var ErrAlreadyRunning = errors.New("discovery: service already running")

// Config configures a discovery Service. Omitted fields fall back to safe
// defaults so discovery never blocks or ends the agent (AB-10, Q-P201-1).
type Config struct {
	// Bind returns the active shared WireGuard UDP bind, or nil if absent.
	Bind func() STUNBind
	// RelayMaps returns the current netmap relay map, or nil when absent/expired.
	RelayMaps RelayMapReader
	// Interfaces supplies host interfaces for local candidate scanning.
	// Defaults to candidate.NetInterfaceProvider{}.
	Interfaces candidate.InterfaceProvider
	// OverlayInterface is the managed overlay interface name excluded from
	// local candidates (P2-01 section 12).
	OverlayInterface func() string
	// OverlayAddrs returns the node's own assigned overlay addresses excluded
	// from local candidates (P2-01 section 12).
	OverlayAddrs func() []netip.Addr
	// Clock provides monotonic time and timers. Defaults to time.Now / time.NewTimer.
	Clock stunclient.Clock
	// OnRound is called once after every completed STUN round with a copy of
	// stunclient.Snapshot.LastRTTs (an empty map when no server answered). It
	// must not block, and is never called under a lock or after Run returns.
	OnRound func(map[netip.AddrPort]time.Duration)
	// AllowLoopbackMappedForTest permits loopback XOR-MAPPED-ADDRESS values in
	// tests. Production callers must leave this false (P2-01 section 13).
	AllowLoopbackMappedForTest bool
}

// String redacts interface names and addresses (AB-21).
func (Config) String() string { return "discovery-config" }

// LogValue redacts interface names and addresses (AB-21).
func (Config) LogValue() slog.Value { return slog.StringValue("discovery-config") }

// Service owns STUN discovery, the volatile candidate inventory, and periodic
// local interface scanning. It never publishes, persists, or logs candidate
// addresses, and never touches WireGuard peers, the filter, the gate, or the
// control session (P2-01, AB-10, AB-21).
type Service struct {
	cfg        Config
	interfaces candidate.InterfaceProvider
	clock      stunclient.Clock
	inv        *candidate.Inventory

	running     atomic.Bool
	mapChanged  chan struct{} // capacity 1; coalesced
	bindChanged chan struct{} // capacity 1; coalesced
	netChanged  chan struct{} // capacity 1; coalesced

	mu      sync.Mutex
	adapter *BindAdapter
	active  *activeRun
}

// New constructs a discovery Service.
func New(cfg Config) *Service {
	ifaces := cfg.Interfaces
	if isNilValue(ifaces) {
		ifaces = candidate.NetInterfaceProvider{}
	}
	clk := cfg.Clock
	if isNilValue(clk) {
		clk = realClock{}
	}
	return &Service{
		cfg:         cfg,
		interfaces:  ifaces,
		clock:       clk,
		inv:         candidate.New(clk.Now),
		mapChanged:  make(chan struct{}, 1),
		bindChanged: make(chan struct{}, 1),
		netChanged:  make(chan struct{}, 1),
	}
}

// Snapshot returns the current active candidate inventory snapshot.
func (s *Service) Snapshot() candidate.Snapshot {
	return s.inv.Snapshot()
}

// Changes returns the inventory's capacity-1 coalesced change signal.
// Intended for a single consumer.
func (s *Service) Changes() <-chan struct{} {
	return s.inv.Changes()
}

// SetMapped sets the address that the local router forwards to this node until
// expires; an invalid address clears it (ADR-187).
func (s *Service) SetMapped(addr netip.AddrPort, expires time.Time) {
	s.inv.SetMapped(addr, expires)
}

// NotifyRelayMapChanged signals that the underlying RelayMapReader may have changed.
// It never blocks and coalesces bursts.
func (s *Service) NotifyRelayMapChanged() {
	select {
	case s.mapChanged <- struct{}{}:
	default:
	}
}

// NotifyBindChanged signals that the underlying STUNBind may have opened,
// closed, or been replaced. It never blocks and coalesces bursts.
func (s *Service) NotifyBindChanged() {
	s.mu.Lock()
	a := s.adapter
	s.mu.Unlock()
	if a != nil {
		a.NotifyBindChanged()
	}
	select {
	case s.bindChanged <- struct{}{}:
	default:
	}
}

// NetworkChanged drops the addresses of the old network and looks for new ones at
// once (ADR-189). It never blocks and coalesces bursts.
func (s *Service) NetworkChanged() {
	s.inv.DropReflexive()
	select {
	case s.netChanged <- struct{}{}:
	default:
	}
}

// String redacts all candidate addresses, ports, interfaces, and relay IDs (AB-21).
func (s *Service) String() string {
	snap := s.inv.Snapshot()
	return fmt.Sprintf("discovery-service(running=%t,version=%d,count=%d)", s.running.Load(), snap.Version, len(snap.Candidates))
}

// LogValue emits only sanitized lifecycle metadata (AB-21).
func (s *Service) LogValue() slog.Value {
	snap := s.inv.Snapshot()
	return slog.GroupValue(
		slog.Bool("running", s.running.Load()),
		slog.Uint64("version", snap.Version),
		slog.Int("count", len(snap.Candidates)),
	)
}

// Run executes discovery until ctx is cancelled. At most one Run may be active
// at a time; all owned goroutines are joined before Run returns, and no STUN
// send starts after ctx ends.
func (s *Service) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer s.running.Store(false)

	if err := ctx.Err(); err != nil {
		return err
	}

	// Drain any notifications queued before this Run started so the initial
	// scan and cycle establish the baseline cleanly.
	drainSignal(s.mapChanged)
	drainSignal(s.bindChanged)
	drainSignal(s.netChanged)

	runCtx, cancel := context.WithCancel(ctx)
	adapter := NewBindAdapter(s.cfg.Bind)
	source := NewRelayMapSource(s.cfg.RelayMaps)
	transport := &serviceTransport{
		ctx:        runCtx,
		adapter:    adapter,
		reader:     s.cfg.RelayMaps,
		onMapEmpty: s.NotifyRelayMapChanged,
	}

	rs := newActiveRun()
	trackedSource := &roundTrackingSource{
		inner: s.cfg.RelayMaps,
		rs:    rs,
	}
	onRound := func(rtts map[netip.AddrPort]time.Duration) {
		rs.finishRound()
		if s.cfg.OnRound != nil {
			s.cfg.OnRound(rtts)
		}
	}

	opts := []stunclient.Option{
		stunclient.WithClock(s.clock),
		stunclient.WithObserver(inventoryObserver{inv: s.inv}),
		stunclient.WithOnRound(onRound),
	}
	if s.cfg.AllowLoopbackMappedForTest {
		opts = append(opts, stunclient.WithAllowLoopbackMappedForTest())
	}
	client, err := stunclient.New(transport, trackedSource, opts...)
	if err != nil {
		cancel()
		return err
	}
	rs.client = client

	s.mu.Lock()
	s.adapter = adapter
	s.active = rs
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.adapter = nil
		s.active = nil
		s.mu.Unlock()
		rs.close()
	}()

	s.refreshLocal(adapter.Port())
	initialTargets := source.STUNServers()
	initialNow := s.clock.Now()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		_ = adapter.runPump(runCtx, s.clock)
	}()
	go func() {
		defer wg.Done()
		_ = client.Run(runCtx)
	}()
	go func() {
		defer wg.Done()
		s.runRefreshLoop(runCtx, client, adapter, source, initialTargets, initialNow)
	}()

	<-runCtx.Done()
	adapter.stopped.Store(true)
	cancel()
	wg.Wait()
	return ctx.Err()
}

func (s *Service) runRefreshLoop(
	ctx context.Context,
	client *stunclient.Client,
	adapter *BindAdapter,
	source *RelayMapSource,
	lastTargets []netip.AddrPort,
	lastTrigger time.Time,
) {
	var timer stunclient.Timer
	defer func() { stopTimer(timer) }()

	nextLocal := lastTrigger.Add(LocalRefreshInterval)
	triggerPending := false

	checkMap := func(now time.Time) {
		targets := source.STUNServers()
		if slices.Equal(targets, lastTargets) {
			return
		}
		lastTargets = targets
		if now.Sub(lastTrigger) >= stunclient.MinTriggerInterval {
			lastTrigger = now
			triggerPending = false
			client.Trigger()
			return
		}
		triggerPending = true
	}

	for {
		if ctx.Err() != nil {
			return
		}

		now := s.clock.Now()
		wake := nextLocal
		if triggerPending {
			due := lastTrigger.Add(stunclient.MinTriggerInterval)
			if due.Before(wake) {
				wake = due
			}
		}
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

		select {
		case <-ctx.Done():
			return
		case <-s.bindChanged:
			adapter.NotifyBindChanged()
			s.refreshLocal(adapter.Port())
		case <-s.netChanged:
			// The client keeps its own minimum distance between cycles.
			client.Trigger()
			lastTrigger, triggerPending = s.clock.Now(), false
			// Again, because an answer to the old address may have come in between.
			s.inv.DropReflexive()
			s.refreshLocal(adapter.Port())
		case <-s.mapChanged:
			checkMap(s.clock.Now())
		case <-timer.C():
			now = s.clock.Now()
			if triggerPending && now.Sub(lastTrigger) >= stunclient.MinTriggerInterval {
				lastTrigger = now
				triggerPending = false
				client.Trigger()
			}
			if !now.Before(nextLocal) {
				s.refreshLocal(adapter.Port())
				checkMap(now)
				nextLocal = now.Add(LocalRefreshInterval)
			}
		}
	}
}

func (s *Service) refreshLocal(port uint16) {
	if port == 0 {
		s.inv.SetLocal(nil, 0)
		return
	}
	var overlayAddrs []netip.Addr
	if s.cfg.OverlayAddrs != nil {
		overlayAddrs = s.cfg.OverlayAddrs()
	}
	var overlayName string
	if s.cfg.OverlayInterface != nil {
		overlayName = s.cfg.OverlayInterface()
	}
	addrs, _, err := candidate.LocalAddresses(s.interfaces, candidate.Exclude{
		OverlayInterface: overlayName,
		OverlayAddrs:     overlayAddrs,
	})
	if err != nil {
		// Discovery failures never end Run and never leak raw OS errors (AB-10, AB-21).
		return
	}
	s.inv.SetLocal(addrs, port)
}

type serviceTransport struct {
	ctx        context.Context
	adapter    *BindAdapter
	reader     RelayMapReader
	onMapEmpty func()
}

func (t *serviceTransport) SendSTUN(dst netip.AddrPort, packet []byte) error {
	if t.ctx.Err() != nil {
		return ErrStopped
	}
	// Refuse sends immediately if the netmap view expired between cycles.
	if !isNilValue(t.reader) && t.reader.RelayMap() == nil {
		if t.onMapEmpty != nil {
			t.onMapEmpty()
		}
		return ErrNoRelayMap
	}
	if t.ctx.Err() != nil {
		return ErrStopped
	}
	return t.adapter.SendSTUN(dst, packet)
}

func (t *serviceTransport) STUNPackets() <-chan stunclient.Packet {
	return t.adapter.STUNPackets()
}

type inventoryObserver struct {
	inv *candidate.Inventory
}

func (o inventoryObserver) ObserveReflexive(addr, server netip.AddrPort) {
	o.inv.ObserveReflexive(addr, server)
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

func drainSignal(ch <-chan struct{}) {
	select {
	case <-ch:
	default:
	}
}
