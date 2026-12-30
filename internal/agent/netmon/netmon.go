// Package netmon watches host addresses and default routes and reports network
// changes that may break existing connections (P2-09, ADR-189).
package netmon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/diag"
)

// Timing and bound defaults from P2-09 sections 07 and 11 (initial values).
const (
	quietTime          = 250 * time.Millisecond
	maxQuietWait       = time.Second
	checkInterval      = 5 * time.Second
	minInterval        = 2 * time.Second
	retryDelay         = 5 * time.Second
	sourceProbeTimeout = 100 * time.Millisecond
	defaultProbePort   = 9

	maxInterfaces = 256
	maxAddresses  = 1024
	maxRemoved    = 1024
	eventBufSize  = 64
)

var (
	errAlreadyRunning = errors.New("netmon: monitor already running")
	errNilContext     = errors.New("netmon: nil context")
	errInterfaceEnum  = errors.New("netmon: interface enumeration failed")
	errInvalidAddr    = errors.New("netmon: invalid address")
	errSourceProbe    = errors.New("netmon: source address probe failed")
)

// Change describes a detected network change. Its fields are unexported and
// always format as redacted so addresses never reach logs (AB-21).
type Change struct {
	removed    map[netip.Addr]struct{}
	overflow   bool
	sourceAddr func(ctx context.Context, remote netip.AddrPort) (netip.Addr, error)
}

func (Change) String() string             { return diag.Redacted }
func (Change) GoString() string           { return diag.Redacted }
func (Change) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (Change) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

// Affected reports whether a connection cannot be trusted to work any more
// (P2-09 section 08): its local address was removed since the last reaction
// (also when it is back), or the host would now use another source address for
// remote. Non-IP or unparsable addresses return true.
func (c Change) Affected(local, remote net.Addr) bool {
	localIP, _, ok := parseNetAddr(local)
	if !ok {
		return true
	}
	remoteIP, remotePort, ok := parseNetAddr(remote)
	if !ok {
		return true
	}
	if c.overflow {
		return true
	}
	if _, removed := c.removed[localIP]; removed {
		return true
	}
	if c.sourceAddr == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), sourceProbeTimeout)
	defer cancel()
	src, err := c.sourceAddr(ctx, netip.AddrPortFrom(remoteIP, remotePort))
	if err != nil || !src.IsValid() {
		return true
	}
	return src.Unmap() != localIP
}

// Config configures a Monitor.
type Config struct {
	Overlay    func() string // the interface to ignore, as the system calls it now
	OnChange   func(Change)  // called from Run, never concurrently, never with a lock held
	OnDegraded func()        // kernel notifications lost or unavailable; at most once until they work again
}

// Monitor watches host addresses and default routes and calls Config.OnChange
// on meaningful changes.
type Monitor struct {
	cfg     Config
	running atomic.Bool

	// Injectable hooks for tests.
	readState    func(overlay string) (netState, error)
	watch        func(ctx context.Context, out chan<- netlinkEvent)
	overlayIndex func(name string) (uint32, bool)
	sourceAddr   func(ctx context.Context, remote netip.AddrPort) (netip.Addr, error)
}

// New returns a Monitor using platform defaults.
func New(cfg Config) *Monitor {
	return &Monitor{
		cfg:          cfg,
		readState:    defaultReadState,
		watch:        defaultWatch,
		overlayIndex: defaultOverlayIndex,
		sourceAddr:   dialSourceAddr,
	}
}

type eventKind uint8

const (
	eventNotify eventKind = iota
	eventLost
	eventError
)

type netlinkEvent struct {
	kind    eventKind
	isAddr  bool
	isDel   bool
	ifIndex uint32
	addr    netip.Addr
}

type defaultRoute struct {
	iface   string
	gateway netip.Addr
}

func (defaultRoute) String() string             { return diag.Redacted }
func (defaultRoute) GoString() string           { return diag.Redacted }
func (defaultRoute) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (defaultRoute) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type netState struct {
	addrs map[netip.Addr]struct{}
	v4    defaultRoute
	v6    defaultRoute
}

func (netState) String() string             { return diag.Redacted }
func (netState) GoString() string           { return diag.Redacted }
func (netState) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }
func (netState) LogValue() slog.Value       { return slog.StringValue(diag.Redacted) }

type overlayTracker struct {
	name    func() string
	lookup  func(string) (uint32, bool)
	lastIdx uint32
}

// isOverlayAddr reports whether an address notification belongs to the overlay
// interface, accounting for disappearance (trailing delete) and re-creation
// under a new index.
func (o *overlayTracker) isOverlayAddr(ev netlinkEvent) bool {
	name := overlayName(o.name)
	if name == "" || !ev.isAddr {
		return false
	}
	curIdx, exists := o.lookup(name)
	if exists {
		o.lastIdx = curIdx
		return ev.ifIndex == curIdx
	}
	if o.lastIdx != 0 && ev.ifIndex == o.lastIdx {
		if ev.isDel {
			return true
		}
		// A new address on the vanished overlay's old index means another
		// interface now owns it.
		o.lastIdx = 0
	}
	return false
}

type runner struct {
	m        *Monitor
	overlay  overlayTracker
	degraded bool

	hasBaseline            bool
	delivered              netState
	lastSeen               netState
	pendingRemoved         map[netip.Addr]struct{}
	pendingRemovedOverflow bool
	pendingChange          bool
	hasLastCall            bool
	lastCall               time.Time

	quietTimer    *time.Timer
	maxWaitTimer  *time.Timer
	cooldownTimer *time.Timer
}

// Run monitors the host network until ctx ends. Only one Run may be active on a
// Monitor at a time. Run joins all goroutines it starts before returning.
func (m *Monitor) Run(ctx context.Context) error {
	if ctx == nil {
		return errNilContext
	}
	if !m.running.CompareAndSwap(false, true) {
		return errAlreadyRunning
	}
	defer m.running.Store(false)

	if err := ctx.Err(); err != nil {
		return err
	}

	events := make(chan netlinkEvent, eventBufSize)
	watchCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		m.watch(watchCtx, events)
	}()
	// LIFO: cancel watcher, wait for it to exit, then release running flag.
	defer wg.Wait()
	defer cancel()

	r := &runner{
		m: m,
		overlay: overlayTracker{
			name:   m.cfg.Overlay,
			lookup: m.overlayIndex,
		},
	}
	defer r.stopAllTimers()

	// Read baseline after opening the watcher so changes during startup are queued.
	r.compare(time.Now())

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev := <-events:
			r.handleEvent(ev)
		case <-timerChan(r.quietTimer):
			stopTimer(&r.quietTimer)
			stopTimer(&r.maxWaitTimer)
			r.compare(time.Now())
		case <-timerChan(r.maxWaitTimer):
			stopTimer(&r.quietTimer)
			stopTimer(&r.maxWaitTimer)
			r.compare(time.Now())
		case <-timerChan(r.cooldownTimer):
			stopTimer(&r.cooldownTimer)
			stopTimer(&r.quietTimer)
			stopTimer(&r.maxWaitTimer)
			r.compare(time.Now())
		case <-ticker.C:
			r.compare(time.Now())
		}
	}
}

func (r *runner) stopAllTimers() {
	stopTimer(&r.quietTimer)
	stopTimer(&r.maxWaitTimer)
	stopTimer(&r.cooldownTimer)
}

func (r *runner) reportDegraded() {
	if r.degraded {
		return
	}
	r.degraded = true
	if r.m.cfg.OnDegraded != nil {
		r.m.cfg.OnDegraded()
	}
}

func (r *runner) addRemoved(addr netip.Addr) {
	if !r.hasBaseline || !isTrackedAddr(addr) || r.pendingRemovedOverflow {
		return
	}
	norm := addr.Unmap()
	if r.pendingRemoved == nil {
		r.pendingRemoved = make(map[netip.Addr]struct{})
	}
	if _, exists := r.pendingRemoved[norm]; exists {
		return
	}
	if len(r.pendingRemoved) >= maxRemoved {
		r.pendingRemovedOverflow = true
		return
	}
	r.pendingRemoved[norm] = struct{}{}
}

func (r *runner) handleEvent(ev netlinkEvent) {
	switch ev.kind {
	case eventLost, eventError:
		r.reportDegraded()
		stopTimer(&r.quietTimer)
		stopTimer(&r.maxWaitTimer)
		r.compare(time.Now())
	case eventNotify:
		r.degraded = false
		if r.overlay.isOverlayAddr(ev) {
			return
		}
		if ev.isAddr && ev.isDel {
			r.addRemoved(ev.addr)
		}
		r.scheduleQuiet()
	}
}

func (r *runner) scheduleQuiet() {
	if r.quietTimer == nil {
		r.quietTimer = time.NewTimer(quietTime)
	} else {
		r.quietTimer.Reset(quietTime)
	}
	if r.maxWaitTimer == nil {
		r.maxWaitTimer = time.NewTimer(maxQuietWait)
	}
}

func (r *runner) scheduleCooldown(now time.Time) {
	wait := r.lastCall.Add(minInterval).Sub(now)
	if wait <= 0 {
		wait = 0
	}
	if r.cooldownTimer == nil {
		r.cooldownTimer = time.NewTimer(wait)
	} else {
		r.cooldownTimer.Reset(wait)
	}
}

func overlayName(name func() string) string {
	if name == nil {
		return ""
	}
	return name()
}

func (r *runner) compare(now time.Time) {
	cur, err := r.m.readState(overlayName(r.m.cfg.Overlay))
	if err != nil {
		// A failed read is no change; only flush a change already confirmed earlier.
		if r.pendingChange && (!r.hasLastCall || now.Sub(r.lastCall) >= minInterval) {
			r.emit(now, r.lastSeen)
		}
		return
	}

	if !r.hasBaseline {
		r.hasBaseline = true
		r.delivered = cloneState(cur)
		r.lastSeen = cloneState(cur)
		return
	}

	for addr := range r.lastSeen.addrs {
		if _, still := cur.addrs[addr]; !still {
			r.addRemoved(addr)
		}
	}
	r.lastSeen = cloneState(cur)

	changed := !equalState(cur, r.delivered) || len(r.pendingRemoved) > 0 || r.pendingRemovedOverflow
	if !changed {
		r.pendingChange = false
		stopTimer(&r.cooldownTimer)
		return
	}

	if r.hasLastCall && now.Sub(r.lastCall) < minInterval {
		r.pendingChange = true
		if r.cooldownTimer == nil {
			r.scheduleCooldown(now)
		}
		return
	}

	r.emit(now, cur)
}

func (r *runner) emit(now time.Time, newDelivered netState) {
	removed := r.pendingRemoved
	overflow := r.pendingRemovedOverflow
	r.pendingRemoved = nil
	r.pendingRemovedOverflow = false
	r.pendingChange = false
	r.delivered = cloneState(newDelivered)
	r.hasLastCall = true
	r.lastCall = now
	stopTimer(&r.cooldownTimer)

	if r.m.cfg.OnChange != nil {
		r.m.cfg.OnChange(Change{
			removed:    removed,
			overflow:   overflow,
			sourceAddr: r.m.sourceAddr,
		})
	}
}

func equalState(a, b netState) bool {
	return a.v4 == b.v4 && a.v6 == b.v6 && maps.Equal(a.addrs, b.addrs)
}

func cloneState(s netState) netState {
	var addrs map[netip.Addr]struct{}
	if len(s.addrs) > 0 {
		addrs = maps.Clone(s.addrs)
	}
	return netState{addrs: addrs, v4: s.v4, v6: s.v6}
}

func timerChan(t *time.Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

func stopTimer(t **time.Timer) {
	if *t != nil {
		(*t).Stop()
		*t = nil
	}
}

func isTrackedAddr(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	return !a.IsUnspecified() &&
		!a.IsLoopback() &&
		!a.IsLinkLocalUnicast() &&
		!a.IsLinkLocalMulticast() &&
		!a.IsMulticast()
}

func readHostAddrs(overlay string) (map[netip.Addr]struct{}, error) {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil, errInterfaceEnum
	}
	addrs := make(map[netip.Addr]struct{})
	scanned := 0
	for i, raw := range rawIfaces {
		if i >= maxInterfaces {
			break
		}
		if raw.Flags&net.FlagUp == 0 || raw.Flags&net.FlagLoopback != 0 {
			continue
		}
		if overlay != "" && raw.Name == overlay {
			continue
		}
		rawAddrs, err := raw.Addrs()
		if err != nil {
			// Treat a partial enumeration failure as a failed state read so a
			// vanishing interface does not appear as removed host addresses.
			return nil, errInterfaceEnum
		}
		for _, ra := range rawAddrs {
			if scanned >= maxAddresses {
				return addrs, nil
			}
			scanned++
			a, ok := addrFromInterfaceAddr(ra)
			if !ok || !isTrackedAddr(a) {
				continue
			}
			addrs[a.Unmap()] = struct{}{}
		}
	}
	return addrs, nil
}

func addrFromInterfaceAddr(ra net.Addr) (netip.Addr, bool) {
	switch v := ra.(type) {
	case *net.IPNet:
		return netip.AddrFromSlice(v.IP)
	case *net.IPAddr:
		return netip.AddrFromSlice(v.IP)
	default:
		return netip.Addr{}, false
	}
}

func parseNetAddr(a net.Addr) (netip.Addr, uint16, bool) {
	if a == nil {
		return netip.Addr{}, 0, false
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		if v == nil || v.Port < 0 || v.Port > 65535 {
			return netip.Addr{}, 0, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, 0, false
		}
		return ip.Unmap(), uint16(v.Port), true
	case *net.UDPAddr:
		if v == nil || v.Port < 0 || v.Port > 65535 {
			return netip.Addr{}, 0, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, 0, false
		}
		return ip.Unmap(), uint16(v.Port), true
	case *net.IPAddr:
		if v == nil {
			return netip.Addr{}, 0, false
		}
		ip, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Addr{}, 0, false
		}
		return ip.Unmap(), 0, true
	default:
		s := a.String()
		if ap, err := netip.ParseAddrPort(s); err == nil {
			return ap.Addr().Unmap(), ap.Port(), true
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			return ip.Unmap(), 0, true
		}
		return netip.Addr{}, 0, false
	}
}

func dialSourceAddr(ctx context.Context, remote netip.AddrPort) (netip.Addr, error) {
	if !remote.IsValid() {
		return netip.Addr{}, errInvalidAddr
	}
	port := remote.Port()
	if port == 0 {
		port = defaultProbePort
	}
	target := netip.AddrPortFrom(remote.Addr(), port)
	// The question is which address the own connections use, not those of others.
	conn, err := bypass.Dialer(0).DialContext(ctx, "udp", target.String())
	if err != nil {
		// Never wrap OS dial errors: they include addresses and ports (AB-21).
		return netip.Addr{}, errSourceProbe
	}
	defer func() { _ = conn.Close() }()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil {
		return netip.Addr{}, errSourceProbe
	}
	addr, ok := netip.AddrFromSlice(local.IP)
	if !ok {
		return netip.Addr{}, errSourceProbe
	}
	return addr.Unmap(), nil
}
