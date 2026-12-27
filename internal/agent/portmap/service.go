package portmap

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/candidateaddr"
	"github.com/zed378/zedhub/internal/diag"
)

// Service timing (ADR-187, initial values).
const (
	checkInterval  = 30 * time.Second // looks for a new gateway or own address
	minRenewal     = time.Minute
	attemptTimeout = 20 * time.Second
	deleteTimeout  = 2 * time.Second
	minAttemptGap  = 10 * time.Second
	minBackoff     = time.Minute
	maxBackoff     = 30 * time.Minute
)

// Reason is a fixed event category.
type Reason string

// Reasons of the port_mapping event.
const (
	ReasonActive     Reason = "active"
	ReasonNotOffered Reason = "not_offered"
	ReasonRefused    Reason = "refused"
	ReasonUnusable   Reason = "unusable"
	ReasonLost       Reason = "lost"
	ReasonRemoved    Reason = "removed"
)

var (
	// ErrAlreadyRunning is returned when Run is called while another Run is active.
	ErrAlreadyRunning = errors.New("portmap: service already running")

	prefixCGNAT = netip.MustParsePrefix("100.64.0.0/10")
)

// Gateway is the default router and the own address on its link.
type Gateway struct {
	Addr, Source netip.Addr
}

// String redacts both addresses (AB-21).
func (Gateway) String() string { return diag.Redacted }

// LogValue redacts both addresses (AB-21).
func (Gateway) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// Config connects the service to the host. Callbacks must not block.
type Config struct {
	Clients []Client // in the order in which they are tried
	Gateway func() (Gateway, bool)
	Port    func() uint16 // WireGuard UDP port; 0 while the socket is closed
	Overlay func() []netip.Prefix
	// OnMapped reports the mapped address and the end of its lease. An invalid
	// address means that there is no mapping.
	OnMapped func(netip.AddrPort, time.Time)
	OnEvent  func(Protocol, Reason)
}

// String redacts the configuration (AB-21).
func (Config) String() string { return "portmap-config" }

// LogValue redacts the configuration (AB-21).
func (Config) LogValue() slog.Value { return slog.StringValue("portmap-config") }

// DefaultClients returns all protocols in the order of ADR-187.
func DefaultClients() []Client {
	return []Client{NewPCP(0), NewNATPMP(0), NewUPnP(netip.AddrPort{})}
}

type currentMapping struct {
	proto Protocol
	ext   netip.AddrPort
	until time.Time
}

// Service keeps at most one mapping for the WireGuard port. A failure only means
// that there is no extra candidate (AB-10).
type Service struct {
	cfg     Config
	running atomic.Bool
	wake    chan struct{} // capacity 1
	moved   atomic.Bool   // the host changed network since the last look
	current atomic.Pointer[currentMapping]
}

// New constructs a Service without starting anything.
func New(cfg Config) *Service {
	return &Service{cfg: cfg, wake: make(chan struct{}, 1)}
}

// Current returns the active mapping of the router (ADR-187).
func (s *Service) Current() (Protocol, netip.AddrPort, bool) {
	if s == nil || !s.running.Load() {
		return ProtocolNone, netip.AddrPort{}, false
	}
	cur := s.current.Load()
	if cur == nil || !cur.ext.IsValid() || !time.Now().Before(cur.until) {
		return ProtocolNone, netip.AddrPort{}, false
	}
	return cur.proto, cur.ext, true
}

// NotifyBindChanged asks for a check of the port and the gateway. It never blocks.
func (s *Service) NotifyBindChanged() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// NetworkChanged asks for a new mapping even when gateway and own address look the
// same, because another router can use the same addresses (ADR-189).
func (s *Service) NetworkChanged() {
	s.moved.Store(true)
	s.NotifyBindChanged()
}

// target is what a mapping is made for. A change makes the mapping useless.
type target struct {
	gw   Gateway
	port uint16
}

type session struct {
	target  target
	nonce   [12]byte
	client  Client // set while a mapping is active
	ext     netip.AddrPort
	until   time.Time
	next    time.Time // next attempt or renewal
	backoff time.Duration
	failure Reason // last reported failure
}

func (st *session) request() Request {
	return Request{Gateway: st.target.gw.Addr, Source: st.target.gw.Source, Port: st.target.port, External: st.ext, Nonce: st.nonce}
}

// Run keeps the mapping until ctx ends, then deletes it. It starts no goroutine.
func (s *Service) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return ErrAlreadyRunning
	}
	defer s.running.Store(false)

	st := &session{}
	defer func() {
		s.remove(ctx, st)
		s.current.Store(nil)
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var lastAttempt time.Time
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		moved := s.moved.Swap(false)
		if t := s.currentTarget(); moved || t != st.target {
			s.remove(ctx, st)
			*st = session{target: t}
			_, _ = rand.Read(st.nonce[:]) // never fails
			if !lastAttempt.IsZero() {
				st.next = lastAttempt.Add(minAttemptGap)
			}
		}
		now := time.Now()
		if st.client != nil && !now.Before(st.until) {
			protocol := st.client.Protocol()
			st.client, st.ext = nil, netip.AddrPort{}
			s.current.Store(nil)
			s.cfg.OnMapped(netip.AddrPort{}, time.Time{})
			s.fail(st, protocol, ReasonLost)
		}
		wait := checkInterval
		if st.target.port != 0 {
			if !now.Before(st.next) {
				if st.client != nil {
					s.renew(ctx, st)
				} else {
					s.try(ctx, st)
				}
				lastAttempt = time.Now()
				continue
			}
			wait = min(wait, st.next.Sub(now))
			if st.client != nil {
				wait = min(wait, st.until.Sub(now))
			}
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-timer.C:
		}
	}
}

// currentTarget is the zero value when no mapping can help.
func (s *Service) currentTarget() target {
	port := s.cfg.Port()
	if port == 0 {
		return target{}
	}
	gw, ok := s.cfg.Gateway()
	// A public own address needs no mapping.
	if !ok || !gw.Addr.Is4() || !gw.Source.Is4() || (!gw.Source.IsPrivate() && !prefixCGNAT.Contains(gw.Source)) {
		return target{}
	}
	return target{gw: gw, port: port}
}

func (s *Service) try(ctx context.Context, st *session) {
	attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	for _, c := range s.cfg.Clients {
		m, err := c.Map(attempt, st.request())
		if ctx.Err() != nil {
			// The router may have granted a request whose answer was not read.
			s.unmap(ctx, c, st.request())
			return
		}
		if errors.Is(err, ErrRefused) {
			s.fail(st, c.Protocol(), ReasonRefused)
			return
		}
		if err == nil {
			s.accept(ctx, st, c, m)
			return
		}
	}
	s.fail(st, ProtocolNone, ReasonNotOffered)
}

func (s *Service) renew(ctx context.Context, st *session) {
	attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	m, err := st.client.Map(attempt, st.request())
	if ctx.Err() != nil {
		return // Run deletes the mapping
	}
	if err != nil {
		// The mapping works until its lease ends, so try again before that.
		now := time.Now()
		st.next = now.Add(max(st.until.Sub(now)/2, minRenewal))
		return
	}
	s.accept(ctx, st, st.client, m)
}

func (s *Service) accept(ctx context.Context, st *session, c Client, m Mapping) {
	if !s.usable(m.External) {
		r := st.request()
		r.External = m.External
		s.unmap(ctx, c, r)
		if st.client != nil {
			st.client, st.ext = nil, netip.AddrPort{}
			s.current.Store(nil)
			s.cfg.OnMapped(netip.AddrPort{}, time.Time{})
		}
		s.fail(st, c.Protocol(), ReasonUnusable)
		return
	}
	now := time.Now()
	isNew := st.client == nil
	st.client, st.ext, st.until = c, m.External, now.Add(m.Lease)
	st.next = now.Add(max(m.Lease/2, minRenewal))
	st.backoff, st.failure = 0, ""
	s.current.Store(&currentMapping{proto: c.Protocol(), ext: st.ext, until: st.until})
	s.cfg.OnMapped(st.ext, st.until)
	if isNew {
		s.cfg.OnEvent(c.Protocol(), ReasonActive)
	}
}

// usable refuses addresses that peers cannot reach or may not probe (AB-07). A
// private one means that another NAT follows.
func (s *Service) usable(ext netip.AddrPort) bool {
	a := ext.Addr()
	return a.Is4() && !a.IsPrivate() && !prefixCGNAT.Contains(a) && candidateaddr.Check(ext, s.cfg.Overlay()...) == nil
}

func (s *Service) fail(st *session, p Protocol, r Reason) {
	st.backoff = min(max(st.backoff*2, minBackoff), maxBackoff)
	st.next = time.Now().Add(st.backoff)
	if st.failure != r {
		st.failure = r
		s.cfg.OnEvent(p, r)
	}
}

func (s *Service) remove(ctx context.Context, st *session) {
	if st.client == nil {
		return
	}
	// Peers must stop learning the address before the router stops forwarding.
	s.current.Store(nil)
	s.cfg.OnMapped(netip.AddrPort{}, time.Time{})
	s.unmap(ctx, st.client, st.request())
	s.cfg.OnEvent(st.client.Protocol(), ReasonRemoved)
	st.client = nil
}

// unmap also works after ctx ended. A failed deletion leaves the mapping until
// its lease ends.
func (s *Service) unmap(ctx context.Context, c Client, r Request) {
	del, cancel := context.WithTimeout(context.WithoutCancel(ctx), deleteTimeout)
	defer cancel()
	_ = c.Unmap(del, r)
}
