package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/dns"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	"github.com/zed378/zedhub/internal/dnsconf"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	dnsCheckInterval  = time.Minute     // initial value
	dnsRestoreTimeout = 3 * time.Second // initial value, inside the 10 s shutdown budget
)

// DNS states of "zedhub status" (ADR-209).
const (
	dnsDisabled    = "disabled"    // off for this network
	dnsActive      = "active"      // the host asks the agent
	dnsManual      = "manual"      // dnsMode is "none": the resolver runs, the host is not changed
	dnsExpired     = "expired"     // the lease ended, so no name resolves
	dnsUnavailable = "unavailable" // the host still uses its own resolver only
)

// hostResolver changes and restores the resolver of the host.
type hostResolver interface {
	Apply(context.Context, hostdns.Config) error
	Restore(context.Context) error
	Previous() []netip.AddrPort
	Refresh() error
	Upstreams() []netip.AddrPort
}

type dnsEvents interface {
	DNS(reason string, failed bool)
}

// dnsService keeps the resolver and the DNS setup of the host in line with the
// installed view. Receiver callbacks only store what they want; Run does the
// slow work, so a hanging system command never delays a netmap (AB-05).
type dnsService struct {
	host   hostResolver
	manual bool
	listen netip.AddrPort
	ifname func() string
	events dnsEvents
	check  time.Duration
	wake   chan struct{}
	// previous is a copy, because the host resolver holds its lock during commands.
	previous atomic.Pointer[[]netip.AddrPort]
	// exit holds the resolvers behind the selected exit. While it is set, every
	// query of the host comes here, and none goes to the previous resolvers.
	exit atomic.Pointer[[]netip.AddrPort]

	mu      sync.Mutex
	want    *dns.Config // nil while DNS is off for the network
	expired bool
	moved   bool // the host changed network
	server  *dns.Server
	state   string

	// Only Run and what it calls use these.
	applied  bool // the host may have changed
	modified bool
	reported string
}

func (s *dnsService) setView(view *controlv1.NetmapSnapshot) {
	cfg := dnsConfigOf(view)
	s.mu.Lock()
	s.want, s.expired = cfg, false
	if cfg != nil && s.server != nil {
		s.server.Set(cfg)
	}
	s.mu.Unlock()
	s.signal()
}

// clearNames drops the names at once when the view loses its authority. The
// resolver goes on: queries for internal names must still not leave the host.
func (s *dnsService) clearNames() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.want == nil {
		return
	}
	empty := *s.want
	empty.Hosts = nil
	s.want, s.expired = &empty, true
	if s.server != nil {
		s.server.Set(&empty)
	}
}

// setExit takes over the resolvers behind an exit; none ends it.
func (s *dnsService) setExit(servers []netip.Addr) {
	var next *[]netip.AddrPort
	if len(servers) != 0 {
		list := make([]netip.AddrPort, len(servers))
		for i, a := range servers {
			list[i] = netip.AddrPortFrom(a, 53)
		}
		next = &list
	}
	s.exit.Store(next)
	s.networkChanged() // answers from the other resolvers are not valid here
}

func (s *dnsService) networkChanged() {
	s.mu.Lock()
	s.moved = true
	s.mu.Unlock()
	s.signal()
}

func (s *dnsService) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// status returns the state and the base domain, or nothing while the overlay is
// down.
func (s *dnsService) status() (state, base string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.want == nil {
		return s.state, ""
	}
	if s.expired {
		return dnsExpired, s.want.BaseDomain
	}
	return s.state, s.want.BaseDomain
}

// Run reconciles until ctx ends and then gives the host its own resolver back.
// The installer removes the interface only after that.
func (s *dnsService) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.check)
	defer ticker.Stop()
	for {
		s.reconcile(ctx)
		select {
		case <-ctx.Done():
			s.stop(ctx)
			return nil
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *dnsService) reconcile(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	want, moved := s.want, s.moved
	s.moved = false
	s.mu.Unlock()
	exit := s.exit.Load() != nil
	if want == nil && !exit {
		s.turnOff(ctx)
		return
	}
	if err := s.startServer(); err != nil {
		s.report(dnsUnavailable, "listen_failed", true)
		return
	}
	if s.manual {
		s.report(dnsManual, "active", false)
		return
	}
	s.refresh(moved)
	if s.modified {
		s.report(dnsUnavailable, "modified_externally", true)
		return
	}
	err := s.host.Apply(ctx, hostdns.Config{Interface: s.ifname(), Listen: s.listen, Domains: routingDomains(want, exit)})
	s.storePrevious()
	if !errors.Is(err, hostdns.ErrUnavailable) {
		s.applied = true // also after a failure in the middle
	}
	switch {
	case err == nil:
		s.report(dnsActive, "active", false)
	case ctx.Err() != nil:
	case errors.Is(err, hostdns.ErrUnavailable):
		s.report(dnsUnavailable, "unavailable", true)
	default:
		s.report(dnsUnavailable, "host_failed", true)
	}
}

func (s *dnsService) startServer() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		if s.want == nil {
			s.server.Set(&dns.Config{}) // only an exit still needs the resolver
		}
		return nil
	}
	server, err := dns.New(dns.Options{Listen: s.listen, Previous: s.forwarders, Observe: func(reason string) { s.events.DNS(reason, true) }})
	if err != nil {
		return err
	}
	if s.want != nil {
		server.Set(s.want)
	}
	if err := server.Start(); err != nil {
		return err
	}
	s.server = server
	return nil
}

func (s *dnsService) refresh(moved bool) {
	if s.applied && !s.modified && errors.Is(s.host.Refresh(), hostdns.ErrModified) {
		s.modified = true
	}
	if !moved {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		s.server.Flush()
	}
}

func (s *dnsService) forwarders() []netip.AddrPort {
	if p := s.exit.Load(); p != nil {
		return *p
	}
	return s.previousResolvers()
}

func (s *dnsService) previousResolvers() []netip.AddrPort {
	if p := s.previous.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *dnsService) storePrevious() {
	previous := s.host.Previous()
	s.previous.Store(&previous)
}

// turnOff restores the host first and stops the resolver after that. If the host
// cannot be restored, the resolver keeps forwarding and the next check tries again.
func (s *dnsService) turnOff(ctx context.Context) {
	if !s.restore(ctx) {
		s.report(dnsUnavailable, "restore_failed", true)
		return
	}
	s.closeServer()
	s.report(dnsDisabled, "disabled", false)
}

func (s *dnsService) restore(ctx context.Context) bool {
	if !s.applied {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, dnsRestoreTimeout)
	defer cancel()
	if err := s.host.Restore(ctx); err != nil && !errors.Is(err, hostdns.ErrModified) {
		return false
	}
	s.applied, s.modified = false, false
	return true
}

func (s *dnsService) closeServer() {
	s.mu.Lock()
	server := s.server
	s.server = nil
	s.mu.Unlock()
	if server != nil {
		_ = server.Close()
	}
}

func (s *dnsService) stop(ctx context.Context) {
	if !s.restore(context.WithoutCancel(ctx)) {
		// The backup file stays, so the next start tries again.
		s.events.DNS("restore_failed", true)
	}
	s.closeServer()
	s.reported = ""
	s.mu.Lock()
	defer s.mu.Unlock()
	// A later "zedhub up" must not serve names of this view.
	s.want, s.expired, s.moved, s.state = nil, false, false, ""
}

// report stores the state and writes an event only when something changed.
func (s *dnsService) report(state, reason string, failed bool) {
	s.mu.Lock()
	s.state = state
	s.mu.Unlock()
	if s.reported == reason || s.reported == "" && reason == "disabled" {
		s.reported = reason
		return
	}
	s.reported = reason
	s.events.DNS(reason, failed)
}

// dnsConfigOf reads the names and routes of a validated view. It returns nil if
// DNS is off.
func dnsConfigOf(view *controlv1.NetmapSnapshot) *dns.Config {
	raw := view.GetDnsConfig()
	if raw == nil {
		return nil
	}
	cfg := &dns.Config{BaseDomain: raw.GetBaseDomain(), NetworkName: raw.GetNetworkName()}
	for _, p := range raw.GetOverlayPrefixes() {
		if prefix, err := netip.ParsePrefix(p); err == nil {
			cfg.Overlay = append(cfg.Overlay, prefix)
		}
	}
	for _, r := range raw.GetSplitRoutes() {
		cfg.Routes = append(cfg.Routes, dnsconf.Route{Domain: r.GetDomain(), Servers: slices.Clone(r.GetServers())})
	}
	add := func(name string, addresses []string) {
		host := dns.Host{Name: name}
		for _, a := range addresses {
			// Only assigned addresses: a routed subnet is not an address of the peer.
			if p, err := netip.ParsePrefix(a); err == nil && p.IsSingleIP() {
				host.Addrs = append(host.Addrs, p.Addr())
			}
		}
		if name != "" && len(host.Addrs) > 0 {
			cfg.Hosts = append(cfg.Hosts, host)
		}
	}
	add(view.GetSelf().GetNodeName(), view.GetSelf().GetAddresses())
	for _, p := range view.GetPeers() {
		add(p.GetNodeName(), p.GetAllowedIps())
	}
	return cfg
}

// routingDomains lists what the host must ask the agent for. cfg is nil while DNS
// is off for the network.
func routingDomains(cfg *dns.Config, exit bool) []string {
	var domains []string
	if exit {
		domains = append(domains, ".")
	}
	if cfg == nil {
		return domains
	}
	domains = append(domains, cfg.BaseDomain)
	for _, r := range cfg.Routes {
		domains = append(domains, r.Domain)
	}
	for _, p := range cfg.Overlay {
		domains = append(domains, reverseZone(p))
	}
	return domains
}

// reverseZone returns the smallest reverse zone that covers p. If p does not end
// at a label, the zone is wider, and the resolver forwards the rest of it.
func reverseZone(p netip.Prefix) string {
	var zone strings.Builder
	if p.Addr().Is4() {
		b := p.Addr().As4()
		for i := p.Bits()/8 - 1; i >= 0; i-- {
			zone.WriteString(strconv.Itoa(int(b[i])) + ".")
		}
		return zone.String() + "in-addr.arpa"
	}
	b := p.Addr().As16()
	for i := p.Bits()/4 - 1; i >= 0; i-- {
		nibble := b[i/2] >> 4
		if i%2 == 1 {
			nibble = b[i/2] & 0xf
		}
		zone.WriteString(strconv.FormatUint(uint64(nibble), 16) + ".")
	}
	return zone.String() + "ip6.arpa"
}
