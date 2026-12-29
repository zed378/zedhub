package bootstrap

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const exitCheckInterval = time.Minute // initial value

// exitError is a refusal with a code that the command line explains.
type exitError string

func (e exitError) Error() string          { return "exit: " + string(e) }
func (e exitError) LocalErrorCode() string { return string(e) }

type exitRouter interface {
	SetExit(context.Context, wg.ExitRouting) error
	LocalNetworks(context.Context) ([]netip.Prefix, error)
}

type exitStore interface {
	LoadExit() (*state.ExitChoice, error)
	SaveExit(state.ExitChoice) error
	ClearExit() error
}

type exitEvents interface {
	Exits(reason string, failed bool)
}

// exitPeer is a peer of the installed view through which the policy allows
// internet traffic.
type exitPeer struct {
	id, name   string
	ipv4, ipv6 bool
}

// exitSession is what the service needs from the parts of a session.
type exitSession struct {
	reinstall func(context.Context) error
	// setResolvers sends the queries of the host to these servers; nil ends it.
	setResolvers func([]netip.Addr)
	// replaced returns the resolvers that the host had before the agent changed it.
	replaced func() []netip.AddrPort
}

// exitService holds the choice of the user and keeps the host in line with it
// (ADR-216). It never selects or changes an exit by itself (AB-19).
type exitService struct {
	router    exitRouter // nil if the data plane cannot carry an exit
	store     exitStore
	upstreams func() []netip.AddrPort
	manageDNS bool
	offer     control.ExitConfig
	// forwarding reads the kernel setting. The agent never changes it.
	forwarding func(v6 bool) bool
	events     exitEvents
	check      time.Duration
	wake       chan struct{}

	// changing serializes Set and Clear.
	changing sync.Mutex

	mu      sync.Mutex
	choice  *state.ExitChoice
	broken  bool // the choice cannot be read, so all traffic is blocked
	session exitSession
	peers   map[string]string // name by node ID; nil without an installed view
	exits   []exitPeer
	offered string
	own     []netip.Prefix // own networks of the last install

	// Only Run and what it calls use this.
	forwardingWasOff bool
}

func newExitService(cfg *config.Config, dataplane any, store exitStore, upstreams func() []netip.AddrPort, events exitEvents) *exitService {
	router, _ := dataplane.(exitRouter)
	s := &exitService{router: router, store: store, upstreams: upstreams, manageDNS: cfg.DNSMode != config.DNSModeNone,
		forwarding: kernelForwarding, events: events, check: exitCheckInterval, wake: make(chan struct{}, 1), offered: offerWaiting}
	s.offer = control.ExitConfig{IPv4: cfg.OffersExit(config.FamilyIPv4), IPv6: cfg.OffersExit(config.FamilyIPv6), OnAnswer: s.answered}
	return s
}

// start blocks the traffic of a stored choice again. It runs before the agent
// connects to anything, also for a node that is not enrolled.
func (s *exitService) start(ctx context.Context) error {
	choice, err := s.store.LoadExit()
	s.mu.Lock()
	s.choice, s.broken = choice, err != nil
	s.mu.Unlock()
	if err != nil {
		s.events.Exits("choice_unreadable", true)
	}
	if s.router == nil {
		if choice == nil && err == nil {
			return nil
		}
		return ErrStartup
	}
	// Without a choice this only removes what is left over, and the install of a
	// view does it again.
	if err := s.router.SetExit(ctx, s.routing()); err != nil && s.ExitChosen() {
		s.events.Exits("routing_failed", true)
		return ErrStartup
	}
	s.updateBypass()
	return nil
}

func (s *exitService) bind(session exitSession) {
	s.mu.Lock()
	s.session = session
	s.mu.Unlock()
	session.setResolvers(s.resolvers())
}

func (s *exitService) routing() wg.ExitRouting {
	s.mu.Lock()
	defer s.mu.Unlock()
	return wg.ExitRouting{Selected: s.choice != nil || s.broken, AllowLAN: s.choice != nil && s.choice.AllowLAN}
}

func (s *exitService) resolvers() []netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.choice == nil {
		return nil
	}
	return slices.Clone(s.choice.Resolvers)
}

// ExitChosen implements lifecycle.ExitSelector.
func (s *exitService) ExitChosen() bool { return s.routing().Selected }

// hostResolvers returns the resolvers of the host itself, also while the agent
// replaces them.
func (s *exitService) hostResolvers() []netip.AddrPort {
	if servers := s.upstreams(); len(servers) != 0 {
		return servers
	}
	s.mu.Lock()
	replaced := s.session.replaced
	s.mu.Unlock()
	if replaced == nil {
		return nil
	}
	return replaced()
}

// updateBypass lets the agent look up its controller, relays and proxy while an
// exit is selected. The resolver of the host cannot do that then, because its own
// queries take the exit. A resolver on this host has the same problem.
func (s *exitService) updateBypass() {
	if !s.ExitChosen() {
		bypass.SetResolvers(nil)
		return
	}
	servers := slices.DeleteFunc(slices.Clone(s.hostResolvers()), func(a netip.AddrPort) bool { return a.Addr().IsLoopback() })
	for _, a := range s.resolvers() {
		if len(servers) < 2*state.MaxExitResolvers {
			servers = append(servers, netip.AddrPortFrom(a, 53))
		}
	}
	bypass.SetResolvers(servers)
}

// localExit answers the installer. A revoked exit gets no route again before the
// user selects it once more.
func (s *exitService) localExit(ctx context.Context) (admission.LocalExit, error) {
	out := admission.LocalExit{OfferIPv4: s.offer.IPv4, OfferIPv6: s.offer.IPv6}
	if s.offers() && s.router != nil {
		own, err := s.router.LocalNetworks(ctx)
		if err != nil {
			return admission.LocalExit{}, err
		}
		out.OwnNetworks = own
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.own = out.OwnNetworks
	if s.choice != nil && !s.choice.Revoked {
		out.Selected = s.choice.NodeID
	}
	return out, nil
}

func (s *exitService) offers() bool { return s.offer.IPv4 || s.offer.IPv6 }

// setView takes over an installed view. A selected exit that is no longer in it
// counts as revoked, and the traffic stays blocked.
func (s *exitService) setView(view *controlv1.NetmapSnapshot) {
	peers := make(map[string]string, len(view.GetPeers()))
	for _, p := range view.GetPeers() {
		peers[p.GetNodeId()] = p.GetNodeName()
	}
	found := map[string]*exitPeer{}
	for _, rule := range view.GetPolicyFilter().GetOutboundExitRules() {
		id := rule.GetPeerNodeId()
		p := found[id]
		if p == nil {
			p = &exitPeer{id: id, name: peers[id]}
			found[id] = p
		}
		if rule.GetFamily() == controlv1.AddressFamily_ADDRESS_FAMILY_IPV6 {
			p.ipv6 = true
		} else {
			p.ipv4 = true
		}
	}
	exits := make([]exitPeer, 0, len(found))
	for _, p := range found {
		exits = append(exits, *p)
	}
	slices.SortFunc(exits, func(a, b exitPeer) int { return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id)) })

	s.mu.Lock()
	defer s.mu.Unlock()
	s.peers, s.exits = peers, exits
	if s.choice == nil || s.choice.Revoked || found[s.choice.NodeID] != nil {
		return
	}
	revoked := *s.choice
	revoked.Revoked = true
	s.choice = &revoked
	// In memory it holds in any case. After a failed write and a restart, the next
	// view without the exit revokes the choice again.
	if s.store.SaveExit(revoked) != nil {
		s.events.Exits("save_failed", true)
	}
	s.events.Exits("revoked", true)
}

// clearView forgets the exits when the view loses its authority. This is no
// revocation: the same exit goes on with the next view.
func (s *exitService) clearView() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peers, s.exits = nil, nil
}

// SelectExit implements lifecycle.ExitSelector.
func (s *exitService) SelectExit(ctx context.Context, req localapi.ExitRequest) error {
	if !s.changing.TryLock() {
		return exitError(localapi.CodeBusy)
	}
	defer s.changing.Unlock()
	if s.router == nil {
		return exitError(localapi.CodeUnimplemented)
	}
	if s.offers() {
		return exitError(localapi.CodeExitOffered)
	}
	id, err := s.findExit(req.Node)
	if err != nil {
		return err
	}
	resolvers, err := s.chooseResolvers(req.DNS)
	if err != nil {
		return err
	}
	choice := state.ExitChoice{NodeID: id, AllowLAN: req.AllowLAN, Resolvers: resolvers}
	// The file comes first: after a crash the next start blocks the traffic.
	if err := s.store.SaveExit(choice); err != nil {
		return err
	}
	s.mu.Lock()
	s.choice, s.broken = &choice, false
	s.mu.Unlock()
	if err := s.apply(ctx); err != nil {
		return err
	}
	s.events.Exits("selected", false)
	return nil
}

func (s *exitService) findExit(node string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.peers == nil {
		return "", exitError(localapi.CodeNotConnected)
	}
	var matches []string
	for id, name := range s.peers {
		if id == node || name == node {
			matches = append(matches, id)
		}
	}
	if len(matches) != 1 {
		return "", exitError(localapi.CodePeerNotFound)
	}
	if !slices.ContainsFunc(s.exits, func(p exitPeer) bool { return p.id == matches[0] }) {
		return "", exitError(localapi.CodePolicyDenied)
	}
	return matches[0], nil
}

// chooseResolvers returns who answers the queries of the host through the exit.
// An exit refuses private addresses, so a resolver in the local network cannot
// do it. The addresses are stored, because the next network can have others.
func (s *exitService) chooseResolvers(requested []netip.Addr) ([]netip.Addr, error) {
	if !s.manageDNS {
		if len(requested) != 0 {
			return nil, exitError(localapi.CodeDNSNotManaged)
		}
		return nil, nil
	}
	for _, a := range requested {
		if !admission.InternetAddr(a) {
			return nil, exitError(localapi.CodeDNSRequired)
		}
	}
	if len(requested) != 0 {
		return requested, nil
	}
	s.mu.Lock()
	if s.choice != nil && len(s.choice.Resolvers) != 0 {
		defer s.mu.Unlock()
		return s.choice.Resolvers, nil
	}
	s.mu.Unlock()
	var out []netip.Addr
	for _, server := range s.hostResolvers() {
		if !admission.InternetAddr(server.Addr()) {
			return nil, exitError(localapi.CodeDNSRequired)
		}
		if len(out) < state.MaxExitResolvers && !slices.Contains(out, server.Addr()) {
			out = append(out, server.Addr())
		}
	}
	if len(out) == 0 {
		return nil, exitError(localapi.CodeDNSRequired)
	}
	return out, nil
}

// apply blocks the direct way first and then gives the exit its route.
func (s *exitService) apply(ctx context.Context) error {
	if err := s.router.SetExit(ctx, s.routing()); err != nil {
		s.events.Exits("routing_failed", true)
		return err
	}
	s.updateBypass()
	s.mu.Lock()
	session := s.session
	s.mu.Unlock()
	if session.setResolvers != nil {
		session.setResolvers(s.resolvers())
	}
	if session.reinstall == nil {
		return nil
	}
	if err := session.reinstall(ctx); err != nil {
		s.events.Exits("install_failed", true)
		return err
	}
	return nil
}

// ClearExit implements lifecycle.ExitSelector. The file goes last, so that a crash
// in the middle leaves the traffic blocked.
func (s *exitService) ClearExit(ctx context.Context) error {
	if !s.changing.TryLock() {
		return exitError(localapi.CodeBusy)
	}
	defer s.changing.Unlock()
	if s.router == nil {
		return exitError(localapi.CodeUnimplemented)
	}
	s.mu.Lock()
	choice, broken, reinstall := s.choice, s.broken, s.session.reinstall
	s.choice, s.broken = nil, false
	s.mu.Unlock()
	if reinstall != nil {
		// A view that does not install again ends. The user still gets the direct
		// way back.
		if err := reinstall(ctx); err != nil {
			s.events.Exits("install_failed", true)
		}
	}
	err := s.router.SetExit(ctx, wg.ExitRouting{})
	if err == nil {
		err = s.store.ClearExit()
	}
	if err != nil {
		s.mu.Lock()
		s.choice, s.broken = choice, broken
		s.mu.Unlock()
		s.events.Exits("clear_failed", true)
		return errors.Join(err, s.apply(ctx))
	}
	s.updateBypass()
	s.mu.Lock()
	setResolvers := s.session.setResolvers
	s.mu.Unlock()
	if setResolvers != nil {
		setResolvers(nil)
	}
	if choice != nil || broken {
		s.events.Exits("cleared", false)
	}
	return nil
}

// ListExits implements lifecycle.ExitSelector.
func (s *exitService) ListExits() localapi.ExitResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := localapi.ExitResult{Exits: []localapi.ExitNode{}}
	for _, p := range s.exits {
		out.Exits = append(out.Exits, localapi.ExitNode{NodeID: p.id, Name: p.name, Families: p.families(true),
			Selected: s.choice != nil && s.choice.NodeID == p.id})
	}
	return out
}

func (p exitPeer) families(allowed bool) []string {
	out := []string{}
	if p.ipv4 == allowed {
		out = append(out, config.FamilyIPv4)
	}
	if p.ipv6 == allowed {
		out = append(out, config.FamilyIPv6)
	}
	return out
}

func (s *exitService) fill(status *lifecycle.Status) {
	if s.offers() {
		status.ExitOffered = exitPeer{ipv4: s.offer.IPv4, ipv6: s.offer.IPv6}.families(true)
		status.ExitForwardingOff = s.forwardingOff()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offers() {
		status.ExitOfferedState = s.offered
	}
	if s.broken {
		status.ExitState = localapi.ExitBlocked
	}
	if s.choice == nil {
		return
	}
	status.ExitSelected, status.ExitAllowLAN = s.choice.NodeID, s.choice.AllowLAN
	for _, a := range s.choice.Resolvers {
		status.ExitDNS = append(status.ExitDNS, a.String())
	}
	i := slices.IndexFunc(s.exits, func(p exitPeer) bool { return p.id == s.choice.NodeID })
	switch {
	case s.choice.Revoked:
		status.ExitState = localapi.ExitRevoked
	case !status.GateOpen || i < 0:
		status.ExitState = localapi.ExitBlocked
	default:
		status.ExitState = localapi.ExitActive
		status.ExitBlockedFamilies = s.exits[i].families(false)
		for _, p := range status.Peers {
			if p.NodeID == s.choice.NodeID && p.Path == localapi.PathNone {
				status.ExitState = localapi.ExitOffline
			}
		}
	}
}

func (s *exitService) forwardingOff() []string {
	out := []string{}
	if s.offer.IPv4 && !s.forwarding(false) {
		out = append(out, config.FamilyIPv4)
	}
	if s.offer.IPv6 && !s.forwarding(true) {
		out = append(out, config.FamilyIPv6)
	}
	return out
}

func (s *exitService) answered(a control.OfferAnswer) {
	offered := offerState(a)
	s.mu.Lock()
	changed := s.offered != offered
	s.offered = offered
	s.mu.Unlock()
	if changed && s.offers() {
		s.events.Exits(offered, offered != offerAccepted)
	}
}

// networkChanged reads the resolvers of the new network at once, because the
// agent dials its controller next.
func (s *exitService) networkChanged() {
	s.updateBypass()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *exitService) Run(ctx context.Context) error {
	ticker := time.NewTicker(s.check)
	defer ticker.Stop()
	for {
		s.reconcile(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-ticker.C:
		}
	}
}

func (s *exitService) reconcile(ctx context.Context) {
	s.updateBypass()
	if !s.offers() {
		return
	}
	off := len(s.forwardingOff()) != 0
	if off && !s.forwardingWasOff {
		s.events.Exits("forwarding_off", true)
	}
	s.forwardingWasOff = off
	if s.router == nil {
		return
	}
	own, err := s.router.LocalNetworks(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.events.Exits("refresh_failed", true)
		}
		return
	}
	s.mu.Lock()
	stale, reinstall := s.peers != nil && !slices.Equal(own, s.own), s.session.reinstall
	s.mu.Unlock()
	// The exit must refuse the networks that this host has now (AB-03).
	if stale && reinstall != nil && reinstall(ctx) != nil && ctx.Err() == nil {
		s.events.Exits("install_failed", true)
	}
}
