package bootstrap

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
)

const (
	routesCheckInterval = time.Minute // initial value
	maxSysctlBytes      = 64          // bounds /proc/sys forwarding reads
)

// States of the prefixes that this node offers (ADR-214). "accepted" is not an
// approval: only an administrator can give that.
const (
	offerWaiting     = "waiting"
	offerAccepted    = "accepted"
	offerRefused     = "refused"
	offerUnsupported = "unsupported"
)

// subnetRouter installs approved routes of peers and leaves out those that
// overlap a network of this host.
type subnetRouter interface {
	RefreshRoutes(context.Context) error
	RouteConflicts() []netip.Prefix
}

type subnetEvents interface {
	Subnets(reason string, failed bool)
}

// subnetService reports what this node offers and keeps the routes of peers in
// line with the networks of the host.
type subnetService struct {
	offered []netip.Prefix
	router  subnetRouter // nil if the data plane has no routes
	// forwarding reads the kernel setting. The agent never changes it.
	forwarding func(v6 bool) bool
	events     subnetEvents
	check      time.Duration
	wake       chan struct{}

	mu    sync.Mutex
	state string

	// Only Run and what it calls use this.
	reported map[string]bool
}

func newSubnetService(offered []netip.Prefix, dataplane any, events subnetEvents) *subnetService {
	router, _ := dataplane.(subnetRouter)
	return &subnetService{offered: offered, router: router, forwarding: kernelForwarding, events: events,
		check: routesCheckInterval, wake: make(chan struct{}, 1), state: offerWaiting, reported: map[string]bool{}}
}

func kernelForwarding(v6 bool) bool {
	path := "/proc/sys/net/ipv4/ip_forward"
	if v6 {
		path = "/proc/sys/net/ipv6/conf/all/forwarding"
	}
	on, err := readKernelForwarding(path)
	return err == nil && on
}

func readKernelForwarding(path string) (bool, error) {
	// procfs virtual files report size 0 on stat, so bound with LimitReader only.
	f, err := os.Open(path) // #nosec G304 -- one of two fixed paths in production
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSysctlBytes+1))
	if err != nil {
		return false, err
	}
	if len(b) > maxSysctlBytes {
		return false, errors.New("sysctl value exceeds size limit")
	}
	return strings.TrimSpace(string(b)) != "0", nil
}

func (s *subnetService) controlConfig() *control.RoutesConfig {
	return &control.RoutesConfig{Prefixes: prefixStrings(s.offered), OnAnswer: s.answered}
}

func offerState(a control.OfferAnswer) string {
	switch a {
	case control.OfferAccepted:
		return offerAccepted
	case control.OfferRefused:
		return offerRefused
	}
	return offerUnsupported
}

func (s *subnetService) answered(a control.OfferAnswer) {
	state := offerState(a)
	s.mu.Lock()
	changed := s.state != state
	s.state = state
	s.mu.Unlock()
	if changed && len(s.offered) != 0 {
		s.events.Subnets(state, state != offerAccepted)
	}
}

func (s *subnetService) networkChanged() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *subnetService) Run(ctx context.Context) error {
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

func (s *subnetService) reconcile(ctx context.Context) {
	if s.router != nil {
		if err := s.router.RefreshRoutes(ctx); ctx.Err() == nil {
			s.report("refresh_failed", err != nil)
		}
		s.report("conflict", len(s.router.RouteConflicts()) != 0)
	}
	s.report("forwarding_off", len(s.forwardingOff()) != 0)
}

// report writes an event only when a condition begins.
func (s *subnetService) report(reason string, now bool) {
	if now && !s.reported[reason] {
		s.events.Subnets(reason, true)
	}
	s.reported[reason] = now
}

// forwardingOff names the families that this node offers but does not forward.
func (s *subnetService) forwardingOff() []string {
	var out []string
	for _, f := range []struct {
		name string
		v6   bool
	}{{"ipv4", false}, {"ipv6", true}} {
		for _, p := range s.offered {
			if p.Addr().Is6() == f.v6 {
				if !s.forwarding(f.v6) {
					out = append(out, f.name)
				}
				break
			}
		}
	}
	return out
}

func (s *subnetService) fill(status *lifecycle.Status) {
	if len(s.offered) != 0 {
		status.AdvertisedRoutes = prefixStrings(s.offered)
		s.mu.Lock()
		status.AdvertisedState = s.state
		s.mu.Unlock()
		status.ForwardingOff = s.forwardingOff()
	}
	if s.router != nil {
		status.RouteConflicts = prefixStrings(s.router.RouteConflicts())
	}
}

func prefixStrings(prefixes []netip.Prefix) []string {
	var out []string
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return out
}
