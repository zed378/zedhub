package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	exitA = "33333333-3333-4333-8333-333333333333"
	exitB = "44444444-4444-4444-8444-444444444444"
	plain = "55555555-5555-4555-8555-555555555555"
)

// exitHost is a fake host. steps shows the order of the changes.
type exitHost struct {
	steps                       []string
	routing                     wg.ExitRouting
	stored                      *state.ExitChoice
	own                         []netip.Prefix
	loadErr, saveErr, clearErr  error
	setErr, reinstallErr, ownEr error
	resolvers                   []netip.Addr
	upstreams                   []netip.AddrPort
	events                      []string
}

func (h *exitHost) SetExit(_ context.Context, r wg.ExitRouting) error {
	h.steps = append(h.steps, "route")
	if h.setErr != nil {
		return h.setErr
	}
	h.routing = r
	return nil
}
func (h *exitHost) LocalNetworks(context.Context) ([]netip.Prefix, error) { return h.own, h.ownEr }
func (h *exitHost) LoadExit() (*state.ExitChoice, error)                  { return h.stored, h.loadErr }
func (h *exitHost) SaveExit(c state.ExitChoice) error {
	h.steps = append(h.steps, "save")
	if h.saveErr == nil {
		h.stored = &c
	}
	return h.saveErr
}
func (h *exitHost) ClearExit() error {
	h.steps = append(h.steps, "delete")
	if h.clearErr == nil {
		h.stored = nil
	}
	return h.clearErr
}
func (h *exitHost) Exits(reason string, _ bool) { h.events = append(h.events, reason) }

func newExitHost(t *testing.T, cfg config.Config, change func(*exitHost)) (*exitService, *exitHost) {
	t.Helper()
	h := &exitHost{upstreams: []netip.AddrPort{netip.MustParseAddrPort("8.8.8.8:53")}}
	if change != nil {
		change(h)
	}
	s := newExitService(&cfg, h, h, func() []netip.AddrPort { return h.upstreams }, h)
	s.forwarding = func(v6 bool) bool { return !v6 }
	if err := s.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.bind(exitSession{
		reinstall:    func(context.Context) error { h.steps = append(h.steps, "install"); return h.reinstallErr },
		setResolvers: func(a []netip.Addr) { h.resolvers = a },
		replaced:     func() []netip.AddrPort { return nil },
	})
	h.steps = nil
	return s, h
}

func exitView(rules ...*controlv1.PolicyRule) *controlv1.NetmapSnapshot {
	return &controlv1.NetmapSnapshot{
		Peers:        []*controlv1.PeerView{{NodeId: exitA, NodeName: "berlin"}, {NodeId: exitB, NodeName: "oslo"}, {NodeId: plain, NodeName: "db"}},
		PolicyFilter: &controlv1.PolicyFilter{OutboundExitRules: rules},
	}
}

func exitRule(id string, family controlv1.AddressFamily) *controlv1.PolicyRule {
	return &controlv1.PolicyRule{PeerNodeId: id, Family: family}
}

const (
	v4 = controlv1.AddressFamily_ADDRESS_FAMILY_IPV4
	v6 = controlv1.AddressFamily_ADDRESS_FAMILY_IPV6
)

func setExit(node string) localapi.ExitRequest {
	return localapi.ExitRequest{Action: localapi.ExitSet, Node: node}
}

func wantCode(t *testing.T, err error, want string) {
	t.Helper()
	var coded lifecycle.LocalError
	if !errors.As(err, &coded) || coded.LocalErrorCode() != want {
		t.Fatalf("error %v, want %s", err, want)
	}
}

func selectedExit(t *testing.T, s *exitService) string {
	t.Helper()
	got, err := s.localExit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got.Selected
}

func TestAB19_ExitSelectAndClear(t *testing.T) {
	ctx := context.Background()
	s, h := newExitHost(t, config.Config{}, nil)
	wantCode(t, s.SelectExit(ctx, setExit("berlin")), localapi.CodeNotConnected)
	s.setView(exitView(exitRule(exitA, v4), exitRule(exitB, v4), exitRule(exitB, v6)))
	if selectedExit(t, s) != "" || s.ExitChosen() || len(h.steps) != 0 {
		t.Fatal("an exit was used without a choice")
	}
	wantCode(t, s.SelectExit(ctx, setExit("nowhere")), localapi.CodePeerNotFound)
	wantCode(t, s.SelectExit(ctx, setExit("db")), localapi.CodePolicyDenied)
	if len(h.steps) != 0 {
		t.Fatalf("a refused choice changed the host: %v", h.steps)
	}

	if err := s.SelectExit(ctx, localapi.ExitRequest{Action: localapi.ExitSet, Node: "berlin", AllowLAN: true}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.steps, []string{"save", "route", "install"}) {
		t.Fatalf("steps %v: the file and the block come before the exit", h.steps)
	}
	if h.routing != (wg.ExitRouting{Selected: true, AllowLAN: true}) || selectedExit(t, s) != exitA {
		t.Fatalf("routing %+v", h.routing)
	}
	public := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	if !slices.Equal(h.resolvers, public) || !slices.Equal(h.stored.Resolvers, public) {
		t.Fatalf("resolvers %v, stored %v", h.resolvers, h.stored.Resolvers)
	}
	list := s.ListExits().Exits
	if len(list) != 2 || !list[0].Selected || list[1].Selected || !slices.Equal(list[1].Families, []string{"ipv4", "ipv6"}) {
		t.Fatalf("exits %+v", list)
	}

	h.steps = nil
	if err := s.ClearExit(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.steps, []string{"install", "route", "delete"}) {
		t.Fatalf("steps %v: the file goes last", h.steps)
	}
	if h.routing.Selected || h.stored != nil || h.resolvers != nil || selectedExit(t, s) != "" {
		t.Fatal("the exit is still in use")
	}
	if !slices.Equal(h.events, []string{"selected", "cleared"}) {
		t.Fatalf("events %v", h.events)
	}
}

// AB-19: an exit that lost its permission is not replaced and does not come back
// by itself, but a lost view changes nothing.
func TestAB19_ExitRevocationIsFinal(t *testing.T) {
	ctx := context.Background()
	s, h := newExitHost(t, config.Config{}, nil)
	both := exitView(exitRule(exitA, v4), exitRule(exitB, v4))
	s.setView(both)
	if err := s.SelectExit(ctx, setExit(exitA)); err != nil {
		t.Fatal(err)
	}
	s.clearView()
	s.setView(both)
	if selectedExit(t, s) != exitA || h.stored.Revoked {
		t.Fatal("the end of a view revoked the exit")
	}
	s.setView(exitView(exitRule(exitB, v4)))
	if selectedExit(t, s) != "" || !h.stored.Revoked || !s.ExitChosen() {
		t.Fatal("a revoked exit is in use, or its traffic is not blocked")
	}
	s.setView(both)
	if selectedExit(t, s) != "" {
		t.Fatal("the exit came back without a new choice")
	}
	var status lifecycle.Status
	status.GateOpen = true
	if s.fill(&status); status.ExitState != localapi.ExitRevoked || status.ExitSelected != exitA {
		t.Fatalf("status %+v", status)
	}
	if err := s.SelectExit(ctx, setExit(exitA)); err != nil || selectedExit(t, s) != exitA {
		t.Fatal("a new choice was not taken")
	}
}

// AB-10: whatever fails, the traffic stays blocked until the choice is cleared.
func TestAB10_ExitFailuresStayBlocked(t *testing.T) {
	ctx, fail := context.Background(), errors.New("injected")
	view := exitView(exitRule(exitA, v4))
	t.Run("unreadable choice", func(t *testing.T) {
		s, h := newExitHost(t, config.Config{}, func(h *exitHost) { h.loadErr = state.ErrExitCorrupt })
		s.setView(view)
		if !h.routing.Selected || selectedExit(t, s) != "" {
			t.Fatal("a corrupt choice left the traffic open")
		}
		var status lifecycle.Status
		if s.fill(&status); status.ExitState != localapi.ExitBlocked {
			t.Fatalf("status %+v", status)
		}
		if err := s.ClearExit(ctx); err != nil || h.routing.Selected {
			t.Fatal("a corrupt choice cannot be cleared")
		}
	})
	t.Run("start without routing", func(t *testing.T) {
		h := &exitHost{stored: &state.ExitChoice{NodeID: exitA}, setErr: fail}
		s := newExitService(&config.Config{}, h, h, func() []netip.AddrPort { return nil }, h)
		if !errors.Is(s.start(ctx), ErrStartup) {
			t.Fatal("the agent started without the block")
		}
		h.stored = nil
		if s.start(ctx) != nil {
			t.Fatal("the agent needs routing rules without a choice")
		}
		s = newExitService(&config.Config{}, nil, h, func() []netip.AddrPort { return nil }, h)
		if s.start(ctx) != nil {
			t.Fatal("a data plane without exits did not start")
		}
	})
	t.Run("stored choice", func(t *testing.T) {
		s, h := newExitHost(t, config.Config{}, func(h *exitHost) { h.stored = &state.ExitChoice{NodeID: exitA, AllowLAN: true} })
		if h.routing != (wg.ExitRouting{Selected: true, AllowLAN: true}) || !s.ExitChosen() {
			t.Fatalf("routing %+v", h.routing)
		}
	})
	t.Run("not saved", func(t *testing.T) {
		s, h := newExitHost(t, config.Config{}, func(h *exitHost) { h.saveErr = fail })
		s.setView(view)
		if s.SelectExit(ctx, setExit(exitA)) == nil || s.ExitChosen() || !slices.Equal(h.steps, []string{"save"}) {
			t.Fatal("a choice that is not stored took effect")
		}
	})
	t.Run("not installed", func(t *testing.T) {
		s, h := newExitHost(t, config.Config{}, func(h *exitHost) { h.reinstallErr = fail })
		s.setView(view)
		if s.SelectExit(ctx, setExit(exitA)) == nil || !h.routing.Selected || h.stored == nil {
			t.Fatal("a failed install opened the traffic")
		}
		if err := s.ClearExit(ctx); err != nil || h.routing.Selected {
			t.Fatal("clear needs an install")
		}
	})
	t.Run("not cleared", func(t *testing.T) {
		s, h := newExitHost(t, config.Config{}, nil)
		s.setView(view)
		if err := s.SelectExit(ctx, setExit(exitA)); err != nil {
			t.Fatal(err)
		}
		h.clearErr = fail
		if s.ClearExit(ctx) == nil || !h.routing.Selected || selectedExit(t, s) != exitA {
			t.Fatal("the choice is stored, but its traffic is open")
		}
	})
}

// AB-17: an exit cannot reach a resolver with a private address.
func TestAB17_ExitResolvers(t *testing.T) {
	ctx := context.Background()
	addrs := func(list ...string) (out []netip.Addr) {
		for _, a := range list {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	for name, tc := range map[string]struct {
		mode      string
		upstreams []string
		dns       []netip.Addr
		want      []netip.Addr
		code      string
	}{
		"public host resolver":  {upstreams: []string{"8.8.8.8", "8.8.4.4"}, want: addrs("8.8.8.8", "8.8.4.4")},
		"private host resolver": {upstreams: []string{"8.8.8.8", "192.168.1.1"}, code: localapi.CodeDNSRequired},
		"local stub":            {upstreams: []string{"127.0.0.53"}, code: localapi.CodeDNSRequired},
		"none":                  {code: localapi.CodeDNSRequired},
		"chosen":                {upstreams: []string{"192.168.1.1"}, dns: addrs("9.9.9.9"), want: addrs("9.9.9.9")},
		"chosen private":        {dns: addrs("10.0.0.1"), code: localapi.CodeDNSRequired},
		"not managed":           {mode: config.DNSModeNone, upstreams: []string{"192.168.1.1"}},
		"not managed, chosen":   {mode: config.DNSModeNone, dns: addrs("9.9.9.9"), code: localapi.CodeDNSNotManaged},
	} {
		t.Run(name, func(t *testing.T) {
			s, h := newExitHost(t, config.Config{DNSMode: tc.mode}, func(h *exitHost) {
				h.upstreams = nil
				for _, a := range tc.upstreams {
					h.upstreams = append(h.upstreams, netip.AddrPortFrom(netip.MustParseAddr(a), 53))
				}
			})
			s.setView(exitView(exitRule(exitA, v4)))
			err := s.SelectExit(ctx, localapi.ExitRequest{Action: localapi.ExitSet, Node: exitA, DNS: tc.dns})
			if tc.code != "" {
				wantCode(t, err, tc.code)
				if s.ExitChosen() {
					t.Fatal("a refused choice took effect")
				}
				return
			}
			if err != nil || !slices.Equal(h.resolvers, tc.want) {
				t.Fatalf("resolvers %v, %v", h.resolvers, err)
			}
		})
	}
}

func TestExitOffer(t *testing.T) {
	ctx := context.Background()
	own := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	s, h := newExitHost(t, config.Config{AdvertiseExit: []string{"ipv4", "ipv6"}}, func(h *exitHost) { h.own = own })
	s.setView(exitView(exitRule(exitA, v4)))
	wantCode(t, s.SelectExit(ctx, setExit(exitA)), localapi.CodeExitOffered)
	local, err := s.localExit(ctx)
	if err != nil || !local.OfferIPv4 || !local.OfferIPv6 || !slices.Equal(local.OwnNetworks, own) {
		t.Fatalf("local exit %+v, %v", local, err)
	}
	s.answered(control.OfferAccepted)
	s.answered(control.OfferAccepted)
	var status lifecycle.Status
	s.fill(&status)
	want := lifecycle.Status{ExitOffered: []string{"ipv4", "ipv6"}, ExitOfferedState: offerAccepted, ExitForwardingOff: []string{"ipv6"}}
	if !reflect.DeepEqual(status, want) {
		t.Fatalf("status %+v", status)
	}

	// AB-03: a new network of the exit is refused as soon as it is seen.
	s.reconcile(ctx)
	if len(h.steps) != 0 {
		t.Fatalf("installed without a change: %v", h.steps)
	}
	h.own = append(own, netip.MustParsePrefix("198.51.100.0/24"))
	s.reconcile(ctx)
	if !slices.Equal(h.steps, []string{"install"}) {
		t.Fatalf("steps %v after a new network", h.steps)
	}
	if !slices.Equal(h.events, []string{offerAccepted, "forwarding_off"}) {
		t.Fatalf("events %v", h.events)
	}
	h.ownEr = errors.New("injected")
	if _, err := s.localExit(ctx); err == nil {
		t.Fatal("an exit without its own networks was installed")
	}
}

func TestExitStatus(t *testing.T) {
	s, _ := newExitHost(t, config.Config{}, nil)
	s.setView(exitView(exitRule(exitA, v4)))
	if err := s.SelectExit(context.Background(), setExit(exitA)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		gate       bool
		path, want string
	}{{true, localapi.PathDirect, localapi.ExitActive}, {true, localapi.PathNone, localapi.ExitOffline}, {false, localapi.PathDirect, localapi.ExitBlocked}} {
		status := lifecycle.Status{GateOpen: tc.gate, Peers: []lifecycle.StatusPeer{{NodeID: exitA, Path: tc.path}}}
		s.fill(&status)
		if status.ExitState != tc.want || status.ExitSelected != exitA || tc.gate && !slices.Equal(status.ExitBlockedFamilies, []string{"ipv6"}) {
			t.Errorf("%+v: status %+v", tc, status)
		}
	}
}

// AB-17: with an exit every query of the host goes to the agent and from there to
// the resolvers behind the exit, also without internal DNS.
func TestAB17_ExitTakesOverDNS(t *testing.T) {
	ctx := context.Background()
	host := &fakeHostDNS{}
	s, _ := testDNSService(t, host)
	previous := []netip.AddrPort{netip.MustParseAddrPort("192.168.1.1:53")}
	s.previous.Store(&previous)
	s.setExit([]netip.Addr{netip.MustParseAddr("9.9.9.9")})
	s.reconcile(ctx)
	wantState(t, s, dnsActive)
	if len(host.configs) != 1 || !slices.Equal(host.configs[0].Domains, []string{"."}) {
		t.Fatalf("host configuration %+v", host.configs)
	}
	if got := s.forwarders(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:53")}) {
		t.Fatalf("queries go to %v", got)
	}
	s.setView(dnsView())
	s.reconcile(ctx)
	if d := host.configs[1].Domains; !slices.Contains(d, ".") || !slices.Contains(d, "zedhub.internal") {
		t.Fatalf("domains %v", d)
	}
	s.setExit(nil)
	s.setView(&controlv1.NetmapSnapshot{})
	s.reconcile(ctx)
	wantState(t, s, dnsDisabled)
	if host.restores != 1 {
		t.Fatal("the resolver of the host is not back")
	}
}

func TestExitRunStops(t *testing.T) {
	s, _ := newExitHost(t, config.Config{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	s.networkChanged()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
