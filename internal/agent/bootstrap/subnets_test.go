package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
)

type fakeSubnetRouter struct {
	mu        sync.Mutex
	refreshes int
	refreshCh chan struct{}
	err       error
	conflicts []netip.Prefix
}

func (r *fakeSubnetRouter) RefreshRoutes(context.Context) error {
	r.mu.Lock()
	r.refreshes++
	err := r.err
	ch := r.refreshCh
	r.mu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return err
}

func (r *fakeSubnetRouter) RouteConflicts() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.conflicts)
}

func (r *fakeSubnetRouter) refreshCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refreshes
}

type subnetEvent struct {
	reason string
	failed bool
}

type fakeSubnetEvents struct {
	mu   sync.Mutex
	seen []subnetEvent
}

func (e *fakeSubnetEvents) Subnets(reason string, failed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.seen = append(e.seen, subnetEvent{reason: reason, failed: failed})
}

func (e *fakeSubnetEvents) list() []subnetEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.seen)
}

func TestSubnetServiceStatesAndEvents(t *testing.T) {
	offered := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	events := &fakeSubnetEvents{}
	s := newSubnetService(offered, nil, events)
	s.forwarding = func(bool) bool { return true }

	var st lifecycle.Status
	s.fill(&st)
	if st.AdvertisedState != offerWaiting || !slices.Equal(st.AdvertisedRoutes, []string{"192.0.2.0/24"}) {
		t.Fatalf("initial status = %+v", st)
	}
	cfg := s.controlConfig()
	if !slices.Equal(cfg.Prefixes, []string{"192.0.2.0/24"}) {
		t.Fatalf("controlConfig prefixes = %v", cfg.Prefixes)
	}

	steps := []struct {
		answer    control.OfferAnswer
		wantState string
		wantEv    []subnetEvent
	}{
		{control.OfferAccepted, offerAccepted, []subnetEvent{{offerAccepted, false}}},
		// Repeating the same state emits no duplicate event.
		{control.OfferAccepted, offerAccepted, []subnetEvent{{offerAccepted, false}}},
		{control.OfferRefused, offerRefused, []subnetEvent{{offerAccepted, false}, {offerRefused, true}}},
		{control.OfferUnsupported, offerUnsupported, []subnetEvent{{offerAccepted, false}, {offerRefused, true}, {offerUnsupported, true}}},
	}
	for _, step := range steps {
		cfg.OnAnswer(step.answer)
		st = lifecycle.Status{}
		s.fill(&st)
		if st.AdvertisedState != step.wantState {
			t.Fatalf("state = %q, want %q", st.AdvertisedState, step.wantState)
		}
		if got := events.list(); !slices.Equal(got, step.wantEv) {
			t.Fatalf("events = %+v, want %+v", got, step.wantEv)
		}
	}
}

func TestSubnetServiceForwardingPerOfferedFamily(t *testing.T) {
	p4 := netip.MustParsePrefix("192.0.2.0/24")
	p6 := netip.MustParsePrefix("2001:db8:50::/48")
	cases := []struct {
		name    string
		offered []netip.Prefix
		fwd4    bool
		fwd6    bool
		wantOff []string
	}{
		{"ipv4 only on, ipv6 off", []netip.Prefix{p4}, true, false, nil},
		{"ipv4 only off", []netip.Prefix{p4}, false, true, []string{"ipv4"}},
		{"ipv6 only on, ipv4 off", []netip.Prefix{p6}, false, true, nil},
		{"ipv6 only off", []netip.Prefix{p6}, true, false, []string{"ipv6"}},
		{"both offered, ipv6 off", []netip.Prefix{p4, p6}, true, false, []string{"ipv6"}},
		{"both offered, both off", []netip.Prefix{p4, p6}, false, false, []string{"ipv4", "ipv6"}},
		{"none offered, both off", nil, false, false, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			events := &fakeSubnetEvents{}
			s := newSubnetService(tc.offered, nil, events)
			s.forwarding = func(v6 bool) bool {
				if v6 {
					return tc.fwd6
				}
				return tc.fwd4
			}
			s.reconcile(t.Context())
			var st lifecycle.Status
			s.fill(&st)
			if !slices.Equal(st.ForwardingOff, tc.wantOff) {
				t.Fatalf("ForwardingOff = %v, want %v", st.ForwardingOff, tc.wantOff)
			}
			var wantEvents []subnetEvent
			if len(tc.wantOff) != 0 {
				wantEvents = []subnetEvent{{"forwarding_off", true}}
			}
			if got := events.list(); !slices.Equal(got, wantEvents) {
				t.Fatalf("events = %+v, want %+v", got, wantEvents)
			}
		})
	}
}

func TestSubnetServiceStatusEmptyWithoutRoutes(t *testing.T) {
	router := &fakeSubnetRouter{}
	events := &fakeSubnetEvents{}
	s := newSubnetService(nil, router, events)
	s.forwarding = func(bool) bool { return false }
	s.answered(control.OfferRefused)
	var st lifecycle.Status
	s.fill(&st)
	if len(st.AdvertisedRoutes) != 0 || st.AdvertisedState != "" || len(st.ForwardingOff) != 0 || len(st.RouteConflicts) != 0 {
		t.Fatalf("expected empty route status fields, got %+v", st)
	}
	if len(events.list()) != 0 {
		t.Fatalf("unexpected events without offered routes: %+v", events.list())
	}
}

func TestSubnetServiceEventsOnlyWhenConditionBegins(t *testing.T) {
	router := &fakeSubnetRouter{
		err:       errors.New("route failed"),
		conflicts: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}
	events := &fakeSubnetEvents{}
	fwd := false
	s := newSubnetService([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, router, events)
	s.forwarding = func(bool) bool { return fwd }

	s.reconcile(t.Context())
	s.reconcile(t.Context())
	want := []subnetEvent{{"refresh_failed", true}, {"conflict", true}, {"forwarding_off", true}}
	if got := events.list(); !slices.Equal(got, want) {
		t.Fatalf("after repeated conditions: got %+v, want %+v", got, want)
	}

	router.err = nil
	router.conflicts = nil
	fwd = true
	s.reconcile(t.Context())
	if got := events.list(); !slices.Equal(got, want) {
		t.Fatalf("clearing conditions emitted events: %+v", got)
	}

	router.conflicts = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	s.reconcile(t.Context())
	want = append(want, subnetEvent{"conflict", true})
	if got := events.list(); !slices.Equal(got, want) {
		t.Fatalf("after condition returned: got %+v, want %+v", got, want)
	}
}

func TestSubnetServiceRunStopsAndReactsToNetworkChanged(t *testing.T) {
	router := &fakeSubnetRouter{refreshCh: make(chan struct{}, 4)}
	events := &fakeSubnetEvents{}
	s := newSubnetService(nil, router, events)
	s.forwarding = func(bool) bool { return true }
	s.check = time.Hour

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	waitRefresh := func(want int) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for router.refreshCount() < want {
			select {
			case <-router.refreshCh:
			case <-deadline:
				t.Fatalf("timed out waiting for %d refreshes (got %d)", want, router.refreshCount())
			}
		}
	}
	waitRefresh(1)
	s.networkChanged()
	waitRefresh(2)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancel")
	}
}

func TestReadKernelForwardingBounds(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		want    bool
		wantErr bool
	}{
		{name: "off", content: "0\n", want: false},
		{name: "on", content: "1\n", want: true},
		{name: "at_limit", content: strings.Repeat(" ", maxSysctlBytes-2) + "1\n", want: true},
		{name: "over_limit", content: strings.Repeat("1", maxSysctlBytes+1), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readKernelForwarding(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("readKernelForwarding(%q) err = %v, wantErr %v", tc.name, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("readKernelForwarding(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
