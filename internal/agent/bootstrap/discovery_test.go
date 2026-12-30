package bootstrap

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// AB-10: discovery stops with the session and never decides its result.
func TestAB10_DiscoveryFollowsControlSession(t *testing.T) {
	sessionErr := errors.New("session ended")
	started, stopped := make(chan struct{}), false
	err := runWithDiscovery(t.Context(), func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		stopped = true
		return ctx.Err()
	}, func(context.Context) error {
		<-started
		return sessionErr
	})
	if err != sessionErr || !stopped {
		t.Fatalf("err = %v, discovery stopped = %t", err, stopped)
	}

	failed := make(chan struct{})
	err = runWithDiscovery(t.Context(), func(context.Context) error {
		defer close(failed)
		return errors.New("discovery failed")
	}, func(ctx context.Context) error {
		<-failed
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("discovery failure reached the session: %v", err)
	}
}

type stubApplier struct{ err error }

func (a stubApplier) ApplyView(context.Context, agentnetmap.CandidateView) error { return a.err }
func (stubApplier) OnIntegrityError(context.Context, error)                      {}

type countingNotifier struct{ maps, binds int }

func (n *countingNotifier) NotifyRelayMapChanged() { n.maps++ }
func (n *countingNotifier) NotifyBindChanged()     { n.binds++ }

func TestDiscoveryApplierReportsOnlyInstalledViews(t *testing.T) {
	view := agentnetmap.CandidateView{EffectiveView: &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{Addresses: []string{"100.64.0.1/32", "fd12::1/128"}},
	}}
	overlay, n := &overlayAddrs{}, &countingNotifier{}
	refused := errors.New("refused")
	if err := (discoveryApplier{stubApplier{refused}, overlay, n}).ApplyView(t.Context(), view); err != refused {
		t.Fatalf("err = %v", err)
	}
	if overlay.get() != nil || n.maps != 0 || n.binds != 0 {
		t.Fatal("refused view reached discovery")
	}
	if err := (discoveryApplier{stubApplier{}, overlay, n}).ApplyView(t.Context(), view); err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("fd12::1")}
	if !slices.Equal(overlay.get(), want) || n.maps != 1 || n.binds != 1 {
		t.Fatalf("overlay = %v, notifications = %d/%d", overlay.get(), n.maps, n.binds)
	}
}

func TestDiscoveryWithoutDeviceOrReceiverIsIdle(t *testing.T) {
	s := newDiscovery(struct{}{}, adapterName(struct{}{}, "zhlab-wg"), &lateRelayMaps{}, &overlayAddrs{}, nil)
	ctx, cancel := context.WithCancel(t.Context())
	err := runWithDiscovery(ctx, s.Run, func(context.Context) error { cancel(); return nil })
	if err != nil || len(s.Snapshot().Candidates) != 0 {
		t.Fatalf("err = %v, candidates = %d", err, len(s.Snapshot().Candidates))
	}
}

type namedDataplane struct{ name string }

func (n *namedDataplane) AdapterName() string { return n.name }

// macOS names the tunnel only when it starts (ADR-223).
func TestAdapterNameFollowsTheSystem(t *testing.T) {
	dp := &namedDataplane{}
	name := adapterName(dp, "zedhub0")
	if got := name(); got != "zedhub0" {
		t.Fatalf("before the start = %q", got)
	}
	dp.name = "utun7"
	if got := name(); got != "utun7" {
		t.Fatalf("running = %q", got)
	}
	if got := adapterName(struct{}{}, "zedhub0")(); got != "zedhub0" {
		t.Fatalf("Linux = %q", got)
	}
}
