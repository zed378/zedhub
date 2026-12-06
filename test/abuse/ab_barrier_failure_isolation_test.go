package abuse

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
)

// ADR-055/098: even when nft cannot be used again, shutdown must attempt
// owned-link teardown after isolation and preserve the filter on uncertainty.
func TestAB10_BarrierFailureShutdownStillTearsDown(t *testing.T) {
	for _, isolationFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "isolated", true: "isolation_failed"}[isolationFails], func(t *testing.T) {
			f := &abRuntimeFilter{}
			d := &barrierExitDevice{failIsolation: isolationFails}
			i := newABRuntimeInstaller(t, f, d, &abRuntimeStore{}, newABRuntimeClock(1000))
			if err := i.Start(t.Context(), abRuntimeMachinePub()); err != nil {
				t.Fatal(err)
			}
			f.failMethod, f.failErr = "CloseGate", filter.ErrTransactionUnknownOutcome
			if err := i.Down(t.Context()); !errors.Is(err, install.ErrFilterUnavailable) && !errors.Is(err, install.ErrFilterIsolationFailed) {
				t.Fatalf("lost filter failure: %v", err)
			}
			if !d.tornDown {
				t.Fatal("shutdown left owned link: filter failure prevented teardown")
			}
			if f.wasDeleted() {
				t.Fatal("unknown filter outcome allowed table deletion")
			}
		})
	}
}

type barrierExitDevice struct {
	abRuntimeDataplane
	failIsolation bool
	tornDown      bool
}

func (d *barrierExitDevice) Isolate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.failIsolation {
		return errors.New("synthetic isolation failure")
	}
	return d.abRuntimeDataplane.Isolate(ctx)
}
func (d *barrierExitDevice) Teardown(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.tornDown = true
	return nil
}

// AB-10/12: a Step 2 error after an installed snapshot must revoke the
// adapter generation, preserve the filter cause and isolate the data plane.
func TestAB10_BarrierReplaceFailurePreservesCauseAndRevokesView(t *testing.T) {
	f := &abRuntimeFilter{}
	d := &abRuntimeDataplane{}
	clk := newABRuntimeClock(1000)
	i := newABRuntimeInstaller(t, f, d, &abRuntimeStore{}, clk)
	if err := i.Start(t.Context(), abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	views, err := adapters.NewViews(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(views.Detach)
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: abRuntimeNetUUID, NodeID: abRuntimeNodeUUID, SelfNodePubKey: abRuntimeNodePub(),
		Applier: barrierRevokingApplier{abRuntimeApplier{i, abRuntimeMachinePub()}, views},
		MonoNow: clk.NowMono, WallNow: clk.NowWall,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := r.HandleNetmap(ctx, abRuntimeSnapshot(1, 1, 1, 1000, 4300, 4600)); err != nil {
		t.Fatal(err)
	}
	if err := views.Publish(adapters.InstalledView{Installation: i.Status(), Netmap: r.Status(), Deadline: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	_, lifetime := views.Installed()
	f.failMethod, f.failErr = "ReplaceSets", filter.ErrTransactionFailed
	err = r.HandleNetmap(ctx, abRuntimeSnapshot(1, 2, 2, 1000, 4300, 4600))
	if !errors.Is(err, filter.ErrTransactionFailed) || !errors.Is(err, install.ErrFilterUnavailable) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("Step 2 failure lost its uncanceled filter cause: %v", err)
	}
	if lifetime.Err() == nil || i.Status().GateOpen || f.isOpen() || d.isolations() == 0 {
		t.Fatal("Step 2 failure retained authority or attachment")
	}
}

type barrierRevokingApplier struct {
	abRuntimeApplier
	views *adapters.Views
}

func (a barrierRevokingApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	a.views.Detach()
	return a.abRuntimeApplier.ApplyView(ctx, c)
}

func (a barrierRevokingApplier) OnIntegrityError(ctx context.Context, err error) {
	a.views.Detach()
	a.abRuntimeApplier.OnIntegrityError(ctx, err)
}
