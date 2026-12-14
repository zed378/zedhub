package abuse

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB10_Runtime_FailedSetupLeavesNothingPermissive(t *testing.T) {
	t.Run("key load failure", func(t *testing.T) {
		f := &abRuntimeFilter{}
		d := &abRuntimeDataplane{}
		s := &abRuntimeStore{}
		inst := newABRuntimeInstaller(t, f, d, s, newABRuntimeClock(1000))
		clk := newABRuntimeClock(1000)

		rt, err := agentruntime.New(agentruntime.Config{
			Keys: abRuntimeKeyFunc(func(context.Context) ([32]byte, error) {
				return [32]byte{}, errors.New("SYNTHETIC_SECRET_key_load")
			}),
			Installer: inst,
			Control: abRuntimeSessionFunc(func(context.Context) error {
				t.Fatal("control started after key failure")
				return nil
			}),
			Netmaps:            newABRuntimeReceiver(t, inst, clk),
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.Run(context.Background()); !errors.Is(err, agentruntime.ErrKeyLoad) {
			t.Fatalf("Run error = %v, want ErrKeyLoad", err)
		}
		if f.isOpen() || inst.Status().GateOpen {
			t.Fatal("gate opened after key load failure")
		}
	})

	t.Run("installer start failure", func(t *testing.T) {
		f := &abRuntimeFilter{failMethod: "EnsureClosedTable"}
		d := &abRuntimeDataplane{}
		s := &abRuntimeStore{}
		inst := newABRuntimeInstaller(t, f, d, s, newABRuntimeClock(1000))
		clk := newABRuntimeClock(1000)

		rt, err := agentruntime.New(agentruntime.Config{
			Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
			Installer: inst,
			Control: abRuntimeSessionFunc(func(context.Context) error {
				t.Fatal("control started after installer start failure")
				return nil
			}),
			Netmaps:            newABRuntimeReceiver(t, inst, clk),
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.Run(context.Background()); !errors.Is(err, agentruntime.ErrInstallerStart) {
			t.Fatalf("Run error = %v, want ErrInstallerStart", err)
		}
		if f.isOpen() || inst.Status().GateOpen || d.isolations() == 0 {
			t.Fatalf("failed start did not isolate and keep gate closed (open=%v iso=%d)", f.isOpen(), d.isolations())
		}
	})

	t.Run("mid-barrier failure during runtime", func(t *testing.T) {
		f := &abRuntimeFilter{failMethod: "ReplaceSets"}
		d := &abRuntimeDataplane{}
		s := &abRuntimeStore{}
		clk := newABRuntimeClock(1000)
		inst := newABRuntimeInstaller(t, f, d, s, clk)
		recv := newABRuntimeReceiver(t, inst, clk)

		applyDone := make(chan error, 1)
		rt, err := agentruntime.New(agentruntime.Config{
			Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
			Installer: inst,
			Control: abRuntimeSessionFunc(func(ctx context.Context) error {
				applyDone <- recv.HandleNetmap(ctx, abRuntimeSnapshot(1, 1, 1, 1000, 1000+3600-300, 1000+3600))
				<-ctx.Done()
				return ctx.Err()
			}),
			Netmaps:            recv,
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rt.Run(ctx) }()

		if err := <-applyDone; !errors.Is(err, install.ErrFilterUnavailable) {
			cancel()
			t.Logf("run ended: %v", <-done)
			t.Fatalf("HandleNetmap error = %v, want ErrFilterUnavailable", err)
		}
		if f.isOpen() || inst.Status().GateOpen || d.isolations() == 0 {
			cancel()
			t.Logf("run ended: %v", <-done)
			t.Fatalf("barrier failure left permissive state (open=%v iso=%d)", f.isOpen(), d.isolations())
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run error = %v", err)
		}
	})

	t.Run("restart with persisted record stays closed during outage", func(t *testing.T) {
		f := &abRuntimeFilter{}
		d := &abRuntimeDataplane{}
		s := &abRuntimeStore{
			rec: &state.Record{
				BootID:                 [16]byte{1},
				NetworkID:              abRuntimeNetUUID,
				RecipientNodeID:        abRuntimeNodeUUID,
				MachinePublicKey:       abRuntimeMachinePub(),
				NodePublicKey:          abRuntimeNodePub(),
				LastObservedWallUnixNs: 1000 * int64(time.Second),
				RevisionFloor:          5,
				HasCommitted:           true,
				CommittedInstall: state.CandidateMeta{
					PolicyRevision: 5,
					HistoryEpoch:   1,
					Seq:            2,
				},
				ControllerOrigin: "https://controller.example",
			},
		}
		clk := newABRuntimeClock(1000)
		inst := newABRuntimeInstaller(t, f, d, s, clk)
		recv := newABRuntimeReceiver(t, inst, clk)

		started := make(chan struct{})
		rt, err := agentruntime.New(agentruntime.Config{
			Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
			Installer: inst,
			Control: abRuntimeSessionFunc(func(ctx context.Context) error {
				close(started)
				<-ctx.Done()
				return ctx.Err()
			}),
			Netmaps:            recv,
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- rt.Run(ctx) }()
		<-started

		st := inst.Status()
		if !st.Started || st.GateOpen || st.HasActiveSessionSnapshot || st.RevisionFloor != 5 || recv.Status().RevisionFloor != 5 || f.isOpen() {
			cancel()
			t.Logf("run ended: %v", <-done)
			t.Fatalf("persisted record reopened or installer/receiver lost floor on restart: installer=%+v receiver=%+v", st, recv.Status())
		}
		delta := &controlv1.NetmapEnvelope{
			ProtocolMajor:   1,
			NetworkId:       abRuntimeNetUUID,
			RecipientNodeId: abRuntimeNodeUUID,
			HistoryEpoch:    1,
			Seq:             3,
			BaseSeq:         2,
			PolicyRevision:  6,
			Payload: &controlv1.NetmapEnvelope_Delta{
				Delta: &controlv1.NetmapDelta{},
			},
		}
		if err := recv.HandleNetmap(context.Background(), delta); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
			cancel()
			t.Logf("run ended: %v", <-done)
			t.Fatalf("delta before fresh snapshot error = %v, want ErrSequenceDivergence", err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run error = %v", err)
		}
	})
}

func TestAB13_Runtime_OutageValidLeaseThenExpiryClosesGate(t *testing.T) {
	f := &abRuntimeFilter{}
	d := &abRuntimeDataplane{}
	s := &abRuntimeStore{}
	clk := newABRuntimeClock(1000)
	inst := newABRuntimeInstaller(t, f, d, s, clk)
	recv := newABRuntimeReceiver(t, inst, clk)

	deliverCh := make(chan *controlv1.NetmapEnvelope, 4)
	deliverErr := make(chan error, 4)
	started := make(chan struct{})

	rt, err := agentruntime.New(agentruntime.Config{
		Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
		Installer: inst,
		Control: abRuntimeSessionFunc(func(ctx context.Context) error {
			close(started)
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case env := <-deliverCh:
					deliverErr <- recv.HandleNetmap(ctx, env)
				}
			}
		}),
		Netmaps:            recv,
		Clock:              clk,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	<-started

	// Node key expires at 1000 + 1200 = 2200 -> conservative cutoff at 2200 - 300 = 1900 (15m).
	deliverCh <- abRuntimeSnapshot(1, 1, 1, 1000, 1900, 2200)
	if err := <-deliverErr; err != nil {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatalf("initial snapshot failed: %v", err)
	}
	if !f.isOpen() || !inst.Status().GateOpen {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("gate did not open after valid snapshot")
	}

	// Simulate controller outage for 10m (now=1600, still before cutoff 1900).
	clk.advance(10 * time.Minute)
	clk.tick()
	abRuntimeWaitUntil(t, time.Second, func() bool {
		return recv.Status().HasInstalled && !recv.Status().LeaseExpired
	})
	if !f.isOpen() || !inst.Status().GateOpen {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("gate closed prematurely during valid offline lease")
	}

	// Advance past not_after - 5 min (now=1900): runtime tick must close gate while keeping control alive.
	clk.advance(5 * time.Minute)
	clk.tick()
	abRuntimeWaitUntil(t, time.Second, func() bool {
		return !inst.Status().GateOpen && recv.Status().LeaseExpired
	})
	if f.isOpen() {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("filter gate stayed open after key expiry cutoff")
	}

	// Controller recovers with a fresh snapshot (key expiry 48h out, so 24h monotonic lease caps it).
	deliverCh <- abRuntimeSnapshot(2, 1, 2, 1900, 1900+86400, 1900+48*3600)
	if err := <-deliverErr; err != nil {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatalf("recovery snapshot failed: %v", err)
	}
	if !f.isOpen() || !inst.Status().GateOpen || recv.Status().LeaseExpired {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("gate did not reopen after fresh authenticated snapshot")
	}

	// Advance monotonic+wall clock by 24h (ADR-045 lease ceiling) -> must close gate.
	clk.advance(24 * time.Hour)
	clk.tick()
	abRuntimeWaitUntil(t, time.Second, func() bool {
		return !inst.Status().GateOpen && recv.Status().LeaseExpired
	})
	if f.isOpen() {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("filter gate stayed open past 24h offline lease")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run error = %v", err)
	}
}

// ADR-057: an orderly local down/up during an outage cannot reuse the old lease.
func TestAB13_Runtime_ManagedRestartDuringOutageRequiresFreshSnapshot(t *testing.T) {
	f := &abRuntimeFilter{}
	clk := newABRuntimeClock(1000)
	inst := newABRuntimeInstaller(t, f, &abRuntimeDataplane{}, &abRuntimeStore{}, clk)
	recv := newABRuntimeReceiver(t, inst, clk)
	deliver := make(chan *controlv1.NetmapEnvelope)
	applied := make(chan error, 1)
	started := make(chan struct{}, 1)
	rt, err := agentruntime.New(agentruntime.Config{
		Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
		Installer: inst, Netmaps: recv, Clock: clk,
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
		Control: abRuntimeSessionFunc(func(ctx context.Context) error {
			started <- struct{}{}
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case env := <-deliver:
					applied <- recv.HandleNetmap(ctx, env)
				}
			}
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	managed, err := agentruntime.NewManaged(parent, rt, abRuntimePrepareFunc(func(context.Context, string, string, []byte) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if err := managed.Down(ctx); err != nil {
			t.Error(err)
		}
	})
	upDone := make(chan error, 1)
	go func() { upDone <- managed.Up(parent, "", "", "") }()
	<-started
	deliver <- abRuntimeSnapshot(1, 1, 1, 1000, 87400, 173800)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if !f.isOpen() {
		t.Fatal("initial authenticated snapshot did not open gate")
	}
	if err := <-upDone; err != nil {
		t.Fatal(err)
	}
	if err := managed.Down(parent); err != nil {
		t.Fatal(err)
	}
	go func() { upDone <- managed.Up(parent, "", "", "") }()
	<-started
	if f.isOpen() || inst.Status().GateOpen {
		t.Fatal("restart reused offline authorization")
	}
	deliver <- abRuntimeSnapshot(2, 1, 2, 1000, 87400, 173800)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if !f.isOpen() {
		t.Fatal("fresh authenticated snapshot did not restore gate")
	}
	if err := <-upDone; err != nil {
		t.Fatal(err)
	}
}

func TestAB13_Runtime_WallClockJumpPastKeyCutoffClosesGate(t *testing.T) {
	f := &abRuntimeFilter{}
	d := &abRuntimeDataplane{}
	s := &abRuntimeStore{}
	clk := newABRuntimeClock(1000)
	inst := newABRuntimeInstaller(t, f, d, s, clk)
	recv := newABRuntimeReceiver(t, inst, clk)

	applied := make(chan error, 1)
	rt, err := agentruntime.New(agentruntime.Config{
		Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
		Installer: inst,
		Control: abRuntimeSessionFunc(func(ctx context.Context) error {
			applied <- recv.HandleNetmap(ctx, abRuntimeSnapshot(1, 1, 1, 1000, 1900, 2200))
			<-ctx.Done()
			return ctx.Err()
		}),
		Netmaps:            recv,
		Clock:              clk,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()

	if err := <-applied; err != nil {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal(err)
	}
	if !inst.Status().GateOpen {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("gate did not open")
	}

	// Step wall clock forward past not_after - 5 min (1900) while monotonic advances only 1s.
	clk.advanceSplit(time.Second, 15*time.Minute)
	clk.tick()
	abRuntimeWaitUntil(t, time.Second, func() bool {
		return !inst.Status().GateOpen
	})
	if f.isOpen() {
		cancel()
		t.Logf("run ended: %v", <-done)
		t.Fatal("gate stayed open after wall clock passed key expiry cutoff")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run error = %v", err)
	}
}

func TestAB05_Runtime_SingleActiveSessionAcrossRepeatedUpDownAndStuckStop(t *testing.T) {
	f := &abRuntimeFilter{}
	d := &abRuntimeDataplane{}
	s := &abRuntimeStore{}
	clk := newABRuntimeClock(1000)
	inst := newABRuntimeInstaller(t, f, d, s, clk)
	recv := newABRuntimeReceiver(t, inst, clk)

	var active, maxActive atomic.Int32
	var stuckMode atomic.Bool
	releaseStuck := make(chan struct{})
	sessionStarted := make(chan struct{}, 4)

	rt, err := agentruntime.New(agentruntime.Config{
		Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
		Installer: inst,
		Control: abRuntimeSessionFunc(func(ctx context.Context) error {
			cur := active.Add(1)
			defer active.Add(-1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			sessionStarted <- struct{}{}
			if stuckMode.Load() {
				<-releaseStuck
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}),
		Netmaps:            recv,
		Clock:              clk,
		LeaseCheckInterval: time.Second,
		ShutdownTimeout:    25 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Cycle 1: normal up/down with concurrent Run attempt rejected.
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- rt.Run(ctx1) }()
	<-sessionStarted
	if err := rt.Run(context.Background()); !errors.Is(err, agentruntime.ErrAlreadyRunning) {
		cancel1()
		t.Logf("run ended: %v", <-done1)
		t.Fatalf("concurrent Run = %v, want ErrAlreadyRunning", err)
	}
	cancel1()
	if err := <-done1; err != nil {
		t.Fatalf("cycle 1 error = %v", err)
	}
	if !f.wasDeleted() {
		t.Fatal("cycle 1 teardown did not delete owned table")
	}

	// Cycle 2: stuck ControlSession exceeds ShutdownTimeout, yet dataplane still tears down.
	f.resetDeleted()
	stuckMode.Store(true)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- rt.Run(ctx2) }()
	<-sessionStarted
	cancel2()
	if err := <-done2; !errors.Is(err, agentruntime.ErrShutdown) {
		close(releaseStuck)
		t.Fatalf("stuck shutdown error = %v, want ErrShutdown", err)
	}
	if !f.wasDeleted() || f.isOpen() {
		close(releaseStuck)
		t.Fatal("stuck control session prevented dataplane teardown")
	}
	if err := rt.Run(context.Background()); !errors.Is(err, agentruntime.ErrAlreadyRunning) {
		close(releaseStuck)
		t.Fatalf("Run while lingering session alive = %v, want ErrAlreadyRunning", err)
	}

	stuckMode.Store(false)
	close(releaseStuck)
	abRuntimeWaitUntil(t, time.Second, func() bool { return active.Load() == 0 })

	// Cycle 3: fresh Run succeeds after lingering session exits.
	ctx3, cancel3 := context.WithCancel(context.Background())
	done3 := make(chan error, 1)
	go func() { done3 <- rt.Run(ctx3) }()
	<-sessionStarted
	cancel3()
	if err := <-done3; err != nil {
		t.Fatalf("cycle 3 error = %v", err)
	}
	if maxActive.Load() != 1 {
		t.Fatalf("max concurrent control sessions = %d, want 1", maxActive.Load())
	}
}

func TestAB21_Runtime_NoSecretsInErrorsAcrossLifecycleFailures(t *testing.T) {
	assertCleanErr := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(err.Error())); scanErr != nil {
			t.Fatal("error leaked secret")
		}
	}

	t.Run("key failure", func(t *testing.T) {
		clk := newABRuntimeClock(1000)
		inst := newABRuntimeInstaller(t, &abRuntimeFilter{}, &abRuntimeDataplane{}, &abRuntimeStore{}, clk)
		rt, err := agentruntime.New(agentruntime.Config{
			Keys: abRuntimeKeyFunc(func(context.Context) ([32]byte, error) {
				return [32]byte{}, errors.New("SYNTHETIC_SECRET_key_failure")
			}),
			Installer:          inst,
			Control:            abRuntimeSessionFunc(func(context.Context) error { return nil }),
			Netmaps:            newABRuntimeReceiver(t, inst, clk),
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		assertCleanErr(t, rt.Run(context.Background()))
	})

	t.Run("installer start failure", func(t *testing.T) {
		clk := newABRuntimeClock(1000)
		f := &abRuntimeFilter{failMethod: "EnsureClosedTable", failErr: errors.New("SYNTHETIC_SECRET_filter_start")}
		inst := newABRuntimeInstaller(t, f, &abRuntimeDataplane{}, &abRuntimeStore{}, clk)
		rt, err := agentruntime.New(agentruntime.Config{
			Keys:               abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
			Installer:          inst,
			Control:            abRuntimeSessionFunc(func(context.Context) error { return nil }),
			Netmaps:            newABRuntimeReceiver(t, inst, clk),
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		assertCleanErr(t, rt.Run(context.Background()))
	})

	t.Run("control and shutdown failure", func(t *testing.T) {
		clk := newABRuntimeClock(1000)
		d := &abRuntimeDataplane{teardownErr: errors.New("SYNTHETIC_SECRET_teardown")}
		inst := newABRuntimeInstaller(t, &abRuntimeFilter{}, d, &abRuntimeStore{}, clk)
		rt, err := agentruntime.New(agentruntime.Config{
			Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
			Installer: inst,
			Control: abRuntimeSessionFunc(func(context.Context) error {
				return errors.New("SYNTHETIC_SECRET_control_session")
			}),
			Netmaps:            newABRuntimeReceiver(t, inst, clk),
			Clock:              clk,
			LeaseCheckInterval: time.Second,
			ShutdownTimeout:    time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		assertCleanErr(t, rt.Run(context.Background()))
	})
}

const (
	abRuntimeNetUUID  = "11111111-1111-4111-8111-111111111111"
	abRuntimeNodeUUID = "22222222-2222-4222-8222-222222222222"
	abRuntimePeerUUID = "33333333-3333-4333-8333-333333333333"
)

type abRuntimePrepareFunc func(context.Context, string, string, []byte) error

func (f abRuntimePrepareFunc) PrepareUp(ctx context.Context, controller, network string, key []byte) error {
	return f(ctx, controller, network, key)
}

func TestAB10_RuntimeManagedDeadlineKeepsConnectingAndDownDetaches(t *testing.T) {
	clk := newABRuntimeClock(1000)
	inst := newABRuntimeInstaller(t, &abRuntimeFilter{}, &abRuntimeDataplane{}, &abRuntimeStore{}, clk)
	recv := newABRuntimeReceiver(t, inst, clk)
	started := make(chan struct{}, 2)
	apply := make(chan struct{}, 1)
	applied := make(chan error, 1)
	var probeCancels atomic.Int32
	rt, err := agentruntime.New(agentruntime.Config{
		Keys:      abRuntimeKeyFunc(func(context.Context) ([32]byte, error) { return abRuntimeMachinePub(), nil }),
		Installer: inst, Netmaps: recv, Clock: clk,
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second,
		CancelProbes: func() { probeCancels.Add(1) },
		Control: abRuntimeSessionFunc(func(ctx context.Context) error {
			started <- struct{}{}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-apply:
				applied <- recv.HandleNetmap(ctx, abRuntimeSnapshot(1, 1, 1, 1000, 2000, 3000))
			}
			<-ctx.Done()
			return ctx.Err()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	parent, stop := context.WithCancel(context.Background())
	defer stop()
	m, err := agentruntime.NewManaged(parent, rt, abRuntimePrepareFunc(func(_ context.Context, _, network string, _ []byte) error {
		if network != abRuntimeNetUUID {
			return errors.New("wrong network")
		}
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := m.Down(ctx); err != nil {
			t.Error(err)
		}
	})
	for cycle := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		err := m.Up(ctx, "", abRuntimeNetUUID, "")
		cancel()
		if !errors.Is(err, agentruntime.ErrNotConnected) {
			t.Fatalf("closed up: %v", err)
		}
		<-started
		if cycle == 0 {
			apply <- struct{}{}
			if err := <-applied; err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			err := m.Up(ctx, "", "", "")
			cancel()
			if err != nil || !inst.Status().GateOpen {
				t.Fatalf("ready up: %v", err)
			}
		}
		if err := m.Down(context.Background()); err != nil {
			t.Fatal(err)
		}
		if recv.Status().HasInstalled || len(recv.AuthorizedPeers()) != 0 || inst.Status().GateOpen {
			t.Fatal("down retained overlay authorization")
		}
	}
	if probeCancels.Load() != 2 {
		t.Fatalf("probe cancellations = %d", probeCancels.Load())
	}
}

func abRuntimeMachinePub() [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = 0x21
	}
	return k
}

func abRuntimeNodePub() [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = 0x11
	}
	return k
}

func abRuntimePeerPub() [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = 0x33
	}
	return k
}

func abRuntimeSnapshot(epoch, seq, rev uint64, issued, expires, keyExpires int64) *controlv1.NetmapEnvelope {
	np := abRuntimeNodePub()
	pp := abRuntimePeerPub()
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		NetworkId:         abRuntimeNetUUID,
		RecipientNodeId:   abRuntimeNodeUUID,
		HistoryEpoch:      epoch,
		Seq:               seq,
		PolicyRevision:    rev,
		LeaseIssuedUnixS:  issued,
		LeaseExpiresUnixS: expires,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              abRuntimeNodeUUID,
					NetworkId:           abRuntimeNetUUID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       np[:],
					Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
					NodeKeyExpiresUnixS: keyExpires,
				},
				Peers: []*controlv1.PeerView{
					{
						NodeId:              abRuntimePeerUUID,
						LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodePublicKey:       pp[:],
						AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
						Endpoints:           []string{"198.51.100.2:51820"},
						NodeKeyExpiresUnixS: keyExpires,
						MayInitiateEcho:     true,
					},
				},
			},
		},
	}
}

func newABRuntimeInstaller(t *testing.T, f filter.Manager, d wg.Dataplane, s state.Store, clk *abRuntimeClock) *install.Installer {
	t.Helper()
	priv, err := wg.NewPrivateKey([32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := install.NewInstaller(install.Config{
		Local: admission.LocalIdentity{
			NetworkID:     abRuntimeNetUUID,
			NodeID:        abRuntimeNodeUUID,
			NodePublicKey: abRuntimeNodePub(),
		},
		NodePrivateKey:   priv,
		ControllerOrigin: "https://controller.example",
		ListenPort:       51820,
		Filter:           f,
		Dataplane:        d,
		StateStore:       s,
		Clock:            clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	return inst
}

func newABRuntimeReceiver(t *testing.T, inst *install.Installer, clk *abRuntimeClock) *agentnetmap.Receiver {
	t.Helper()
	recv, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID:      abRuntimeNetUUID,
		NodeID:         abRuntimeNodeUUID,
		SelfNodePubKey: abRuntimeNodePub(),
		Applier:        &abRuntimeApplier{installer: inst, machinePub: abRuntimeMachinePub()},
		MonoNow:        clk.NowMono,
		WallNow:        clk.NowWall,
	})
	if err != nil {
		t.Fatal(err)
	}
	return recv
}

type abRuntimeApplier struct {
	installer  *install.Installer
	machinePub [32]byte
}

func (a *abRuntimeApplier) ApplyView(ctx context.Context, view agentnetmap.CandidateView) error {
	admView, err := candidateToAdmissionView(view)
	if err != nil {
		return err
	}
	return a.installer.Apply(ctx, admView, a.machinePub)
}

func (a *abRuntimeApplier) OnIntegrityError(ctx context.Context, _ error) {
	_ = a.installer.CloseGateOnExpiry(ctx)
}

func candidateToAdmissionView(cv agentnetmap.CandidateView) (admission.View, error) {
	snap := cv.EffectiveView
	self := snap.GetSelf()
	var selfKey [32]byte
	copy(selfKey[:], self.GetNodePublicKey())

	selfAddrs := make([]netip.Prefix, 0, len(self.GetAddresses()))
	for _, raw := range self.GetAddresses() {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return admission.View{}, err
		}
		selfAddrs = append(selfAddrs, pfx)
	}

	peers := make([]admission.PeerConfig, 0, len(snap.GetPeers()))
	for _, p := range snap.GetPeers() {
		var pKey [32]byte
		copy(pKey[:], p.GetNodePublicKey())
		allowed := make([]netip.Prefix, 0, len(p.GetAllowedIps()))
		for _, raw := range p.GetAllowedIps() {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return admission.View{}, err
			}
			allowed = append(allowed, pfx)
		}
		eps := make([]netip.AddrPort, 0, len(p.GetEndpoints()))
		for _, raw := range p.GetEndpoints() {
			ap, err := netip.ParseAddrPort(raw)
			if err != nil {
				return admission.View{}, err
			}
			eps = append(eps, ap)
		}
		peers = append(peers, admission.PeerConfig{
			NodeID:              p.GetNodeId(),
			NodePublicKey:       pKey,
			AllowedIPs:          allowed,
			Endpoints:           eps,
			LifecycleState:      admission.NodeLifecycleState(p.GetLifecycleState()), // #nosec G115 -- validated enum in 0..5
			NodeKeyExpiresUnixS: p.GetNodeKeyExpiresUnixS(),
			MayInitiateEcho:     p.GetMayInitiateEcho(),
		})
	}

	grants := make([]admission.InboundGrant, 0, len(snap.GetInboundGrants()))
	for _, g := range snap.GetInboundGrants() {
		srcs := make([]netip.Prefix, 0, len(g.GetSourceIps()))
		for _, raw := range g.GetSourceIps() {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return admission.View{}, err
			}
			srcs = append(srcs, pfx)
		}
		grants = append(grants, admission.InboundGrant{
			GrantID:      g.GetGrantId(),
			SourceNodeID: g.GetSourceNodeId(),
			SourceIPs:    srcs,
		})
	}

	var baseSeq uint64
	leaseIssued, leaseExpires := cv.LeaseIssuedUnixS, cv.LeaseExpiresUnixS
	if !cv.IsSnapshot && cv.Seq > 0 {
		baseSeq = cv.Seq - 1
		// ADR-045/051: a delta never refreshes the snapshot lease, so its
		// admission view carries none, as in the daemon's viewApplier.
		leaseIssued, leaseExpires = 0, 0
	}

	return admission.View{
		NetworkID:         self.GetNetworkId(),
		RecipientNodeID:   self.GetNodeId(),
		HistoryEpoch:      cv.HistoryEpoch,
		Seq:               cv.Seq,
		BaseSeq:           baseSeq,
		PolicyRevision:    cv.PolicyRevision,
		IsSnapshot:        cv.IsSnapshot,
		LeaseIssuedUnixS:  leaseIssued,
		LeaseExpiresUnixS: leaseExpires,
		EnvelopeDigest:    cv.EnvelopeDigest,
		AuthDigest:        cv.AuthDigest,
		Self: admission.SelfConfig{
			NodeID:              self.GetNodeId(),
			NetworkID:           self.GetNetworkId(),
			LifecycleState:      admission.NodeLifecycleState(self.GetLifecycleState()), // #nosec G115 -- validated enum in 0..5
			NodePublicKey:       selfKey,
			Addresses:           selfAddrs,
			NodeKeyExpiresUnixS: self.GetNodeKeyExpiresUnixS(),
		},
		Peers:         peers,
		InboundGrants: grants,
	}, nil
}

type abRuntimeKeyFunc func(context.Context) ([32]byte, error)

func (f abRuntimeKeyFunc) LoadMachinePublicKey(ctx context.Context) ([32]byte, error) {
	return f(ctx)
}

type abRuntimeSessionFunc func(context.Context) error

func (f abRuntimeSessionFunc) Run(ctx context.Context) error { return f(ctx) }

type abRuntimeFilter struct {
	mu         sync.Mutex
	open       bool
	deleted    bool
	failMethod string
	failErr    error
}

func (f *abRuntimeFilter) checkFail(name string) error {
	if f.failMethod == name {
		if f.failErr != nil {
			return f.failErr
		}
		return errors.New("injected filter error")
	}
	return nil
}

func (f *abRuntimeFilter) TableName() string { return filter.DefaultTableName }
func (f *abRuntimeFilter) EnsureClosedTable(context.Context, bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkFail("EnsureClosedTable"); err != nil {
		return err
	}
	f.open = false
	f.deleted = false
	return nil
}
func (f *abRuntimeFilter) CloseGate(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkFail("CloseGate"); err != nil {
		return err
	}
	f.open = false
	return nil
}
func (f *abRuntimeFilter) FlushLiveSets(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checkFail("FlushLiveSets")
}
func (f *abRuntimeFilter) ReplaceSets(context.Context, admission.FilterPolicy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checkFail("ReplaceSets")
}
func (f *abRuntimeFilter) VerifyStaticSets(context.Context, admission.FilterPolicy, string) (*filter.TableSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nil, f.checkFail("VerifyStaticSets")
}
func (f *abRuntimeFilter) OpenGate(context.Context, time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkFail("OpenGate"); err != nil {
		return err
	}
	f.open = true
	return nil
}
func (f *abRuntimeFilter) DeleteTable(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkFail("DeleteTable"); err != nil {
		return err
	}
	f.deleted = true
	return nil
}
func (f *abRuntimeFilter) isOpen() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}
func (f *abRuntimeFilter) wasDeleted() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deleted
}
func (f *abRuntimeFilter) resetDeleted() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = false
}

type abRuntimeDataplane struct {
	mu          sync.Mutex
	isolated    int
	teardownErr error
}

func (d *abRuntimeDataplane) EnsureDevice(context.Context, bool) error   { return nil }
func (d *abRuntimeDataplane) Apply(context.Context, wg.DeviceSpec) error { return nil }
func (d *abRuntimeDataplane) Verify(context.Context, wg.DeviceSpec) error {
	return nil
}
func (d *abRuntimeDataplane) Isolate(context.Context) error {
	d.mu.Lock()
	d.isolated++
	d.mu.Unlock()
	return nil
}
func (d *abRuntimeDataplane) Teardown(context.Context) error { return d.teardownErr }
func (d *abRuntimeDataplane) isolations() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.isolated
}

type abRuntimeStore struct {
	mu  sync.Mutex
	rec *state.Record
}

func (s *abRuntimeStore) CurrentBootID() ([16]byte, error) { return [16]byte{1}, nil }
func (s *abRuntimeStore) Load(state.ExpectedBinding, bool) (*state.Record, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rec == nil {
		return nil, false, nil
	}
	cp := *s.rec
	return &cp, true, nil
}
func (s *abRuntimeStore) Save(rec state.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rec
	s.rec = &cp
	return nil
}
func (s *abRuntimeStore) Invalidate() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec = nil
	return nil
}

type abRuntimeClock struct {
	mu    sync.Mutex
	mono  time.Time
	wall  time.Time
	ticks chan time.Time
}

func newABRuntimeClock(unixSec int64) *abRuntimeClock {
	base := time.Unix(unixSec, 0).UTC()
	return &abRuntimeClock{
		mono:  base,
		wall:  base,
		ticks: make(chan time.Time, 8),
	}
}
func (c *abRuntimeClock) NowMono() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mono
}
func (c *abRuntimeClock) NowWall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}
func (c *abRuntimeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.mono = c.mono.Add(d)
	c.wall = c.wall.Add(d)
	c.mu.Unlock()
}
func (c *abRuntimeClock) advanceSplit(monoD, wallD time.Duration) {
	c.mu.Lock()
	c.mono = c.mono.Add(monoD)
	c.wall = c.wall.Add(wallD)
	c.mu.Unlock()
}
func (c *abRuntimeClock) NewTicker(time.Duration) agentruntime.Ticker {
	return abRuntimeTicker{c.ticks}
}
func (c *abRuntimeClock) tick() {
	c.ticks <- c.NowMono()
}

type abRuntimeTicker struct{ ticks <-chan time.Time }

func (t abRuntimeTicker) C() <-chan time.Time { return t.ticks }
func (abRuntimeTicker) Stop()                 {}

func abRuntimeWaitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("condition not met before timeout")
		}
		time.Sleep(time.Millisecond)
	}
}
