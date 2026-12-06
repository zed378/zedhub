package runtime

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/install"
)

type floorInstaller struct {
	fakeInstaller
	floor uint64
}

func (f *floorInstaller) Status() install.Status { return install.Status{RevisionFloor: f.floor} }

type floorReceiver struct {
	fakeNetmaps
	floor    uint64
	seedErr  error
	detaches atomic.Int32
}

func (f *floorReceiver) SeedRevisionFloor(floor uint64) error {
	if f.seedErr != nil {
		return f.seedErr
	}
	if floor < f.floor {
		return errors.New("floor regression")
	}
	f.floor = floor
	return nil
}
func (f *floorReceiver) Detach() { f.detaches.Add(1) }

func TestAB10_RuntimeSeedsFloorBeforeEveryControlSession(t *testing.T) {
	inst := &floorInstaller{floor: 17}
	recv := &floorReceiver{}
	var floors []uint64
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: inst, Netmaps: recv, Control: controlSessionFunc(func(context.Context) error {
			floors = append(floors, recv.floor)
			return nil
		}), LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.Run(context.Background()); !errors.Is(err, ErrControlSessionStopped) {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(floors, []uint64{17, 17}) {
		t.Fatalf("control saw floors %v, want [17 17]", floors)
	}
}

func TestAB10_RuntimeSeedFailureNeverStartsControl(t *testing.T) {
	inst := &floorInstaller{floor: 17}
	recv := &floorReceiver{seedErr: errors.New("SYNTHETIC_SECRET_seed")}
	var called atomic.Bool
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: inst, Netmaps: recv, Control: controlSessionFunc(func(context.Context) error { called.Store(true); return nil }),
		LeaseCheckInterval: time.Second, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	err = r.Run(context.Background())
	if called.Load() {
		t.Fatal("control started after floor seed failed")
	}
	if err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatalf("unsafe seed error: %v", err)
	}
	if inst.downs != 1 {
		t.Fatalf("failed startup cleanup = %d", inst.downs)
	}
}

func TestAB10_RuntimeDoesNotDetachWhileWriterLingers(t *testing.T) {
	inst := &floorInstaller{floor: 17}
	recv := &floorReceiver{}
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	started := make(chan struct{})
	exited := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := New(Config{Keys: keyStoreFunc(func(context.Context) ([32]byte, error) { return [32]byte{1}, nil }),
		Installer: inst, Netmaps: recv, Control: controlSessionFunc(func(context.Context) error {
			close(started)
			<-release
			close(exited)
			return nil
		}), LeaseCheckInterval: time.Second, ShutdownTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrShutdown) {
			t.Errorf("shutdown: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("shutdown blocked")
	}
	got := recv.detaches.Load()
	// Hard rule 3: a stuck writer must not leave the gate open, so teardown runs
	// once after the shared budget even though the writer is still alive.
	if inst.downs != 1 {
		t.Fatalf("installer teardown calls with a stuck writer = %d, want 1", inst.downs)
	}
	close(release)
	<-exited
	if got > 1 {
		t.Fatalf("detached %d times, want at most one best-effort detach", got)
	}
}
