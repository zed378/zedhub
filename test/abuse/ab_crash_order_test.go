package abuse

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

type crashOrderStore struct {
	abRuntimeStore
	stop string
}

func (s *crashOrderStore) Save(rec state.Record) error {
	if err := s.abRuntimeStore.Save(rec); err != nil {
		return err
	}
	if (rec.Pending && s.stop == "pending") || (!rec.Pending && s.stop == "committed") {
		panic(s)
	}
	return nil
}

type crashOrderDevice struct {
	abRuntimeDataplane
	disk *crashOrderStore
}

func (d *crashOrderDevice) Apply(ctx context.Context, spec wg.DeviceSpec) error {
	if err := d.abRuntimeDataplane.Apply(ctx, spec); err != nil {
		return err
	}
	if d.disk.stop == "kernel" {
		panic(d.disk)
	}
	return nil
}

func TestAB10_AB13_InstallationCrashOrder(t *testing.T) {
	for _, stop := range []string{"pending", "kernel", "committed"} {
		t.Run(stop, func(t *testing.T) {
			ctx := t.Context()
			clock := newABRuntimeClock(1000)
			disk := &crashOrderStore{}
			device := &crashOrderDevice{disk: disk}
			gate := &abRuntimeFilter{}
			first := newABRuntimeInstaller(t, gate, device, disk, clock)
			if err := first.Start(ctx, abRuntimeMachinePub()); err != nil {
				t.Fatal(err)
			}
			recv := newABRuntimeReceiver(t, first, clock)
			if err := recv.HandleNetmap(ctx, abRuntimeSnapshot(1, 1, 6, 1000, 87400, 173800)); err != nil {
				t.Fatal(err)
			}
			previous := disk.rec.CommittedInstall
			disk.stop = stop
			func() {
				defer func() {
					if r := recover(); r != disk {
						if r != nil {
							panic(r)
						}
						t.Fatal("installation never reached crash point")
					}
				}()
				if err := recv.HandleNetmap(ctx, abRuntimeSnapshot(1, 2, 7, 1000, 87400, 173800)); err != nil {
					t.Fatal(err)
				}
			}()
			saved := *disk.rec
			if gate.isOpen() || saved.RevisionFloor != 7 || !saved.HasCommitted {
				t.Fatal("interruption lost floor or prior commit, or exposed admission")
			}
			if stop == "committed" {
				if saved.Pending || saved.PendingCandidate != (state.CandidateMeta{}) || saved.CommittedInstall.PolicyRevision != 7 {
					t.Fatal("commit did not replace pending candidate")
				}
			} else if !saved.Pending || saved.PendingCandidate.PolicyRevision != 7 || saved.CommittedInstall != previous {
				t.Fatal("interrupted update did not retain distinct pending and committed revisions")
			}
			restarted := newABRuntimeInstaller(t, gate, &device.abRuntimeDataplane, &disk.abRuntimeStore, clock)
			if err := restarted.Start(ctx, abRuntimeMachinePub()); err != nil {
				t.Fatal(err)
			}
			checkClosed := func() {
				t.Helper()
				s := restarted.Status()
				if gate.isOpen() || s.GateOpen || s.HasActiveSessionSnapshot || s.RevisionFloor != 7 || *disk.rec != saved {
					t.Fatal("restart changed protected state or restored admission from disk")
				}
			}
			checkClosed()
			recv = newABRuntimeReceiver(t, restarted, clock)
			if err := recv.SeedRevisionFloor(restarted.Status().RevisionFloor); err != nil {
				t.Fatal(err)
			}
			if err := recv.HandleNetmap(ctx, abRuntimeSnapshot(2, 1, 6, 1000, 87400, 173800)); err == nil {
				t.Fatal("restart accepted the old revision")
			}
			checkClosed()
			if err := recv.HandleNetmap(ctx, abRuntimeSnapshot(2, 1, 7, 1000, 87400, 173800)); err != nil {
				t.Fatal(err)
			}
			if !gate.isOpen() || !restarted.Status().GateOpen || disk.rec.Pending || disk.rec.CommittedInstall.HistoryEpoch != 2 || disk.rec.CommittedInstall.PolicyRevision != 7 {
				t.Fatal("fresh snapshot did not commit and reopen admission")
			}
		})
	}
}
