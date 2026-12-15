//go:build linux

package state

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestAB10_StateReplacementCrashOrder(t *testing.T) {
	_, pending := fixture(t)
	committed := pending
	committed.CommittedInstall = pending.PendingCandidate
	committed.Pending = false
	committed.PendingCandidate = CandidateMeta{}
	const exitAtBoundary = 73
	if stop := os.Getenv("ZEDHUB_TEST_STATE_CRASH"); stop != "" {
		dir, err := filepath.Abs("state")
		if err != nil {
			t.Fatal(err)
		}
		store, err := OpenFileStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		// ADR-089: exiting inside Save bypasses deferred temporary file removal.
		ops := defaultFileOperations()
		switch stop {
		case "temporary":
			ops.rename = func(int, string, string, uint) error {
				os.Exit(exitAtBoundary)
				return nil
			}
		case "renamed":
			ops.syncDir = func(int) error {
				os.Exit(exitAtBoundary)
				return nil
			}
		default:
			t.Fatal("unknown crash boundary")
		}
		store.ops = &ops
		t.Fatalf("missed interruption: %v", store.Save(committed))
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, stop := range []string{"temporary", "renamed"} {
		t.Run(stop, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "state")
			store, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Save(pending); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestAB10_StateReplacementCrashOrder$")
			cmd.Dir = root
			cmd.Env = append(cmd.Environ(), "ZEDHUB_TEST_STATE_CRASH="+stop)
			var exit *exec.ExitError
			if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != exitAtBoundary {
				t.Fatalf("child missed crash boundary: %v", err)
			}
			want := committed
			if stop == "temporary" {
				want = pending
				files, err := filepath.Glob(filepath.Join(dir, ".install-state-*.tmp"))
				if err != nil || len(files) != 1 {
					t.Fatal("expected one orphaned temporary record")
				}
				raw, err := os.ReadFile(files[0])
				if err != nil {
					t.Fatal(err)
				}
				orphan, err := DecodeAndVerifyRecord(store.hmacKey, raw, nil)
				if err != nil || orphan == nil || *orphan != committed {
					t.Fatal("orphan was not a complete authenticated commit")
				}
			}
			reopened, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			binding := ExpectedBinding{
				NetworkID: pending.NetworkID, RecipientNodeID: pending.RecipientNodeID,
				MachinePublicKey: pending.MachinePublicKey, NodePublicKey: pending.NodePublicKey,
				ControllerOrigin: pending.ControllerOrigin,
			}
			got, exists, err := reopened.Load(binding, true)
			if err != nil || !exists || got == nil || *got != want {
				t.Fatalf("restart did not recover the complete named record: %v", err)
			}
			old := committed
			old.CommittedInstall = pending.CommittedInstall
			old.RevisionFloor = old.CommittedInstall.PolicyRevision
			if err := reopened.Save(old); !errors.Is(err, ErrRevisionRollback) {
				t.Fatalf("rollback after crash: %v", err)
			}
		})
	}
}
