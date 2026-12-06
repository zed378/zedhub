package sqlite_test

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ADR-114, AB-10: reopen the database so process-local counters cannot pass.
func TestAB10_HistoryEpochSurvivesRestarts(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "controller.db")
	for want := uint64(1); want <= 3; want++ {
		s, err := sqlite.Open(ctx, sqlite.Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		got, nextErr := s.NextHistoryEpoch(ctx)
		closeErr := s.Close()
		if nextErr != nil || got != want {
			t.Fatalf("epoch = %d, err=%v, want %d", got, nextErr, want)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
	}
}

// ADR-114: failed transactions must not return an uncommitted epoch.
func TestAB10_HistoryEpochRollbackAndExhaustion(t *testing.T) {
	s, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	s.SetFaultHookForTesting(sqlite.FaultCommit)
	if epoch, err := s.NextHistoryEpoch(t.Context()); err == nil || epoch != 0 {
		t.Fatalf("failed commit returned %d, %v", epoch, err)
	}
	s.SetFaultHookForTesting("")
	if epoch, err := s.NextHistoryEpoch(t.Context()); err != nil || epoch != 1 {
		t.Fatalf("after rollback = %d, %v", epoch, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if epoch, err := s.NextHistoryEpoch(ctx); !errors.Is(err, context.Canceled) || epoch != 0 {
		t.Fatalf("canceled allocation = %d, %v", epoch, err)
	}
	if _, err := s.RawDBForTesting().ExecContext(t.Context(), "UPDATE history_epoch SET value = ? WHERE singleton_key = 1", int64(math.MaxUint32-1)); err != nil {
		t.Fatal(err)
	}
	if epoch, err := s.NextHistoryEpoch(t.Context()); err != nil || epoch != math.MaxUint32 {
		t.Fatalf("final epoch = %d, %v", epoch, err)
	}
	for range 2 {
		if epoch, err := s.NextHistoryEpoch(t.Context()); !errors.Is(err, store.ErrHistoryEpochExhausted) || epoch != 0 {
			t.Fatalf("exhausted allocation = %d, %v", epoch, err)
		}
	}
}

// ADR-114: separate repository handles must serialize at the database boundary.
func TestAB10_HistoryEpochConcurrentHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	var handles [2]*sqlite.Store
	for i := range handles {
		s, err := sqlite.Open(t.Context(), sqlite.Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		handles[i] = s
		t.Cleanup(func() { _ = s.Close() })
	}
	const count = 12
	results := make(chan uint64, count)
	var workers sync.WaitGroup
	for i := range count {
		workers.Go(func() {
			epoch, err := handles[i%len(handles)].NextHistoryEpoch(t.Context())
			if err != nil {
				t.Errorf("allocate epoch: %v", err)
				return
			}
			results <- epoch
		})
	}
	workers.Wait()
	close(results)
	seen := make(map[uint64]bool, count)
	for epoch := range results {
		if epoch == 0 || epoch > count || seen[epoch] {
			t.Errorf("repeated or invalid epoch %d", epoch)
		}
		seen[epoch] = true
	}
	if len(seen) != count {
		t.Fatalf("unique epochs = %d, want %d", len(seen), count)
	}
}
