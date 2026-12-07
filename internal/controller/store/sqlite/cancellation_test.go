package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB21_QueuedWriteHonorsCancellation(t *testing.T) {
	s, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	entered := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	waiterExited := make(chan struct{})
	go func() {
		holderDone <- s.withWriteTx(context.Background(), "hold writer", func(_ *sql.Tx) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	t.Cleanup(func() {
		close(release)
		if err := <-holderDone; err != nil {
			t.Errorf("holder: %v", err)
		}
		<-waiterExited
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer close(waiterExited)
		_, err := s.NextHistoryEpoch(ctx)
		done <- err
	}()
	cancel()
	// P1-01/AB-21: cancellation must finish before the current writer releases;
	// the timer only bounds a broken implementation, never schedules the race.
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued write = %v, want context.Canceled", err)
		}
	case <-timer.C:
		t.Fatal("canceled write is still blocked behind the active transaction")
	}
	var epoch int64
	if err := s.db.QueryRowContext(t.Context(), "SELECT value FROM history_epoch WHERE singleton_key = 1").Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	if epoch != 0 {
		t.Fatalf("canceled write changed epoch to %d", epoch)
	}
}

func TestAB21_MigrationLockRejectsCanceledContextBeforeFileCreation(t *testing.T) {
	locker := newFileMigrationLocker(filepath.Join(t.TempDir(), "missing", "controller.db"), time.Second)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := locker.Lock(ctx, nil)
	if err == nil {
		_ = locker.Unlock(t.Context(), nil)
		t.Fatal("migration lock acquired with a canceled context")
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, store.ErrMigrationLock) {
		t.Fatalf("migration lock = %v, want migration-lock and cancellation categories", err)
	}
	if _, err := os.Stat(filepath.Dir(locker.lockPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled acquisition created lock directory: %v", err)
	}
}

func TestAB21_QueuedMigrationLockHonorsCancellation(t *testing.T) {
	locker := newFileMigrationLocker(filepath.Join(t.TempDir(), "controller.db"), time.Second)
	if err := locker.Lock(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	waiterExited := make(chan struct{})
	t.Cleanup(func() {
		_ = locker.Unlock(t.Context(), nil)
		<-waiterExited
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer close(waiterExited)
		err := locker.Lock(ctx, nil)
		if err == nil {
			_ = locker.Unlock(t.Context(), nil)
		}
		done <- err
	}()
	cancel()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, store.ErrMigrationLock) {
			t.Fatalf("queued migration lock = %v, want migration-lock and cancellation categories", err)
		}
	case <-timer.C:
		t.Fatal("canceled migration lock is still blocked behind the current owner")
	}
}
