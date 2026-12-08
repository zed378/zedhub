//go:build linux

package keys

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// ADR-141/AB-20/AB-21: a held directory flock cannot hang or mutate startup.
func TestLoadOrCreateHeldLockTimesOut(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	fd, err := openStateDirectory(dir)
	if err != nil {
		t.Fatal("open protected directory")
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal("hold directory lock")
	}
	type result struct {
		identity *Identity
		err      error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		id, err := LoadOrCreate(dir)
		done <- result{id, err}
	}()
	// Always release and join the worker, even if the timeout regression returns.
	t.Cleanup(func() {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("key-storage worker did not stop after unlock")
		}
	})
	select {
	case got := <-done:
		done <- got
		if got.identity != nil || got.err == nil || got.err.Error() != "key storage: cannot serialize identity access" {
			t.Fatal("held lock did not return fixed refusal")
		}
		if elapsed := time.Since(start); elapsed < 5*time.Second || elapsed > 6*time.Second {
			t.Fatal("held lock returned outside timeout tolerance")
		}
	case <-time.After(6 * time.Second):
		t.Fatal("held lock exceeded bounded startup wait")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("refused startup mutated key directory")
	}
}
