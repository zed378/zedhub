package sqlite

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	llHelperModeEnv = "ZEDHUB_TEST_LOCK_MODE"
	llHelperDBEnv   = "ZEDHUB_TEST_LOCK_DB"
	llHelperHoldEnv = "ZEDHUB_TEST_LOCK_HOLD"
)

// TestLifecycleLockHelperProcess is re-executed by the cross-process lock tests.
func TestLifecycleLockHelperProcess(t *testing.T) {
	mode := os.Getenv(llHelperModeEnv)
	if mode == "" {
		return
	}
	dbPath := os.Getenv(llHelperDBEnv)
	hold := os.Getenv(llHelperHoldEnv) == "1"
	ctx := context.Background()

	switch mode {
	case "shared":
		s, err := Open(ctx, Config{Path: dbPath})
		if err != nil {
			t.Fatalf("helper Open: %v", err)
		}
		if hold {
			if _, err := os.Stdout.Write([]byte("ready\n")); err != nil {
				t.Fatalf("write ready: %v", err)
			}
			// Wait until the parent kills us to simulate a crash while holding the lock.
			time.Sleep(30 * time.Second)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("helper Close: %v", err)
		}
	case "exclusive":
		lock, err := AcquireRestoreLock(ctx, dbPath)
		if err != nil {
			t.Fatalf("helper AcquireRestoreLock: %v", err)
		}
		if hold {
			if _, err := os.Stdout.Write([]byte("ready\n")); err != nil {
				t.Fatalf("write ready: %v", err)
			}
			time.Sleep(30 * time.Second)
		}
		if err := lock.Close(); err != nil {
			t.Fatalf("helper lock.Close: %v", err)
		}
	default:
		t.Fatalf("unknown helper mode: %s", mode)
	}
}

func startLockHelper(t *testing.T, mode, dbPath string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleLockHelperProcess$")
	cmd.Env = append(os.Environ(),
		llHelperModeEnv+"="+mode,
		llHelperDBEnv+"="+dbPath,
		llHelperHoldEnv+"=1",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	buf := make([]byte, 64)
	n, err := stdout.Read(buf)
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("helper failed before ready (read %q): %v", string(buf[:n]), err)
	}
	if string(buf[:n]) != "ready\n" {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("unexpected helper ready line: %q", string(buf[:n]))
	}
	return cmd
}

func killHelper(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

func TestLifecycleLockSharedAndExclusive(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "nested", "controller.db")

	// Clean host: AcquireRestoreLock succeeds before any database file or directory exists.
	rl, err := AcquireRestoreLock(ctx, dbPath)
	if err != nil {
		t.Fatalf("AcquireRestoreLock on clean host: %v", err)
	}
	if _, err := os.Stat(LifecycleLockPath(dbPath)); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}

	// Open refuses immediately while exclusive restore lock is held.
	if _, err := Open(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrDatabaseInUse) {
		t.Fatalf("Open under restore lock: got %v, want ErrDatabaseInUse", err)
	}
	if _, err := OpenExisting(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrDatabaseInUse) {
		t.Fatalf("OpenExisting under restore lock: got %v, want ErrDatabaseInUse", err)
	}

	if err := rl.Close(); err != nil {
		t.Fatalf("rl.Close: %v", err)
	}
	// Closing twice is safe.
	if err := rl.Close(); err != nil {
		t.Fatalf("second rl.Close: %v", err)
	}

	// Multiple shared holders succeed concurrently.
	s1, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	s2, err := OpenExisting(ctx, Config{Path: dbPath})
	if err != nil {
		_ = s1.Close()
		t.Fatalf("OpenExisting s2: %v", err)
	}

	if _, err := AcquireRestoreLock(ctx, dbPath); !errors.Is(err, store.ErrDatabaseInUse) {
		t.Fatalf("AcquireRestoreLock with shared holders: got %v, want ErrDatabaseInUse", err)
	}

	if err := s1.Close(); err != nil {
		t.Fatalf("s1.Close: %v", err)
	}
	// One shared holder still blocks AcquireRestoreLock.
	if _, err := AcquireRestoreLock(ctx, dbPath); !errors.Is(err, store.ErrDatabaseInUse) {
		t.Fatalf("AcquireRestoreLock with s2 open: got %v, want ErrDatabaseInUse", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("s2.Close: %v", err)
	}

	// Once all shared holders close, AcquireRestoreLock succeeds and the lock file stays.
	rl2, err := AcquireRestoreLock(ctx, dbPath)
	if err != nil {
		t.Fatalf("AcquireRestoreLock after close: %v", err)
	}
	if err := rl2.Close(); err != nil {
		t.Fatalf("rl2.Close: %v", err)
	}
	if _, err := os.Stat(LifecycleLockPath(dbPath)); err != nil {
		t.Fatalf("lock file should remain after release: %v", err)
	}
}

func TestLifecycleLockCrossProcessAndCrash(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")

	// Subprocess holds shared lock: parent AcquireRestoreLock must fail with ErrDatabaseInUse.
	sharedProc := startLockHelper(t, "shared", dbPath)
	if _, err := AcquireRestoreLock(ctx, dbPath); !errors.Is(err, store.ErrDatabaseInUse) {
		killHelper(sharedProc)
		t.Fatalf("AcquireRestoreLock while child holds shared: got %v, want ErrDatabaseInUse", err)
	}
	// Crash child holding shared lock: kernel releases it, so AcquireRestoreLock succeeds.
	killHelper(sharedProc)

	rl, err := AcquireRestoreLock(ctx, dbPath)
	if err != nil {
		t.Fatalf("AcquireRestoreLock after shared child crash: %v", err)
	}
	if err := rl.Close(); err != nil {
		t.Fatalf("rl.Close: %v", err)
	}

	// Subprocess holds exclusive lock: parent Open and OpenExisting must fail immediately.
	exclProc := startLockHelper(t, "exclusive", dbPath)
	if _, err := Open(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrDatabaseInUse) {
		killHelper(exclProc)
		t.Fatalf("Open while child holds exclusive: got %v, want ErrDatabaseInUse", err)
	}
	if _, err := OpenExisting(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrDatabaseInUse) {
		killHelper(exclProc)
		t.Fatalf("OpenExisting while child holds exclusive: got %v, want ErrDatabaseInUse", err)
	}
	// Crash child holding exclusive lock: kernel releases it, so Open succeeds.
	killHelper(exclProc)

	s, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open after exclusive child crash: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("s.Close: %v", err)
	}
}

func TestRestoreMarkerRefusesOpen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")

	s, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	marker := RestoreMarkerPath(dbPath)
	if err := os.WriteFile(marker, []byte("restoring\n"), 0o600); err != nil {
		t.Fatalf("write marker: %v", err)
	}
	if _, err := Open(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrRestoreIncomplete) {
		t.Fatalf("Open with marker: got %v, want ErrRestoreIncomplete", err)
	}
	if _, err := OpenExisting(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrRestoreIncomplete) {
		t.Fatalf("OpenExisting with marker: got %v, want ErrRestoreIncomplete", err)
	}

	// Even when the live DB file is absent mid-swap, OpenExisting reports ErrRestoreIncomplete.
	if err := os.Remove(dbPath); err != nil {
		t.Fatalf("remove db: %v", err)
	}
	if _, err := OpenExisting(ctx, Config{Path: dbPath}); !errors.Is(err, store.ErrRestoreIncomplete) {
		t.Fatalf("OpenExisting missing db with marker: got %v, want ErrRestoreIncomplete", err)
	}

	// Removing the marker allows Open to succeed again.
	if err := os.Remove(marker); err != nil {
		t.Fatalf("remove marker: %v", err)
	}
	s2, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open after marker removed: %v", err)
	}
	_ = s2.Close()
}
