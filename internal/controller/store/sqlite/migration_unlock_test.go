package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-21/ADR-036: failed lock cleanup must expose only a safe category and
// release the local gate so a caller can make a fresh acquisition attempt.
func TestAB21_MigrationUnlockFailureIsSafeAndReleasesGate(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_migration_lock_path"
	locker := newFileMigrationLocker(filepath.Join(t.TempDir(), canary, "controller.db"), time.Second)
	if err := locker.Lock(t.Context(), nil); err != nil {
		t.Fatal("failed to acquire migration lock for failure injection")
	}
	// Closing the real handle injects an OS unlock/close failure on both hosts.
	if err := locker.file.Close(); err != nil {
		_ = locker.Unlock(t.Context(), nil)
		t.Fatal("failed to inject closed migration lock handle")
	}
	err := locker.Unlock(t.Context(), nil)
	if !errors.Is(err, store.ErrMigrationLock) {
		t.Error("unlock failure must retain the migration-lock category")
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		t.Error("unlock failure retained a raw filesystem error")
	}
	for _, output := range []string{fmt.Sprint(err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		if strings.Contains(output, canary) || strings.Contains(output, filepath.Dir(locker.lockPath)) {
			t.Error("unlock failure disclosed the synthetic lock path")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := locker.Lock(ctx, nil); err != nil {
		t.Fatal("failed unlock retained the migration lock gate")
	}
	if err := locker.Unlock(t.Context(), nil); err != nil {
		t.Fatal("fresh migration lock could not be released")
	}
}
