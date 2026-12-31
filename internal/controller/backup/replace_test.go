package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupDBFixture(t *testing.T, withOld bool) (dbPath string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "controller.db")
	if withOld {
		mustWrite(t, dbPath, "old-main")
		mustWrite(t, dbPath+"-wal", "old-wal")
		mustWrite(t, dbPath+"-shm", "old-shm")
	}
	mustWrite(t, CandidatePath(dbPath), "new-main")
	return dbPath
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("%s: got %q, want %q", filepath.Base(path), string(got), want)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be missing, err=%v", filepath.Base(path), err)
	}
}

func TestReplaceAndNoOldDatabase(t *testing.T) {
	stamp := "20261231T144621Z"
	ctx := context.Background()

	t.Run("with_old_db_and_sidecars", func(t *testing.T) {
		dbPath := setupDBFixture(t, true)
		if err := Replace(ctx, dbPath, stamp); err != nil {
			t.Fatalf("Replace: %v", err)
		}
		// Catches wrong final state after normal replacement.
		assertContent(t, dbPath, "new-main")
		assertMissing(t, dbPath+"-wal")
		assertMissing(t, dbPath+"-shm")
		assertMissing(t, CandidatePath(dbPath))
		assertMissing(t, MarkerPath(dbPath))
		base := BeforeRestoreBase(dbPath, stamp)
		assertContent(t, base, "old-main")
		assertContent(t, base+"-wal", "old-wal")
		assertContent(t, base+"-shm", "old-shm")
	})

	t.Run("without_old_db", func(t *testing.T) {
		dbPath := setupDBFixture(t, false)
		// Catches failing when no previous database exists.
		if err := Replace(ctx, dbPath, stamp); err != nil {
			t.Fatalf("Replace without old db: %v", err)
		}
		assertContent(t, dbPath, "new-main")
		assertMissing(t, CandidatePath(dbPath))
		assertMissing(t, MarkerPath(dbPath))
	})
}

func TestReplaceCrashAfterEveryStepAndResume(t *testing.T) {
	stamp := "20261231T144621Z"
	ctx := context.Background()
	errCrash := errors.New("injected crash")

	steps := []string{
		"after-candidate-sync",
		"after-marker-write",
		"after-marker-dir-sync",
		"after-move-wal",
		"after-move-shm",
		"after-move-main",
		"after-move-candidate",
		"after-replace-dir-sync",
		"after-remove-marker",
		"after-final-dir-sync",
	}

	t.Cleanup(func() { faultHook = nil })

	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			dbPath := setupDBFixture(t, true)
			faultHook = func(s string) error {
				if s == step {
					return errCrash
				}
				return nil
			}
			err := Replace(ctx, dbPath, stamp)
			faultHook = nil
			if !errors.Is(err, errCrash) {
				t.Fatalf("step %s: got %v, want errCrash", step, err)
			}

			// Verify intermediate invariant.
			markerExists, err := anyEntryExists(MarkerPath(dbPath))
			if err != nil {
				t.Fatalf("stat marker: %v", err)
			}
			mainBytes, mainErr := os.ReadFile(dbPath)
			walExists, _ := anyEntryExists(dbPath + "-wal")
			shmExists, _ := anyEntryExists(dbPath + "-shm")

			// Catches a new main file standing beside an old -wal or -shm.
			if mainErr == nil && string(mainBytes) == "new-main" && (walExists || shmExists) {
				t.Fatalf("step %s: new main file sits beside old sidecar (wal=%v shm=%v)", step, walExists, shmExists)
			}

			if step == "after-candidate-sync" {
				// Before marker is written: old database untouched, no marker.
				if markerExists {
					t.Fatalf("step %s: marker must not exist", step)
				}
				assertContent(t, dbPath, "old-main")
				assertContent(t, dbPath+"-wal", "old-wal")
				assertContent(t, dbPath+"-shm", "old-shm")
				// Redo Replace cleanly.
				if err := Replace(ctx, dbPath, stamp); err != nil {
					t.Fatalf("retry Replace: %v", err)
				}
			} else if step == "after-remove-marker" || step == "after-final-dir-sync" {
				// Marker is already gone; replacement must already be complete.
				if markerExists {
					t.Fatalf("step %s: marker should be gone", step)
				}
				if err := Resume(ctx, dbPath); !errors.Is(err, ErrNoRestoreMarker) {
					t.Fatalf("Resume after marker removal: got %v, want %v", err, ErrNoRestoreMarker)
				}
			} else {
				// Catches missing marker while database is being swapped.
				if !markerExists {
					t.Fatalf("step %s: marker must be present", step)
				}
				// Catches Resume failing to recover from this crash point.
				if err := Resume(ctx, dbPath); err != nil {
					t.Fatalf("Resume after %s: %v", step, err)
				}
			}

			// Final invariant: new DB in place, complete old set kept, no marker.
			assertContent(t, dbPath, "new-main")
			assertMissing(t, dbPath+"-wal")
			assertMissing(t, dbPath+"-shm")
			assertMissing(t, CandidatePath(dbPath))
			assertMissing(t, MarkerPath(dbPath))
			base := BeforeRestoreBase(dbPath, stamp)
			assertContent(t, base, "old-main")
			assertContent(t, base+"-wal", "old-wal")
			assertContent(t, base+"-shm", "old-shm")
		})
	}
}

func TestReplaceRefusals(t *testing.T) {
	stamp := "20261231T144621Z"
	ctx := context.Background()

	t.Run("marker_exists", func(t *testing.T) {
		dbPath := setupDBFixture(t, true)
		mustWrite(t, MarkerPath(dbPath), stamp)
		if err := Replace(ctx, dbPath, stamp); !errors.Is(err, ErrRestoreInProgress) {
			t.Fatalf("got %v, want %v", err, ErrRestoreInProgress)
		}
	})

	t.Run("candidate_missing", func(t *testing.T) {
		dbPath := setupDBFixture(t, true)
		_ = os.Remove(CandidatePath(dbPath))
		if err := Replace(ctx, dbPath, stamp); !errors.Is(err, ErrCandidateMissing) {
			t.Fatalf("got %v, want %v", err, ErrCandidateMissing)
		}
	})

	t.Run("candidate_has_wal", func(t *testing.T) {
		dbPath := setupDBFixture(t, true)
		mustWrite(t, CandidatePath(dbPath)+"-wal", "cand-wal")
		if err := Replace(ctx, dbPath, stamp); !errors.Is(err, ErrCandidateSidecar) {
			t.Fatalf("got %v, want %v", err, ErrCandidateSidecar)
		}
		assertMissing(t, MarkerPath(dbPath))
	})

	t.Run("before_restore_collision", func(t *testing.T) {
		dbPath := setupDBFixture(t, true)
		mustWrite(t, BeforeRestoreBase(dbPath, stamp), "existing")
		if err := Replace(ctx, dbPath, stamp); !errors.Is(err, ErrBeforeRestoreExists) {
			t.Fatalf("got %v, want %v", err, ErrBeforeRestoreExists)
		}
		assertMissing(t, MarkerPath(dbPath))
	})
}

func TestParseMarker(t *testing.T) {
	valid := "20261231T144621Z"
	got, err := ParseMarker([]byte(valid))
	if err != nil || got != valid {
		t.Fatalf("valid marker: got %q err=%v", got, err)
	}

	invalid := []string{
		"",
		valid + "\n",
		" " + valid,
		valid + " ",
		"20261331T144621Z",
		"20261231t144621z",
		strings.Repeat("2", MaxMarkerBytes+1),
	}
	for _, in := range invalid {
		// Catches permissive marker parsing.
		if _, err := ParseMarker([]byte(in)); !errors.Is(err, ErrInvalidMarker) {
			t.Fatalf("marker %q: got %v, want %v", in, err, ErrInvalidMarker)
		}
	}
}
