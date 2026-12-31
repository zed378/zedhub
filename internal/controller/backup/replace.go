package backup

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxMarkerBytes bounds the <db>.restoring marker file (ADR-232 point 5).
	MaxMarkerBytes = 64

	candidateSuffix = ".restore"
	markerSuffix    = ".restoring"
	beforePrefix    = ".before-restore-"
)

var (
	// ErrInvalidDBPath indicates an empty database path.
	ErrInvalidDBPath = errors.New("invalid database path")
	// ErrInvalidStamp indicates a malformed or non-canonical restore stamp.
	ErrInvalidStamp = errors.New("invalid restore stamp")
	// ErrInvalidMarker indicates a malformed, oversized, or non-regular marker file.
	ErrInvalidMarker = errors.New("invalid restore marker")
	// ErrRestoreInProgress indicates a restore marker already exists.
	ErrRestoreInProgress = errors.New("restore already in progress")
	// ErrNoRestoreMarker indicates Resume was called without a restore marker.
	ErrNoRestoreMarker = errors.New("no restore marker found")
	// ErrCandidateMissing indicates the candidate file does not exist or is not regular.
	ErrCandidateMissing = errors.New("restore candidate is missing")
	// ErrCandidateSidecar indicates a WAL or SHM sidecar exists for the candidate.
	ErrCandidateSidecar = errors.New("restore candidate must not have sidecar files")
	// ErrBeforeRestoreExists indicates a previous restore backup with the same stamp exists.
	ErrBeforeRestoreExists = errors.New("before-restore file already exists for stamp")
)

// Internal fault-injection seam for crash-after-every-step tests; always nil in production.
var faultHook func(step string) error

func checkFault(step string) error {
	if faultHook != nil {
		return faultHook(step)
	}
	return nil
}

// CandidatePath returns <db>.restore.
func CandidatePath(dbPath string) string {
	return dbPath + candidateSuffix
}

// MarkerPath returns <db>.restoring.
func MarkerPath(dbPath string) string {
	return dbPath + markerSuffix
}

// BeforeRestoreBase returns <db>.before-restore-<stamp>.
func BeforeRestoreBase(dbPath, stamp string) string {
	return dbPath + beforePrefix + stamp
}

// ParseMarker strictly validates the contents of <db>.restoring: at most 64 bytes,
// holding only a canonical UTC stamp (YYYYMMDDTHHMMSSZ) with no whitespace or extras.
func ParseMarker(data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxMarkerBytes {
		return "", ErrInvalidMarker
	}
	s := string(data)
	if _, ok := ParseStamp(s); !ok {
		return "", ErrInvalidMarker
	}
	return s, nil
}

// Replace atomically swaps <db>.restore into dbPath using the marker sequence of
// ADR-232 point 5. Before the marker is written, dbPath and its sidecars are untouched.
// Once the marker is written, Resume completes any remaining steps.
func Replace(ctx context.Context, dbPath, stamp string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(dbPath) == "" {
		return ErrInvalidDBPath
	}
	if _, ok := ParseStamp(stamp); !ok {
		return ErrInvalidStamp
	}

	marker := MarkerPath(dbPath)
	if exists, err := anyEntryExists(marker); err != nil {
		return ErrStorage
	} else if exists {
		return ErrRestoreInProgress
	}

	candidate := CandidatePath(dbPath)
	candInfo, err := os.Lstat(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrCandidateMissing
		}
		return ErrStorage
	}
	if !candInfo.Mode().IsRegular() {
		return ErrCandidateMissing
	}

	for _, suf := range []string{"-wal", "-shm"} {
		if exists, err := anyEntryExists(candidate + suf); err != nil {
			return ErrStorage
		} else if exists {
			return ErrCandidateSidecar
		}
	}

	// Refuse stamp collisions before writing the marker.
	base := BeforeRestoreBase(dbPath, stamp)
	for _, suf := range []string{"", "-wal", "-shm"} {
		if exists, err := anyEntryExists(base + suf); err != nil {
			return ErrStorage
		} else if exists {
			return ErrBeforeRestoreExists
		}
	}

	// #nosec G304 -- fixed suffix on the database path that root configured.
	f, err := os.OpenFile(candidate, os.O_RDWR, 0)
	if err != nil {
		return ErrStorage
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil || closeErr != nil {
		return ErrStorage
	}
	if err := checkFault("after-candidate-sync"); err != nil {
		return err
	}

	if err := writeMarker(marker, stamp); err != nil {
		return err
	}
	if err := checkFault("after-marker-write"); err != nil {
		return err
	}

	dir := filepath.Dir(dbPath)
	if err := syncDir(dir); err != nil {
		return ErrStorage
	}
	if err := checkFault("after-marker-dir-sync"); err != nil {
		return err
	}

	return finishReplace(ctx, dbPath, stamp)
}

// Resume finishes an interrupted Replace using the stamp in <db>.restoring.
// Every step is repeatable until the marker is removed.
func Resume(ctx context.Context, dbPath string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(dbPath) == "" {
		return ErrInvalidDBPath
	}

	marker := MarkerPath(dbPath)
	info, err := os.Lstat(marker)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNoRestoreMarker
		}
		return ErrStorage
	}
	if !info.Mode().IsRegular() || info.Size() > MaxMarkerBytes {
		return ErrInvalidMarker
	}

	// #nosec G304 -- fixed suffix on the database path that root configured.
	f, err := os.Open(marker)
	if err != nil {
		return ErrStorage
	}
	data, readErr := io.ReadAll(io.LimitReader(f, MaxMarkerBytes+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil {
		return ErrStorage
	}
	stamp, err := ParseMarker(data)
	if err != nil {
		return err
	}

	return finishReplace(ctx, dbPath, stamp)
}

func finishReplace(ctx context.Context, dbPath, stamp string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir := filepath.Dir(dbPath)
	candidate := CandidatePath(dbPath)
	marker := MarkerPath(dbPath)
	base := BeforeRestoreBase(dbPath, stamp)

	candidateExists, err := anyEntryExists(candidate)
	if err != nil {
		return ErrStorage
	}
	if candidateExists {
		// Move sidecars before main file so a new main file never stands beside an old -wal or -shm.
		if err := moveIfPresent(dbPath+"-wal", base+"-wal"); err != nil {
			return err
		}
		if err := checkFault("after-move-wal"); err != nil {
			return err
		}
		if err := moveIfPresent(dbPath+"-shm", base+"-shm"); err != nil {
			return err
		}
		if err := checkFault("after-move-shm"); err != nil {
			return err
		}
		if err := moveIfPresent(dbPath, base); err != nil {
			return err
		}
		if err := checkFault("after-move-main"); err != nil {
			return err
		}
		// The old -wal must be gone on disk before the candidate gets the name.
		if err := syncDir(dir); err != nil {
			return ErrStorage
		}
		if err := os.Rename(candidate, dbPath); err != nil {
			return ErrStorage
		}
		if err := checkFault("after-move-candidate"); err != nil {
			return err
		}
	} else {
		exists, err := anyEntryExists(dbPath)
		if err != nil {
			return ErrStorage
		}
		if !exists {
			return ErrCandidateMissing
		}
	}

	if err := syncDir(dir); err != nil {
		return ErrStorage
	}
	if err := checkFault("after-replace-dir-sync"); err != nil {
		return err
	}

	if err := removeIfPresent(marker); err != nil {
		return ErrStorage
	}
	if err := checkFault("after-remove-marker"); err != nil {
		return err
	}

	if err := syncDir(dir); err != nil {
		return ErrStorage
	}
	if err := checkFault("after-final-dir-sync"); err != nil {
		return err
	}
	return nil
}

// writeMarker publishes the marker by rename: half a marker after a crash would
// block both serve and Resume.
func writeMarker(marker, stamp string) error {
	tmp := marker + ".tmp"
	if err := removeIfPresent(tmp); err != nil {
		return ErrStorage
	}
	// #nosec G304 -- fixed suffix on the database path that root configured.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return ErrStorage
	}
	_, writeErr := f.Write([]byte(stamp))
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return ErrStorage
	}
	if err := checkFault("before-marker-rename"); err != nil {
		return err
	}
	if err := renameNoReplace(tmp, marker); err != nil {
		_ = os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			return ErrRestoreInProgress
		}
		return ErrStorage
	}
	return nil
}

func anyEntryExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func moveIfPresent(src, dst string) error {
	exists, err := anyEntryExists(src)
	if err != nil {
		return ErrStorage
	}
	if !exists {
		return nil
	}
	if dstExists, err := anyEntryExists(dst); err != nil {
		return ErrStorage
	} else if dstExists {
		return ErrBeforeRestoreExists
	}
	if err := os.Rename(src, dst); err != nil {
		return ErrStorage
	}
	return nil
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
