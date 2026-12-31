package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
)

const (
	// BackupPrefix is the fixed filename prefix for encrypted backups (ADR-232 point 2).
	BackupPrefix = "zedhub-"
	// BackupSuffix is the fixed filename suffix for encrypted backups (ADR-232 point 2).
	BackupSuffix = ".db.age"
	// StampLayout is the UTC timestamp format used in backup filenames and restore markers.
	StampLayout = "20060102T150405Z"
	// MinKeep is the minimum allowed retention count (ADR-232 point 2).
	MinKeep = 1
	// MaxKeep is the maximum allowed retention count (ADR-232 point 2).
	MaxKeep = 365
	// DefaultKeep is the initial retention count (ADR-160, ADR-232 point 2).
	DefaultKeep = 14

	tempPrefix = ".zedhub-backup-"
	tempSuffix = ".tmp"
	tempHexLen = 16
)

var (
	// ErrInvalidDir indicates an empty backup directory path.
	ErrInvalidDir = errors.New("invalid backup directory")
	// ErrInvalidKeep indicates a retention count outside [MinKeep, MaxKeep].
	ErrInvalidKeep = errors.New("invalid backup retention count")
	// ErrBackupExists indicates the target backup filename already exists.
	ErrBackupExists = errors.New("backup file already exists")
	// ErrStorage indicates a filesystem operation failed while storing or pruning backups.
	ErrStorage = errors.New("backup storage operation failed")
)

// FormatBackupName returns the canonical backup filename for t in UTC.
func FormatBackupName(t time.Time) string {
	return BackupPrefix + t.UTC().Format(StampLayout) + BackupSuffix
}

// ParseStamp parses a canonical UTC timestamp in StampLayout.
func ParseStamp(s string) (time.Time, bool) {
	if len(s) != len(StampLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(StampLayout, s)
	if err != nil {
		return time.Time{}, false
	}
	if t.UTC().Format(StampLayout) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// ParseBackupName strictly matches zedhub-<YYYYMMDDTHHMMSSZ>.db.age.
func ParseBackupName(name string) (time.Time, bool) {
	if len(name) != len(BackupPrefix)+len(StampLayout)+len(BackupSuffix) {
		return time.Time{}, false
	}
	if !strings.HasPrefix(name, BackupPrefix) || !strings.HasSuffix(name, BackupSuffix) {
		return time.Time{}, false
	}
	stamp := name[len(BackupPrefix) : len(name)-len(BackupSuffix)]
	return ParseStamp(stamp)
}

func isOwnTempName(name string) bool {
	if len(name) != len(tempPrefix)+tempHexLen+len(tempSuffix) {
		return false
	}
	if !strings.HasPrefix(name, tempPrefix) || !strings.HasSuffix(name, tempSuffix) {
		return false
	}
	hexPart := name[len(tempPrefix) : len(name)-len(tempSuffix)]
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// WriteBackup encrypts src to a new temporary file (O_EXCL, 0600), syncs it,
// publishes it to zedhub-<YYYYMMDDTHHMMSSZ>.db.age without replacing an existing
// file, and syncs the directory.
func WriteBackup(ctx context.Context, dir string, now time.Time, recipients []*age.X25519Recipient, src io.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if strings.TrimSpace(dir) == "" {
		return "", ErrInvalidDir
	}
	if src == nil || len(recipients) == 0 || len(recipients) > MaxRecipients {
		return "", ErrInvalidRecipients
	}

	finalName := FormatBackupName(now)
	finalPath := filepath.Join(dir, finalName)
	if _, err := os.Lstat(finalPath); err == nil {
		return "", ErrBackupExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", ErrStorage
	}

	var raw [tempHexLen / 2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", ErrStorage
	}
	tmpPath := filepath.Join(dir, tempPrefix+hex.EncodeToString(raw[:])+tempSuffix)

	// #nosec G304 -- random name in the backup directory that root configured.
	tmpFile, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", ErrStorage
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := Encrypt(ctx, tmpFile, src, recipients); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", ErrStorage
	}
	if err := tmpFile.Close(); err != nil {
		return "", ErrStorage
	}

	// Publish without ever replacing an existing backup file.
	if err := renameNoReplace(tmpPath, finalPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", ErrBackupExists
		}
		return "", ErrStorage
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return "", ErrStorage
	}
	return finalPath, nil
}

// Prune removes the oldest regular files matching the exact backup filename pattern
// so that at most keep remain. Foreign files, directories, symlinks, and near-match
// names are never touched.
func Prune(dir string, keep int) error {
	if strings.TrimSpace(dir) == "" {
		return ErrInvalidDir
	}
	if keep < MinKeep || keep > MaxKeep {
		return ErrInvalidKeep
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return ErrStorage
	}

	type candidate struct {
		name string
		ts   time.Time
	}
	var matches []candidate
	for _, entry := range entries {
		name := entry.Name()
		ts, ok := ParseBackupName(name)
		if !ok {
			continue
		}
		// Use Lstat so symlinks are never followed or deleted.
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		matches = append(matches, candidate{name: name, ts: ts})
	}

	if len(matches) <= keep {
		return nil
	}
	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].ts.Equal(matches[j].ts) {
			return matches[i].ts.Before(matches[j].ts)
		}
		return matches[i].name < matches[j].name
	})

	toRemove := len(matches) - keep
	for i := 0; i < toRemove; i++ {
		if err := os.Remove(filepath.Join(dir, matches[i].name)); err != nil {
			return ErrStorage
		}
	}
	if err := syncDir(dir); err != nil {
		return ErrStorage
	}
	return nil
}

// CleanTemp removes leftover temporary files created by WriteBackup.
// Only regular files matching our exact temporary pattern are removed.
func CleanTemp(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return ErrInvalidDir
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ErrStorage
	}
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if !isOwnTempName(name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return ErrStorage
		}
		removed = true
	}
	if removed {
		if err := syncDir(dir); err != nil {
			return ErrStorage
		}
	}
	return nil
}
