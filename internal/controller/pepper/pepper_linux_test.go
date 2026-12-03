//go:build linux

package pepper

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFile_ADR076Rules(t *testing.T) {
	base := t.TempDir()
	dbDir := filepath.Join(base, "db")
	if err := os.MkdirAll(dbDir, 0o700); err != nil {
		t.Fatalf("MkdirAll dbDir: %v", err)
	}
	secretDir := filepath.Join(base, "secrets")
	if err := os.MkdirAll(secretDir, 0o700); err != nil {
		t.Fatalf("MkdirAll secretDir: %v", err)
	}

	uid := uint32(os.Geteuid())
	validPath := filepath.Join(secretDir, "pepper.key")
	raw := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(validPath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile valid pepper: %v", err)
	}

	sec, err := loadFileWithOwner(validPath, dbDir, uid)
	if err != nil {
		t.Fatalf("loadFileWithOwner valid: %v", err)
	}
	got, ok := sec.Bytes()
	if !ok || string(got[:]) != string(raw) {
		t.Fatalf("loaded pepper mismatch")
	}

	// Missing file fails.
	if _, err := loadFileWithOwner(filepath.Join(secretDir, "missing.key"), dbDir, uid); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("missing file err = %v, want ErrInvalidFile", err)
	}

	// Wrong size fails.
	shortPath := filepath.Join(secretDir, "short.key")
	if err := os.WriteFile(shortPath, raw[:31], 0o600); err != nil {
		t.Fatalf("WriteFile short: %v", err)
	}
	if _, err := loadFileWithOwner(shortPath, dbDir, uid); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("short file err = %v, want ErrInvalidFile", err)
	}

	// Permissive mode 0644 fails.
	permPath := filepath.Join(secretDir, "perm.key")
	if err := os.WriteFile(permPath, raw, 0o644); err != nil {
		t.Fatalf("WriteFile perm: %v", err)
	}
	if _, err := loadFileWithOwner(permPath, dbDir, uid); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("permissive file err = %v, want ErrInvalidFile", err)
	}

	// Inside DB directory fails.
	insidePath := filepath.Join(dbDir, "pepper.key")
	if err := os.WriteFile(insidePath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile inside: %v", err)
	}
	if _, err := loadFileWithOwner(insidePath, dbDir, uid); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("inside dbDir err = %v, want ErrInvalidConfig", err)
	}

	// Symlink fails.
	linkPath := filepath.Join(secretDir, "link.key")
	if err := os.Symlink(validPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := loadFileWithOwner(linkPath, dbDir, uid); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("symlink err = %v, want ErrInvalidFile", err)
	}

	// Hardlink (nlink > 1) fails.
	hardPath := filepath.Join(secretDir, "hard.key")
	if err := os.Link(validPath, hardPath); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if _, err := loadFileWithOwner(validPath, dbDir, uid); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("hardlinked pepper err = %v, want ErrInvalidFile", err)
	}
}
