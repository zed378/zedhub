package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
)

func TestWriteBackupAndNoReplace(t *testing.T) {
	dir := t.TempDir()
	id := mustGenerateIdentity(t)
	now := time.Date(2026, 12, 31, 14, 46, 21, 0, time.UTC)
	plain := []byte("sqlite-backup-bytes")

	path, err := WriteBackup(context.Background(), dir, now, []*age.X25519Recipient{id.Recipient()}, bytes.NewReader(plain))
	if err != nil {
		t.Fatalf("WriteBackup: %v", err)
	}
	wantName := "zedhub-20261231T144621Z.db.age"
	if filepath.Base(path) != wantName {
		t.Fatalf("got name %q, want %q", filepath.Base(path), wantName)
	}

	// Verify file decrypts back to plain.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var out bytes.Buffer
	if err := Decrypt(context.Background(), &out, bytes.NewReader(data), []*age.X25519Identity{id}, 1024); err != nil {
		t.Fatalf("Decrypt written backup: %v", err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("decrypted content mismatch")
	}

	// Catches overwriting an existing backup file with the same timestamp.
	if _, err := WriteBackup(context.Background(), dir, now, []*age.X25519Recipient{id.Recipient()}, bytes.NewReader([]byte("other"))); !errors.Is(err, ErrBackupExists) {
		t.Fatalf("second WriteBackup same timestamp: got %v, want %v", err, ErrBackupExists)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after refused overwrite: %v", err)
	}
	if !bytes.Equal(after, data) {
		t.Fatalf("existing backup file was modified")
	}

	// Catches leftover temp files after successful WriteBackup.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry in backup dir, got %d", len(entries))
	}
}

func TestWriteBackupCancelledLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	id := mustGenerateIdentity(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	now := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	if _, err := WriteBackup(ctx, dir, now, []*age.X25519Recipient{id.Recipient()}, bytes.NewReader([]byte("data"))); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	// Catches leaving behind a final or temp file when cancelled.
	if len(entries) != 0 {
		t.Fatalf("expected empty dir after cancel, got %d entries", len(entries))
	}
}

func TestPruneOnlyMatchingRegularFiles(t *testing.T) {
	dir := t.TempDir()

	// Create 4 valid backup files.
	validNames := []string{
		"zedhub-20261201T000000Z.db.age",
		"zedhub-20261202T000000Z.db.age",
		"zedhub-20261203T000000Z.db.age",
		"zedhub-20261204T000000Z.db.age",
	}
	for _, name := range validNames {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("b"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// Foreign and near-miss regular files that must never be deleted.
	keepForeign := []string{
		"notes.txt",
		"zedhub-20261201T000000.db.age",      // missing Z
		"zedhub-20261201T000000Z.db.age.bak", // extra suffix
		"zedhub-20261301T000000Z.db.age",     // invalid month
		"other-20261201T000000Z.db.age",      // wrong prefix
		"zedhub-20261201T000000Z.db.age2",    // wrong suffix
	}
	for _, name := range keepForeign {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("f"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	// Directory with a matching backup name must never be deleted.
	dirMatch := "zedhub-20261101T000000Z.db.age"
	if err := os.Mkdir(filepath.Join(dir, dirMatch), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dirMatch, err)
	}

	// Symlink with a matching backup name (skip only if OS denies symlink creation).
	linkMatch := "zedhub-20261001T000000Z.db.age"
	linkTarget := filepath.Join(dir, "notes.txt")
	linkCreated := os.Symlink(linkTarget, filepath.Join(dir, linkMatch)) == nil

	if err := Prune(dir, 0); !errors.Is(err, ErrInvalidKeep) {
		t.Fatalf("keep=0: got %v, want %v", err, ErrInvalidKeep)
	}
	if err := Prune(dir, 366); !errors.Is(err, ErrInvalidKeep) {
		t.Fatalf("keep=366: got %v, want %v", err, ErrInvalidKeep)
	}

	// Keep newest 2 valid regular files.
	if err := Prune(dir, 2); err != nil {
		t.Fatalf("Prune: %v", err)
	}

	// Catches failing to delete oldest matching regular files.
	for _, gone := range validNames[:2] {
		if _, err := os.Lstat(filepath.Join(dir, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be pruned, stat err=%v", gone, err)
		}
	}
	// Catches pruning too many files.
	for _, stay := range validNames[2:] {
		if _, err := os.Lstat(filepath.Join(dir, stay)); err != nil {
			t.Fatalf("expected %s to remain: %v", stay, err)
		}
	}
	// Catches deleting foreign or near-miss files.
	for _, stay := range keepForeign {
		if _, err := os.Lstat(filepath.Join(dir, stay)); err != nil {
			t.Fatalf("expected foreign file %s to remain: %v", stay, err)
		}
	}
	// Catches deleting a directory matching the backup name pattern.
	if _, err := os.Lstat(filepath.Join(dir, dirMatch)); err != nil {
		t.Fatalf("expected matching directory %s to remain: %v", dirMatch, err)
	}
	// Catches deleting a symlink matching the backup name pattern.
	if linkCreated {
		if _, err := os.Lstat(filepath.Join(dir, linkMatch)); err != nil {
			t.Fatalf("expected matching symlink %s to remain: %v", linkMatch, err)
		}
	}
}

func TestCleanTemp(t *testing.T) {
	dir := t.TempDir()
	ownTemp := ".zedhub-backup-0123456789abcdef.tmp"
	foreignTemp := ".zedhub-backup-nothex.tmp"
	backupFile := "zedhub-20261204T000000Z.db.age"
	dirTemp := ".zedhub-backup-fedcba9876543210.tmp"

	for _, name := range []string{ownTemp, foreignTemp, backupFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, dirTemp), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", dirTemp, err)
	}

	if err := CleanTemp(dir); err != nil {
		t.Fatalf("CleanTemp: %v", err)
	}

	// Catches leaving behind own temporary file.
	if _, err := os.Lstat(filepath.Join(dir, ownTemp)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %s to be removed", ownTemp)
	}
	// Catches deleting foreign temp, directory, or real backup file.
	for _, stay := range []string{foreignTemp, backupFile, dirTemp} {
		if _, err := os.Lstat(filepath.Join(dir, stay)); err != nil {
			t.Fatalf("expected %s to remain: %v", stay, err)
		}
	}
}
