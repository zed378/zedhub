//go:build linux

package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLoadOrCreate_LinuxCustody(t *testing.T) {
	uid := uint32(os.Geteuid())
	base := t.TempDir()

	// Create new directory and key exclusively.
	keyDir := filepath.Join(base, "relay-id")
	id1, err := loadOrCreateWithOwner(keyDir, uid)
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	dirInfo, err := os.Stat(keyDir)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, want 0700", dirInfo)
	}
	keyPath := filepath.Join(keyDir, FileName)
	fileInfo, err := os.Stat(keyPath)
	if err != nil || fileInfo.Mode().Perm() != 0o600 || fileInfo.Size() != SeedSize {
		t.Fatalf("file info invalid: err=%v info=%v", err, fileInfo)
	}

	// Reload returns the exact same public key without replacing the file.
	id2, err := loadOrCreateWithOwner(keyDir, uid)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if id1.PublicKey() != id2.PublicKey() {
		t.Fatal("reload changed identity public key")
	}

	// Permissive directory refused.
	permDir := filepath.Join(base, "perm-dir")
	if err := os.Mkdir(permDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(permDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("permissive dir err=%v, want ErrInvalidCustody", err)
	}

	// Symlink directory refused.
	linkDir := filepath.Join(base, "link-dir")
	if err := os.Symlink(keyDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(linkDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("symlink dir err=%v, want ErrInvalidCustody", err)
	}

	// Wrong-size file is refused and NOT replaced.
	damagedDir := filepath.Join(base, "damaged")
	if err := os.Mkdir(damagedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	damagedPath := filepath.Join(damagedDir, FileName)
	orig := bytes.Repeat([]byte{0x42}, SeedSize-1)
	if err := os.WriteFile(damagedPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(damagedDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("damaged file err=%v, want ErrInvalidCustody", err)
	}
	after, err := os.ReadFile(damagedPath)
	if err != nil || !bytes.Equal(after, orig) {
		t.Fatal("damaged file was modified or replaced")
	}

	// Permissive file refused.
	permFileDir := filepath.Join(base, "perm-file")
	if err := os.Mkdir(permFileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(permFileDir, FileName), bytes.Repeat([]byte{0x11}, SeedSize), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(permFileDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("permissive file err=%v, want ErrInvalidCustody", err)
	}

	// Hardlink refused.
	hardDir := filepath.Join(base, "hard-dir")
	if err := os.Mkdir(hardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hardTarget := filepath.Join(hardDir, FileName)
	if err := os.WriteFile(hardTarget, bytes.Repeat([]byte{0x22}, SeedSize), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardTarget, filepath.Join(base, "hard-extra")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(hardDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("hardlink file err=%v, want ErrInvalidCustody", err)
	}

	// Symlink file refused.
	symFileDir := filepath.Join(base, "sym-file")
	if err := os.Mkdir(symFileDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath, filepath.Join(symFileDir, FileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(symFileDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("symlink file err=%v, want ErrInvalidCustody", err)
	}

	// FIFO refused without blocking.
	fifoDir := filepath.Join(base, "fifo-dir")
	if err := os.Mkdir(fifoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoDir, FileName), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateWithOwner(fifoDir, uid); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("fifo file err=%v, want ErrInvalidCustody", err)
	}

	// Wrong owner UID refused.
	if _, err := loadOrCreateWithOwner(keyDir, uid+1); !errors.Is(err, ErrInvalidCustody) {
		t.Fatalf("wrong owner err=%v, want ErrInvalidCustody", err)
	}
}
