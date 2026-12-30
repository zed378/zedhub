//go:build linux

package posixfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRenameNoReplace(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := os.WriteFile(filepath.Join(dir, "from"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoReplace(fd, "from", "to"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "from")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rename retained source")
	}
	data, err := os.ReadFile(filepath.Join(dir, "to"))
	if err != nil || string(data) != "new" {
		t.Fatal("rename lost contents")
	}
}

func TestAB20_RenameNoReplaceRefusesExistingEntry(t *testing.T) {
	for _, kind := range []string{"file", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(fd) })
			if err := os.WriteFile(filepath.Join(dir, "from"), []byte("new"), 0o600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "to")
			switch kind {
			case "file":
				err = os.WriteFile(target, []byte("old"), 0o600)
			case "symlink":
				err = os.Symlink("missing", target)
			case "directory":
				err = os.Mkdir(target, 0o700)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			if err := RenameNoReplace(fd, "from", "to"); !errors.Is(err, unix.EEXIST) {
				t.Fatalf("existing destination: %v", err)
			}
			after, err := os.Lstat(target)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("refusal changed destination")
			}
			data, err := os.ReadFile(filepath.Join(dir, "from"))
			if err != nil || string(data) != "new" {
				t.Fatal("refusal changed source")
			}
		})
	}
}

func TestSync(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "sync")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.Write([]byte("durable")); err != nil {
		t.Fatal(err)
	}
	if err := Sync(int(f.Fd())); err != nil {
		t.Fatal(err)
	}
	if err := SyncFile(f); err != nil {
		t.Fatal(err)
	}
	dir, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	if err := Sync(dir); err != nil {
		t.Fatal(err)
	}
	if err := Sync(-1); !errors.Is(err, unix.EBADF) {
		t.Fatalf("invalid descriptor: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var pathErr *os.PathError
	if err := SyncFile(f); !errors.As(err, &pathErr) || pathErr.Op != "sync" || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed file sync: %v", err)
	}
}
