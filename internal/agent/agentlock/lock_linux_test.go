//go:build linux

package agentlock

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAcquireRelease(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := Acquire(dir)
	if os.Geteuid() != 0 {
		if first != nil || !errors.Is(err, ErrUnsafe) {
			t.Fatal("unprivileged acquisition accepted")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := first.Release(); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(dir, "agent.lock")
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Mode != unix.S_IFREG|0o600 || stat.Uid != 0 || stat.Size != 0 || stat.Nlink != 1 {
		t.Fatal("lock metadata is not protected and empty")
	}
	second, err := Acquire(dir)
	var held *HeldError
	if second != nil || !errors.Is(err, ErrHeld) || !errors.As(err, &held) {
		t.Fatalf("second acquisition = %v; want typed held error", err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := first.Release(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	second, err = Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	if third, err := Acquire(dir); third != nil || !errors.Is(err, ErrHeld) {
		t.Fatal("old Release unlocked a subsequent holder")
	}
	if err := second.Release(); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || after.Size() != 0 {
		t.Fatal("release removed or wrote lock file")
	}
}

func TestAcquireRejectsUnsafePaths(t *testing.T) {
	for _, kind := range []string{"mode", "content", "directory", "fifo", "symlink", "hardlink", "foreign", "state-mode", "state-symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "agent.lock")
			switch kind {
			case "directory":
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "symlink", "hardlink":
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				link := os.Symlink
				if kind == "hardlink" {
					link = os.Link
				}
				if err := link(target, path); err != nil {
					t.Fatal(err)
				}
			case "state-symlink":
				alias := filepath.Join(filepath.Dir(dir), "alias")
				if err := os.Symlink(dir, alias); err != nil {
					t.Fatal(err)
				}
				dir = alias
			default:
				var data []byte
				if kind == "content" {
					data = []byte("not-empty")
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if kind == "mode" {
					if err := os.Chmod(path, 0o640); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "state-mode" {
					if err := os.Chmod(dir, 0o750); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "foreign" && os.Geteuid() == 0 {
					if err := os.Chown(path, 65534, 65534); err != nil {
						t.Fatal(err)
					}
				}
			}
			if lock, err := Acquire(dir); lock != nil || !errors.Is(err, ErrUnsafe) {
				t.Fatal("unsafe path accepted")
			}
		})
	}
}
