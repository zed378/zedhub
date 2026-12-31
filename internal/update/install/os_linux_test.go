//go:build linux

package install

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxFilesIgnoreTheUmask(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)
	p := filepath.Join(t.TempDir(), "zedhub.new")
	f, err := (linuxFS{}).CreateExclusive(p, fileMode)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != fileMode {
		t.Fatalf("mode = %v, want %v", info.Mode().Perm(), fileMode)
	}
}

func TestLinuxTargetFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil { // #nosec G302 -- the test needs an open folder
		t.Fatal(err)
	}
	if err := checkTargetDir(dir); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("open folder = %v, want ErrUnsafeTarget", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- the mode of a program folder
		t.Fatal(err)
	}
	err := checkTargetDir(dir)
	if root := os.Geteuid() == 0; root && err != nil || !root && !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("folder of this user (root %v) = %v", root, err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := checkTargetDir(link); !errors.Is(err, ErrUnsafeTarget) {
		t.Fatalf("link = %v, want ErrUnsafeTarget", err)
	}
}
