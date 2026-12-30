//go:build linux || darwin

package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAB20_DefaultRenameOperations(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	for name, data := range map[string]string{"from": "new", "to": "old"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ops := defaultFileOperations()
	if err := ops.rename(fd, "from", "to", true); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("no-replace operation: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "to"))
	if err != nil || string(data) != "old" {
		t.Fatal("no-replace operation changed the destination")
	}
	if err := ops.rename(fd, "from", "to", false); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "to"))
	if err != nil || string(data) != "new" {
		t.Fatal("replacement operation lost the new contents")
	}
}
