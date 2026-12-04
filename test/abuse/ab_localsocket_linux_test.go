//go:build linux

package abuse

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// TestAB20_LocalSocket_FilesystemBoundary covers the ADR-059 creation order on
// a real filesystem. It uses only a temporary directory.
func TestAB20_LocalSocket_FilesystemBoundary(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root is required to verify root-owned socket paths")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "zedhub")
	path := filepath.Join(dir, "agent.sock")
	handler := localapi.HandlerFunc(func(context.Context, localapi.Request) (localapi.Response, error) {
		return localapi.Response{}, nil
	})
	newServer := func() *localapi.Server {
		s, err := localapi.NewServer(localapi.Config{Path: path}, handler)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	mode := func(p string) os.FileMode {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode()
	}

	first := newServer()
	if err := first.Listen(); err != nil {
		t.Fatal(err)
	}
	if got := mode(path); got&os.ModeSocket == 0 || got.Perm() != 0o600 {
		t.Fatalf("socket mode = %v", got)
	}
	if got := mode(dir).Perm(); got != 0o700 {
		t.Fatalf("directory mode = %v", got)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("second daemon took a held lock")
	}
	if mode(path)&os.ModeSocket == 0 {
		t.Fatal("losing daemon touched the socket")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket left after close: %v", err)
	}
	if got := mode(path + ".lock").Perm(); got != 0o600 {
		t.Fatalf("lock mode = %v", got)
	}

	target := filepath.Join(parent, "victim")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("symlinked socket path accepted")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Fatal("symlink target changed")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	if err := syscall.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := newServer().Listen(); err == nil {
		t.Fatal("world-writable socket directory accepted")
	}
}
