//go:build windows

package identityreset

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/winfile"
)

func put(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAB01_WindowsReset(t *testing.T) {
	dir := winfile.UseForTest(t)
	old, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "identity.json", "enrollment-pending.json", "install.state", "install-state.hmac.key", "keys.next", "keys.commit",
		".zedhub-key-aa.tmp", ".identity-bb.tmp", ".install-state-cc.tmp", "agent.lock", "operator-notes", MarkerFileName)
	if pending, err := Pending(dir); err != nil || !pending {
		t.Fatalf("marker: %v, %v", pending, err)
	}
	if err := errors.Join(Reset(dir), Reset(dir)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 { // The two others and state.lock.
		t.Fatalf("after the reset: %v, %v", entries, err)
	}
	if pending, err := Pending(dir); err != nil || pending {
		t.Fatalf("marker after the reset: %v, %v", pending, err)
	}
	next, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, b := old.PublicKeys(), next.PublicKeys()
	if a.Machine == b.Machine || a.Node == b.Node || a.Disco == b.Disco {
		t.Fatal("a key survived the reset")
	}
}

func TestAB20_WindowsResetRefusesUnsafeEntries(t *testing.T) {
	for name, plant := range map[string]func(dir string) error{
		"folder":      func(d string) error { return os.Mkdir(filepath.Join(d, "disco.key"), 0o700) },
		"second name": func(d string) error { return os.Link(filepath.Join(d, "node.key"), filepath.Join(d, "copy")) },
		"marker":      func(d string) error { return os.Mkdir(filepath.Join(d, MarkerFileName), 0o700) },
		"temporary":   func(d string) error { return os.Mkdir(filepath.Join(d, ".zedhub-key-aa.tmp"), 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := winfile.UseForTest(t)
			d, err := winfile.OpenProtected(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			files := []string{"identity.json", "install.state", "machine.key", "node.key"}
			put(t, dir, files...)
			if err := plant(dir); err != nil {
				t.Fatal(err)
			}
			if err := Reset(dir); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("got %v", err)
			}
			for _, file := range files {
				if _, err := os.Lstat(filepath.Join(dir, file)); err != nil {
					t.Fatalf("refusal removed %s", file)
				}
			}
		})
	}
}

// A file that another program holds open cannot be deleted, so the reset stops
// there and stays marked.
func TestAB10_WindowsResetInterrupted(t *testing.T) {
	dir := winfile.UseForTest(t)
	if _, err := keys.LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	err = Reset(dir)
	pending, pendingErr := Pending(dir)
	if closeErr := f.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil && (!errors.Is(err, ErrIncomplete) || !pending || pendingErr != nil) {
		t.Fatalf("interrupted: %v, marker %v, %v", err, pending, pendingErr)
	}
	if err := Reset(dir); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	if pending, err := Pending(dir); err != nil || pending {
		t.Fatalf("marker after the repeat: %v, %v", pending, err)
	}
}
