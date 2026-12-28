//go:build linux

package identityreset

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/agent/keys"
	"golang.org/x/sys/unix"
)

func stateDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("state storage requires root (ADR-038)")
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func put(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func present(t *testing.T, dir, name string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// ADR-162/AB-01: the controller refuses a removed node's keys, so new keys are
// part of the reset, not an option.
func TestAB01_ResetRemovesIdentityAndNextStartCreatesNewKeys(t *testing.T) {
	dir := stateDir(t)
	old, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "identity.json", "enrollment-pending.json", "install.state", "install-state.hmac.key",
		"keys.next", "keys.commit",
		".zedhub-key-aa.tmp", ".identity-bb.tmp", ".install-state-cc.tmp", "agent.lock", "operator-notes")
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || !present(t, dir, "agent.lock") || !present(t, dir, "operator-notes") {
		t.Fatalf("unexpected entries after reset: %v", entries)
	}
	next, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, b := old.PublicKeys(), next.PublicKeys()
	if a.Machine == b.Machine || a.Node == b.Node || a.Disco == b.Disco {
		t.Fatal("a key survived the reset")
	}
	if err := Reset(dir); err != nil {
		t.Fatalf("second reset: %v", err)
	}
}

// ADR-162: every interruption keeps the marker until a complete repeat.
func TestAB10_ResetInterruptedAtEachStepStaysPendingAndResumes(t *testing.T) {
	seed := append(append([]string(nil), identityFiles...), ".zedhub-key-aa.tmp")
	steps := len(seed) + 4 // sync, removals, sync, marker removal, sync
	for step := range steps {
		dir := stateDir(t)
		put(t, dir, seed...)
		calls := 0
		fail := func() error {
			calls++
			if calls == step+1 {
				return unix.EIO
			}
			return nil
		}
		err := reset(dir, operations{
			unlink: func(d int, name string) error {
				if err := fail(); err != nil {
					return err
				}
				return unix.Unlinkat(d, name, 0)
			},
			sync: func(int) error { return fail() },
		})
		if !errors.Is(err, ErrIncomplete) {
			t.Fatalf("step %d: got %v", step, err)
		}
		pending, err := Pending(dir)
		if err != nil {
			t.Fatal(err)
		}
		// Only the last sync fails after the marker itself is gone.
		if want := step != steps-1; pending != want {
			t.Fatalf("step %d: pending = %v", step, pending)
		}
		if !pending {
			for _, name := range seed {
				if present(t, dir, name) {
					t.Fatalf("step %d: %s remains without a marker", step, name)
				}
			}
		}
		if err := Reset(dir); err != nil {
			t.Fatalf("step %d: resume: %v", step, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("step %d: resume left %v (%v)", step, entries, err)
		}
	}
}

// AB-20: an unexpected entry stops the reset before the first change.
func TestAB20_ResetRefusesUnsafeEntriesWithoutChange(t *testing.T) {
	for name, plant := range map[string]func(dir string) error{
		"symlink key":    func(d string) error { return os.Symlink("/etc/hostname", filepath.Join(d, "disco.key")) },
		"symlink next":   func(d string) error { return os.Symlink("/etc/hostname", filepath.Join(d, "keys.next")) },
		"symlink commit": func(d string) error { return os.Symlink("/etc/hostname", filepath.Join(d, "keys.commit")) },
		"directory key":  func(d string) error { return os.Mkdir(filepath.Join(d, "disco.key"), 0o700) },
		"hard link": func(d string) error {
			return os.Link(filepath.Join(d, "node.key"), filepath.Join(d, "copy"))
		},
		"foreign owner":  func(d string) error { return os.Chown(filepath.Join(d, "node.key"), 65534, 65534) },
		"symlink marker": func(d string) error { return os.Symlink("/etc/hostname", filepath.Join(d, MarkerFileName)) },
		"symlink temporary": func(d string) error {
			return os.Symlink("/etc/hostname", filepath.Join(d, ".zedhub-key-aa.tmp"))
		},
		"open directory": func(d string) error { return os.Chmod(d, 0o755) }, // #nosec G302 -- AB-20 unsafe fixture.
	} {
		t.Run(name, func(t *testing.T) {
			dir := stateDir(t)
			put(t, dir, "identity.json", "install.state", "machine.key", "node.key")
			if err := plant(dir); err != nil {
				t.Fatal(err)
			}
			if err := Reset(dir); !errors.Is(err, ErrUnsafe) {
				t.Fatalf("got %v", err)
			}
			for _, file := range []string{"identity.json", "install.state", "machine.key", "node.key"} {
				if !present(t, dir, file) {
					t.Fatalf("refusal removed %s", file)
				}
			}
		})
	}
}
