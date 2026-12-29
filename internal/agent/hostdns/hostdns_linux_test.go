//go:build linux

package hostdns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const testBootID = "11111111-2222-4333-8444-555555555555"
const testOtherBootID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

type testEnv struct {
	root           string
	etcDir         string
	stateDir       string
	resolvPath     string
	resolvedResolv string
	resolvectlPath string
	bootIDPath     string
	calls          []recordedCall
	failStep       int
	callCount      int
	ifacePresent   bool
	selfNetFile    string
	pid1NetFile    string
}

type recordedCall struct {
	bin  string
	args []string
}

func newTestEnv(t *testing.T, mode Mode) (*testEnv, *Manager) {
	t.Helper()
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc")
	stateDir := filepath.Join(root, "state")
	runDir := filepath.Join(root, "run", "systemd", "resolve")
	binDir := filepath.Join(root, "usr", "bin")
	for _, d := range []string{etcDir, runDir, binDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolvectl := filepath.Join(binDir, "resolvectl")
	if err := os.WriteFile(resolvectl, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bootIDPath := filepath.Join(root, "boot_id")
	if err := os.WriteFile(bootIDPath, []byte(testBootID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := &testEnv{
		root:           root,
		etcDir:         etcDir,
		stateDir:       stateDir,
		resolvPath:     filepath.Join(etcDir, "resolv.conf"),
		resolvedResolv: filepath.Join(runDir, "resolv.conf"),
		resolvectlPath: resolvectl,
		bootIDPath:     bootIDPath,
		ifacePresent:   true,
		selfNetFile:    bootIDPath,
		pid1NetFile:    bootIDPath,
	}
	m := env.newManager(mode)
	return env, m
}

func (e *testEnv) newManager(mode Mode) *Manager {
	m := New(Options{StateDir: e.stateDir, Mode: mode})
	m.resolvConfPath = e.resolvPath
	m.resolvedResolv = e.resolvedResolv
	m.resolvectlPath = e.resolvectlPath
	m.bootIDPath = e.bootIDPath
	m.ownerUID = uint32(os.Geteuid())
	m.selfNetFile, m.pid1NetFile = e.selfNetFile, e.pid1NetFile
	m.pid1Root = filepath.Join(e.root, "pid1")
	m.runCmd = func(_ context.Context, bin string, args []string) error {
		e.callCount++
		e.calls = append(e.calls, recordedCall{bin: bin, args: slices.Clone(args)})
		if e.failStep > 0 && e.callCount == e.failStep {
			return errResolvedCmd
		}
		return nil
	}
	m.ifaceExists = func(string) bool { return e.ifacePresent }
	return m
}

func (e *testEnv) statePath() string {
	return filepath.Join(e.stateDir, stateFileName)
}

func mustAddrPort(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

func TestAB17_ResolvConfRestoreAndExternalEdit(t *testing.T) {
	env, m := newTestEnv(t, ModeFile)
	orig := []byte("# original comment\nnameserver 1.1.1.1\nnameserver 127.0.0.55\nnameserver 8.8.8.8\nsearch corp.example lan.example\noptions ndots:2 timeout:3 attempts:2 edns0 trust-ad rotate\n")
	if err := os.WriteFile(env.resolvPath, orig, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env.resolvPath, 0o640); err != nil {
		t.Fatal(err)
	}

	// Non-53 listen port must be refused without creating state or changing file.
	if err := m.Apply(context.Background(), Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:5353"),
		Domains:   []string{"zedhub.internal"},
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-53 apply error = %v, want ErrUnavailable", err)
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file created on refused non-53 apply: %v", err)
	}

	cfg := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	stInfo, err := os.Lstat(env.statePath())
	if err != nil {
		t.Fatalf("state stat: %v", err)
	}
	if stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %o, want 0600", stInfo.Mode().Perm())
	}
	rawState, err := os.ReadFile(env.statePath())
	if err != nil {
		t.Fatal(err)
	}
	var stMap map[string]any
	if err := json.Unmarshal(rawState, &stMap); err != nil {
		t.Fatalf("state JSON: %v", err)
	}
	if len(stMap) != 11 {
		t.Fatalf("state JSON field count = %d, want 11", len(stMap))
	}
	decodedOrig, err := base64.StdEncoding.DecodeString(stMap["original_content"].(string))
	if err != nil || !bytes.Equal(decodedOrig, orig) {
		t.Fatalf("state original_content mismatch: err=%v", err)
	}

	installed, err := os.ReadFile(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	wantInstalled := "# managed by zedhubd\nnameserver 127.0.0.55\nsearch corp.example lan.example\noptions ndots:2 timeout:3 attempts:2 edns0\n"
	if string(installed) != wantInstalled {
		t.Fatalf("installed resolv.conf:\n%q\nwant:\n%q", string(installed), wantInstalled)
	}
	if strings.Contains(string(installed), "trust-ad") {
		t.Fatal("trust-ad must not be copied")
	}

	wantPrev := []netip.AddrPort{mustAddrPort(t, "1.1.1.1:53"), mustAddrPort(t, "8.8.8.8:53")}
	if got := m.Previous(); !slices.Equal(got, wantPrev) {
		t.Fatalf("Previous() = %v, want %v", got, wantPrev)
	}

	// Second Apply with different Domains is idempotent.
	cfg.Domains = []string{"zedhub.internal", "other.example"}
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("second Apply: %v", err)
	}

	if err := m.Restore(context.Background()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	restored, err := os.ReadFile(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, orig) {
		t.Fatalf("restored bytes mismatch:\n%q\nwant:\n%q", restored, orig)
	}
	info, err := os.Lstat(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("restored mode = %o, want 0640", info.Mode().Perm())
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file still present after Restore: %v", err)
	}
	// Restore again is idempotent.
	if err := m.Restore(context.Background()); err != nil {
		t.Fatalf("second Restore: %v", err)
	}

	// External edit must be preserved and reported via ErrModified.
	if err := m.Apply(context.Background(), cfg); err != nil {
		t.Fatalf("re-Apply: %v", err)
	}
	external := []byte("nameserver 9.9.9.9\n")
	if err := os.WriteFile(env.resolvPath, external, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(context.Background()); !errors.Is(err, ErrModified) {
		t.Fatalf("Restore after external edit = %v, want ErrModified", err)
	}
	after, err := os.ReadFile(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, external) {
		t.Fatalf("external resolv.conf overwritten: %q", after)
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file not removed after ErrModified: %v", err)
	}

	// Original with only own address is refused.
	if err := os.WriteFile(env.resolvPath, []byte("nameserver 127.0.0.55\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(context.Background(), cfg); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("only-self resolv.conf apply = %v, want ErrUnavailable", err)
	}
}

func TestDNSBackupCrashBeforeRename(t *testing.T) {
	env, m1 := newTestEnv(t, ModeFile)
	orig := []byte("nameserver 1.1.1.1\n")
	if err := os.WriteFile(env.resolvPath, orig, 0o640); err != nil {
		t.Fatal(err)
	}
	m1.etcOps.renameAt = func(int, string, string) error { panic("crash") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the simulated crash did not happen")
			}
		}()
		_ = m1.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		})
	}()
	if _, err := os.Lstat(env.statePath()); err != nil {
		t.Fatalf("expected backup state after failed rename: %v", err)
	}

	// Fresh manager simulates restart after crash.
	m2 := env.newManager(ModeFile)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatalf("recovery Restore: %v", err)
	}
	got, err := os.ReadFile(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("resolv.conf modified during pre-rename recovery: %q", got)
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file not removed after pre-rename recovery: %v", err)
	}
}

func TestDNSBackupCrashAfterRename(t *testing.T) {
	env, m1 := newTestEnv(t, ModeFile)
	orig := []byte("nameserver 1.1.1.1\nsearch example.test\n")
	if err := os.WriteFile(env.resolvPath, orig, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(env.resolvPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := m1.Apply(context.Background(), Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Fresh manager simulates restart after SIGKILL while managed file is installed.
	m2 := env.newManager(ModeFile)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatalf("recovery Restore: %v", err)
	}
	got, err := os.ReadFile(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("restored bytes mismatch: %q", got)
	}
	info, err := os.Lstat(env.resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("restored mode = %o, want 0640", info.Mode().Perm())
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file still present after post-rename recovery: %v", err)
	}
}

func TestDNSBackupWriteFailureLeavesResolvConf(t *testing.T) {
	for _, failAt := range []string{"write", "sync"} {
		t.Run(failAt, func(t *testing.T) {
			env, m := newTestEnv(t, ModeFile)
			orig := []byte("nameserver 1.1.1.1\n")
			if err := os.WriteFile(env.resolvPath, orig, 0o644); err != nil {
				t.Fatal(err)
			}
			if failAt == "write" {
				m.stateOps.writeFile = func(*os.File, []byte) (int, error) {
					return 0, errors.New("disk full")
				}
			} else {
				m.stateOps.syncFile = func(*os.File) error {
					return errors.New("sync error")
				}
			}
			if err := m.Apply(context.Background(), Config{
				Interface: "zedhub0",
				Listen:    mustAddrPort(t, "127.0.0.55:53"),
				Domains:   []string{"zedhub.internal"},
			}); err == nil {
				t.Fatal("expected Apply failure")
			}
			got, err := os.ReadFile(env.resolvPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, orig) {
				t.Fatalf("resolv.conf changed after backup failure: %q", got)
			}
			entries, err := os.ReadDir(env.etcDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "resolv.conf" {
				t.Fatalf("leftover files in etcDir: %v", entries)
			}
			stateEntries, err := os.ReadDir(env.stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(stateEntries) != 0 {
				t.Fatalf("leftover files in stateDir: %v", stateEntries)
			}
		})
	}
}

func TestAB20_DNSSymlinkRefused(t *testing.T) {
	t.Run("resolv_conf_symlink", func(t *testing.T) {
		env, m := newTestEnv(t, ModeAuto)
		target := filepath.Join(env.root, "target.conf")
		if err := os.WriteFile(target, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, env.resolvPath); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply on foreign symlink = %v, want ErrUnavailable", err)
		}
		if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file created for foreign symlink: %v", err)
		}
	})

	t.Run("state_file_symlink", func(t *testing.T) {
		env, m := newTestEnv(t, ModeFile)
		target := filepath.Join(env.root, "victim.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, env.statePath()); err != nil {
			t.Fatal(err)
		}
		if err := m.Restore(context.Background()); err == nil {
			t.Fatal("Restore accepted symlink state file")
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "keep" {
			t.Fatalf("symlink target altered: %q err=%v", got, err)
		}
	})

	t.Run("state_dir_symlink", func(t *testing.T) {
		env, m := newTestEnv(t, ModeFile)
		if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		realDir := filepath.Join(env.root, "real-state")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(env.stateDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, env.stateDir); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply with symlink stateDir = %v, want ErrUnavailable", err)
		}
		if err := m.Restore(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Restore with symlink stateDir = %v, want ErrUnavailable", err)
		}
	})
}

func TestAB20_DNSHostBackupPermissions(t *testing.T) {
	t.Run("state_dir_mode", func(t *testing.T) {
		env, m := newTestEnv(t, ModeFile)
		if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(env.stateDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply with 0755 stateDir = %v, want ErrUnavailable", err)
		}
		if err := m.Restore(context.Background()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Restore with 0755 stateDir = %v, want ErrUnavailable", err)
		}
	})

	t.Run("state_file_mode", func(t *testing.T) {
		env, m := newTestEnv(t, ModeFile)
		if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		data, err := encodeResolvedState("zedhub0", testBootID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.statePath(), data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := m.Restore(context.Background()); err == nil {
			t.Fatal("Restore accepted 0644 state file")
		}
	})

	t.Run("non_root_owner_rejected", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("requires non-root uid")
		}
		env, m := newTestEnv(t, ModeFile)
		m.ownerUID = 0
		if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply with non-root owner = %v, want ErrUnavailable", err)
		}
		m.opts.Mode = ModeResolved
		if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", filepath.Join(env.etcDir, "resolv-link")); err != nil {
			t.Fatal(err)
		}
		m.resolvConfPath = filepath.Join(env.etcDir, "resolv-link")
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply ModeResolved with non-root resolvectl = %v, want ErrUnavailable", err)
		}
	})

	t.Run("resolvectl_writable_refused", func(t *testing.T) {
		env, m := newTestEnv(t, ModeResolved)
		if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", env.resolvPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(env.resolvectlPath, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply with group-writable resolvectl = %v, want ErrUnavailable", err)
		}
	})

	t.Run("readonly_etc_no_state_file", func(t *testing.T) {
		env, m := newTestEnv(t, ModeFile)
		if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m.etcOps.createTemp = func(int, string, uint32) (int, error) {
			return -1, unix.EROFS
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply on read-only /etc = %v, want ErrUnavailable", err)
		}
		if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file created on read-only /etc: %v", err)
		}
	})
}

func TestAB20_NamespaceGuard(t *testing.T) {
	cfg := Config{
		Interface: "zedhub0",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"zedhub.internal"},
	}
	setup := func(t *testing.T, mode Mode) (*testEnv, *Manager) {
		t.Helper()
		env, m := newTestEnv(t, mode)
		if mode != ModeResolved {
			if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			return env, m
		}
		m.resolvedTargets = []string{env.resolvedResolv}
		if err := os.WriteFile(env.resolvedResolv, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(env.resolvedResolv, env.resolvPath); err != nil {
			t.Fatal(err)
		}
		return env, m
	}
	hostFile := func(t *testing.T, env *testEnv, m *Manager, link bool) {
		t.Helper()
		path := filepath.Join(m.pid1Root, env.resolvPath)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		if link {
			err = os.Link(env.resolvPath, path)
		} else {
			err = os.WriteFile(path, []byte("nameserver 9.9.9.9\n"), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}

	t.Run("host_network", func(t *testing.T) {
		for _, mode := range []Mode{ModeFile, ModeResolved} {
			_, m := setup(t, mode)
			if err := m.Apply(context.Background(), cfg); err != nil {
				t.Fatalf("%s: Apply = %v", mode, err)
			}
			if err := m.Restore(context.Background()); err != nil {
				t.Fatalf("%s: Restore = %v", mode, err)
			}
		}
	})
	t.Run("resolved_from_another_network", func(t *testing.T) {
		env, m := setup(t, ModeResolved)
		m.pid1NetFile = env.resolvectlPath
		if err := m.Apply(context.Background(), cfg); !errors.Is(err, ErrUnavailable) || env.callCount != 0 {
			t.Fatalf("Apply = %v with %d commands", err, env.callCount)
		}
	})
	t.Run("own_file_in_another_network", func(t *testing.T) {
		env, m := setup(t, ModeFile)
		m.pid1NetFile = env.resolvectlPath
		hostFile(t, env, m, false)
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply = %v", err)
		}
		if err := m.Restore(context.Background()); err != nil {
			t.Fatalf("Restore = %v", err)
		}
	})
	t.Run("host_file_from_another_network", func(t *testing.T) {
		env, m := setup(t, ModeFile)
		m.pid1NetFile = env.resolvectlPath
		hostFile(t, env, m, true)
		if err := m.Apply(context.Background(), cfg); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Apply = %v, want ErrUnavailable", err)
		}
		if got, _ := os.ReadFile(env.resolvPath); string(got) != "nameserver 1.1.1.1\n" {
			t.Fatalf("the file of the host changed: %q", got)
		}
	})
	t.Run("unknown_network", func(t *testing.T) {
		for _, mode := range []Mode{ModeFile, ModeResolved} {
			env, m := setup(t, mode)
			m.pid1NetFile = filepath.Join(env.root, "missing")
			if err := m.Apply(context.Background(), cfg); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("%s: Apply = %v, want ErrUnavailable", mode, err)
			}
		}
	})
}

// A container mounts resolv.conf as a file, and such a file cannot be replaced.
func TestHostDNSBindMountedFileIsUnavailable(t *testing.T) {
	env, m := newTestEnv(t, ModeFile)
	if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.etcOps.renameAt = func(int, string, string) error { return unix.EBUSY }
	err := m.Apply(context.Background(), Config{Interface: "zedhub0", Listen: mustAddrPort(t, "127.0.0.55:53")})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Apply = %v, want ErrUnavailable", err)
	}
	if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup state left behind: %v", err)
	}
}

func TestResolvedArguments(t *testing.T) {
	t.Run("apply_update_restore", func(t *testing.T) {
		env, m := newTestEnv(t, ModeAuto)
		if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", env.resolvPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.resolvedResolv, []byte("nameserver 1.1.1.1\nnameserver 127.0.0.55\nnameserver 9.9.9.9\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal", "corp.example"},
		}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}

		want := []recordedCall{
			{bin: env.resolvectlPath, args: []string{"dns", "zedhub0", "127.0.0.55"}},
			{bin: env.resolvectlPath, args: []string{"domain", "zedhub0", "~zedhub.internal", "~corp.example"}},
			{bin: env.resolvectlPath, args: []string{"default-route", "zedhub0", "false"}},
		}
		if !reflect.DeepEqual(env.calls, want) {
			t.Fatalf("calls:\n%#v\nwant:\n%#v", env.calls, want)
		}

		rawState, err := os.ReadFile(env.statePath())
		if err != nil {
			t.Fatal(err)
		}
		var stMap map[string]any
		if err := json.Unmarshal(rawState, &stMap); err != nil {
			t.Fatal(err)
		}
		if len(stMap) != 3 || stMap["method"] != string(ModeResolved) || stMap["interface"] != "zedhub0" || stMap["boot_id"] != testBootID {
			t.Fatalf("unexpected resolved state JSON: %v", stMap)
		}

		wantPrev := []netip.AddrPort{mustAddrPort(t, "1.1.1.1:53"), mustAddrPort(t, "9.9.9.9:53")}
		if got := m.Previous(); !slices.Equal(got, wantPrev) {
			t.Fatalf("Previous() = %v, want %v", got, wantPrev)
		}

		// Update domains only.
		env.calls = nil
		cfg.Domains = []string{"zedhub.internal", "other.example"}
		if err := m.Apply(context.Background(), cfg); err != nil {
			t.Fatalf("Apply update domains: %v", err)
		}
		wantUpdate := []recordedCall{
			{bin: env.resolvectlPath, args: []string{"domain", "zedhub0", "~zedhub.internal", "~other.example"}},
		}
		if !reflect.DeepEqual(env.calls, wantUpdate) {
			t.Fatalf("update calls:\n%#v\nwant:\n%#v", env.calls, wantUpdate)
		}

		// Restore.
		env.calls = nil
		if err := m.Restore(context.Background()); err != nil {
			t.Fatalf("Restore: %v", err)
		}
		wantRestore := []recordedCall{
			{bin: env.resolvectlPath, args: []string{"revert", "zedhub0"}},
		}
		if !reflect.DeepEqual(env.calls, wantRestore) {
			t.Fatalf("restore calls:\n%#v\nwant:\n%#v", env.calls, wantRestore)
		}
		if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file not removed after Restore: %v", err)
		}
	})

	t.Run("non_53_includes_port", func(t *testing.T) {
		env, m := newTestEnv(t, ModeResolved)
		if err := os.Symlink("/usr/lib/systemd/resolv.conf", env.resolvPath); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:5353"),
			Domains:   []string{"zedhub.internal"},
		}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if env.calls[0].args[2] != "127.0.0.55:5353" {
			t.Fatalf("dns arg = %q, want 127.0.0.55:5353", env.calls[0].args[2])
		}
	})

	t.Run("revert_on_step_failure", func(t *testing.T) {
		env, m := newTestEnv(t, ModeResolved)
		if err := os.Symlink("/run/systemd/resolve/resolv.conf", env.resolvPath); err != nil {
			t.Fatal(err)
		}
		env.failStep = 2
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); err == nil {
			t.Fatal("expected Apply failure on step 2")
		}
		last := env.calls[len(env.calls)-1]
		if !slices.Equal(last.args, []string{"revert", "zedhub0"}) {
			t.Fatalf("expected revert call after failure, got %v", env.calls)
		}
		if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file not removed after successful revert: %v", err)
		}
	})

	t.Run("relative_etc_symlink_detected", func(t *testing.T) {
		env, m := newTestEnv(t, ModeAuto)
		m.resolvConfPath = "/etc/resolv.conf"
		origReadlink := m.readlink
		m.readlink = func(p string) (string, error) {
			if p == "/etc/resolv.conf" {
				return "../run/systemd/resolve/stub-resolv.conf", nil
			}
			return origReadlink(p)
		}
		if err := m.Apply(context.Background(), Config{
			Interface: "zedhub0",
			Listen:    mustAddrPort(t, "127.0.0.55:53"),
			Domains:   []string{"zedhub.internal"},
		}); err != nil {
			t.Fatalf("Apply with relative symlink: %v", err)
		}
		if len(env.calls) != 3 {
			t.Fatalf("expected 3 resolvectl calls, got %v", env.calls)
		}
	})

	t.Run("crash_recovery_missing_interface_and_boot_change", func(t *testing.T) {
		env, _ := newTestEnv(t, ModeResolved)
		data, err := encodeResolvedState("zedhub0", testBootID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.statePath(), data, 0o600); err != nil {
			t.Fatal(err)
		}
		env.ifacePresent = false
		m := env.newManager(ModeResolved)
		if err := m.Restore(context.Background()); err != nil {
			t.Fatalf("Restore missing iface: %v", err)
		}
		if len(env.calls) != 0 {
			t.Fatalf("unexpected resolvectl calls for missing iface: %v", env.calls)
		}
		if _, err := os.Lstat(env.statePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state file not removed for missing iface: %v", err)
		}

		// Different boot_id skips revert even if interface exists.
		env.ifacePresent = true
		if err := os.WriteFile(env.statePath(), data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.bootIDPath, []byte(testOtherBootID+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		m2 := env.newManager(ModeResolved)
		if err := m2.Restore(context.Background()); err != nil {
			t.Fatalf("Restore different boot: %v", err)
		}
		if len(env.calls) != 0 {
			t.Fatalf("unexpected resolvectl calls after reboot: %v", env.calls)
		}
	})
}

func TestPreviousResolvers(t *testing.T) {
	input := strings.Join([]string{
		"# full comment",
		"; semicolon comment",
		"",
		"nameserver 1.1.1.1 # inline comment",
		"nameserver 127.0.0.55",
		"nameserver 1.1.1.1",
		"nameserver not-an-ip",
		"nameserver 2.2.2.2 extra",
		"nameserver",
		"nameserver 0.0.0.0",
		"nameserver ::",
		"nameserver fe80::1%eth0",
		"nameserver ::ffff:192.0.2.1",
		"nameserver 224.0.0.1",
		"nameserver 2001:db8::1\r",
		"nameserver 8.8.8.8",
		"nameserver 8.8.4.4",
		"nameserver 9.9.9.9",
		"nameserver 4.2.2.1",
		"nameserver 4.2.2.2",
		"nameserver 4.2.2.3",
		"nameserver 4.2.2.4",
	}, "\n")

	own := mustAddrPort(t, "127.0.0.55:53")
	got := parsePreviousResolvers([]byte(input), own)
	want := []netip.AddrPort{
		mustAddrPort(t, "1.1.1.1:53"),
		mustAddrPort(t, "[2001:db8::1]:53"),
		mustAddrPort(t, "8.8.8.8:53"),
		mustAddrPort(t, "8.8.4.4:53"),
		mustAddrPort(t, "9.9.9.9:53"),
		mustAddrPort(t, "4.2.2.1:53"),
		mustAddrPort(t, "4.2.2.2:53"),
		mustAddrPort(t, "4.2.2.3:53"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parsePreviousResolvers:\ngot  %v\nwant %v", got, want)
	}

	env, m := newTestEnv(t, ModeFile)
	if err := os.WriteFile(env.resolvPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Apply(context.Background(), Config{
		Interface: "zedhub0",
		Listen:    own,
		Domains:   []string{"zedhub.internal"},
	}); err != nil {
		t.Fatal(err)
	}
	// Refresh keeps existing previous resolvers while our marker is present.
	if err := m.Refresh(); err != nil {
		t.Fatal(err)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "1.1.1.1:53")}) {
		t.Fatalf("Previous() after Refresh with marker = %v", got)
	}
	// Once DHCP replaces resolv.conf without our marker, Refresh updates Previous().
	if err := os.WriteFile(env.resolvPath, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Refresh(); !errors.Is(err, ErrModified) {
		t.Fatalf("Refresh after an external change = %v, want ErrModified", err)
	}
	if got := m.Previous(); !slices.Equal(got, []netip.AddrPort{mustAddrPort(t, "9.9.9.9:53")}) {
		t.Fatalf("Previous() after Refresh replaced = %v", got)
	}
}

// AB-17: an exit needs the real resolvers of the host before and after Apply,
// and the catch-all domain.
func TestUpstreamsAndCatchAll(t *testing.T) {
	ctx, own := context.Background(), mustAddrPort(t, "127.0.0.55:53")
	want := []netip.AddrPort{mustAddrPort(t, "192.0.2.53:53")}
	check := func(m *Manager, when string) {
		t.Helper()
		if got := m.Upstreams(); !slices.Equal(got, want) {
			t.Errorf("%s: Upstreams() = %v, want %v", when, got, want)
		}
	}
	env, m := newTestEnv(t, ModeFile)
	if got := m.Upstreams(); len(got) != 0 {
		t.Errorf("Upstreams() without a file = %v", got)
	}
	if err := os.WriteFile(env.resolvPath, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(m, "file before Apply")
	if err := m.Apply(ctx, Config{Interface: "zedhub0", Listen: own, Domains: []string{"."}}); err != nil {
		t.Fatal(err)
	}
	check(m, "file after Apply")

	env, m = newTestEnv(t, ModeAuto)
	if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", env.resolvPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env.resolvedResolv, []byte("nameserver 192.0.2.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(m, "resolved before Apply")
	if err := m.Apply(ctx, Config{Interface: "zedhub0", Listen: own, Domains: []string{"zedhub.internal", "."}}); err != nil {
		t.Fatal(err)
	}
	check(m, "resolved after Apply")
	if got := env.calls[1].args; !slices.Equal(got, []string{"domain", "zedhub0", "~zedhub.internal", "~."}) {
		t.Errorf("domain arguments %v", got)
	}
}

func TestAB21_HostDNSErrorsAreFixed(t *testing.T) {
	canaries := []string{
		"secret-domain.example",
		"198.51.100.77",
		"canaryif",
		"CANARY_CONTENT",
		"CANARY_CMD_OUT",
		"canary-state-dir",
	}
	checkNoCanary := func(t *testing.T, label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", label)
		}
		msg := err.Error()
		for _, c := range canaries {
			if strings.Contains(msg, c) {
				t.Fatalf("%s: error leaked canary %q: %q", label, c, msg)
			}
		}
	}

	env, m := newTestEnv(t, ModeFile)
	checkNoCanary(t, "bad_domain", m.Apply(context.Background(), Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"~secret-domain.example"},
	}))
	checkNoCanary(t, "non_loopback", m.Apply(context.Background(), Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "198.51.100.77:53"),
		Domains:   []string{"secret-domain.example"},
	}))

	// Corrupt backup state.
	if err := os.WriteFile(env.statePath(), []byte("CANARY_CONTENT secret-domain.example 198.51.100.77"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkNoCanary(t, "corrupt_state", m.Restore(context.Background()))

	// Failed resolved command must not leak output.
	env2, m2 := newTestEnv(t, ModeResolved)
	if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", env2.resolvPath); err != nil {
		t.Fatal(err)
	}
	m2.runCmd = func(context.Context, string, []string) error {
		return errors.New("CANARY_CMD_OUT 198.51.100.77 secret-domain.example")
	}
	checkNoCanary(t, "resolved_cmd", m2.Apply(context.Background(), Config{
		Interface: "canaryif",
		Listen:    mustAddrPort(t, "127.0.0.55:53"),
		Domains:   []string{"secret-domain.example"},
	}))
}
