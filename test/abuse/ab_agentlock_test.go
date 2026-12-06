//go:build linux

package abuse

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/agentlock"
)

func TestAB10_AgentLockSecondHolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := agentlock.Acquire(dir)
	if os.Geteuid() != 0 {
		if first != nil || err == nil {
			t.Fatal("unprivileged lock accepted")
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
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := agentlock.Acquire(dir)
	var held *agentlock.HeldError
	if second != nil || !errors.Is(err, agentlock.ErrHeld) || !errors.As(err, &held) {
		t.Fatal("second holder did not receive typed held error")
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || after.Size() != 0 || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("second acquisition modified lock")
	}
}

func TestAB20_AgentLockUnsafeFile(t *testing.T) {
	for _, kind := range []string{"symlink", "mode"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "agent.lock")
			target := filepath.Join(dir, "sentinel")
			if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
				t.Fatal(err)
			}
			if kind == "symlink" {
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if lock, err := agentlock.Acquire(dir); lock != nil || err == nil {
				t.Fatal("unsafe file accepted")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Fatal("unsafe file repaired or replaced")
			}
			data, err := os.ReadFile(target)
			if err != nil || string(data) != "unchanged" {
				t.Fatal("symlink target changed")
			}
		})
	}
}

func TestAB20_AgentLockUnprivilegedRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		dir := filepath.Join(t.TempDir(), "must-not-create")
		if lock, err := agentlock.Acquire(dir); lock != nil || !errors.Is(err, agentlock.ErrUnsafe) {
			t.Fatal("unprivileged lock accepted")
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unprivileged acquisition created state")
		}
		return
	}
	dir := traversableTempDir(t)
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "agentlock.test")
	if err := os.WriteFile(child, binary, 0o755); err != nil { // #nosec G306 -- AB-20 copied test binary must be executable by the child.
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0o755); err != nil { // #nosec G302 -- AB-20 child must execute this test binary.
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, child, "-test.run=^TestAB(10|20)_AgentLock", "-test.timeout=20s") // #nosec G204 -- AB-20 executes only this copied test binary.
	command.Dir = dir
	command.Env = []string{"TMPDIR=/tmp"}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged tests failed: %v: %s", err, output)
	}
}

func TestAB10_AgentLockCrashRelease(t *testing.T) {
	if dir := os.Getenv("ZEDHUB_AGENTLOCK_HOLDER"); dir != "" {
		lock, err := agentlock.Acquire(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := lock.Release(); err != nil {
				t.Error(err)
			}
		}()
		if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour) // ADR-111: parent kills this owned process without deferred cleanup.
		return
	}
	dir := filepath.Join(t.TempDir(), "state")
	if os.Geteuid() != 0 {
		if lock, err := agentlock.Acquire(dir); lock != nil || err == nil {
			t.Fatal("unprivileged lock accepted")
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAB10_AgentLockCrashRelease$", "-test.timeout=30s") // #nosec G204 -- ADR-111 executes only this test binary.
	command.Env = append(os.Environ(), "ZEDHUB_AGENTLOCK_HOLDER="+dir)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	var ready [1]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || ready[0] != 'R' {
		t.Fatal("holder did not become ready")
	}
	if lock, err := agentlock.Acquire(dir); lock != nil || !errors.Is(err, agentlock.ErrHeld) {
		t.Fatal("child lock not exclusive")
	}
	before, err := os.Stat(filepath.Join(dir, "agent.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = command.Wait()
	waited = true
	if err == nil {
		t.Fatal("holder did not crash")
	}
	lock, err := agentlock.Acquire(dir)
	if err != nil {
		t.Fatal("kernel did not release crashed holder lock")
	}
	defer func() {
		if err := lock.Release(); err != nil {
			t.Error(err)
		}
	}()
	after, err := os.Stat(filepath.Join(dir, "agent.lock"))
	if err != nil || !os.SameFile(before, after) || after.Size() != 0 {
		t.Fatal("crash recovery replaced or wrote lock")
	}
}
