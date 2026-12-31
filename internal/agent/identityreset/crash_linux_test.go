//go:build linux

package identityreset

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"golang.org/x/sys/unix"
)

const crashEnv = "ZEDHUB_TEST_RESET_CRASH"

// AB-10 (ADR-162): a killed process leaves either the marker or a finished
// reset, never a mixture that a daemon would start with. SIGKILL does not lose
// written data, so this says nothing about a power failure.
func TestAB10_ResetKilledAtEachStep(t *testing.T) {
	if step := os.Getenv(crashEnv); step != "" {
		crashingReset(t, step, os.Getenv(crashEnv+"_DIR"))
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Removals and three syncs; the marker is the last removal.
	steps := len(identityFiles) + 1 + 3
	for step := 1; step <= steps+1; step++ {
		dir := stateDir(t)
		if _, err := keys.LoadOrCreate(dir); err != nil {
			t.Fatal(err)
		}
		for _, name := range identityFiles {
			if !present(t, dir, name) {
				put(t, dir, name)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestAB10_ResetKilledAtEachStep$")
		cmd.Env = append(os.Environ(), crashEnv+"="+strconv.Itoa(step), crashEnv+"_DIR="+dir)
		out, err := cmd.CombinedOutput()
		cancel()
		if step > steps {
			// One step more than there are: proves that every step was reached.
			if err != nil {
				t.Fatalf("uninterrupted reset: %v: %s", err, out)
			}
			continue
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("step %d was not killed: %v: %s", step, err, out)
		}
		if status, ok := exit.Sys().(syscall.WaitStatus); !ok || status.Signal() != syscall.SIGKILL {
			t.Fatalf("step %d ended otherwise: %v: %s", step, err, out)
		}
		pending, err := Pending(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !pending {
			for _, name := range identityFiles {
				if present(t, dir, name) {
					t.Fatalf("step %d: %s remains without a marker", step, name)
				}
			}
		}
		if err := Reset(dir); err != nil {
			t.Fatalf("step %d: repeat: %v", step, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("step %d: repeat left %v (%v)", step, entries, err)
		}
	}
}

// crashingReset kills this process right before the given change.
func crashingReset(t *testing.T, value, dir string) {
	step, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	count := func() {
		calls++
		if calls == step {
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
			select {}
		}
	}
	err = reset(dir, operations{
		unlink: func(d int, name string) error {
			count()
			return systemOperations.unlink(d, name)
		},
		sync: func(fd int) error {
			count()
			return systemOperations.sync(fd)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}
