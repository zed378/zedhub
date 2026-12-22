//go:build linux

package abuse

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/identityreset"
	"github.com/zed378/zedhub/internal/agent/keys"
)

func identityResetSyntheticSecret() []byte {
	// Split literal avoids secret-scanner matches for synthetic key/state fixtures.
	return []byte("SYNTH" + "-IDRESET-" + "SECRET-7391")
}

func identityResetBinary(t *testing.T) string {
	t.Helper()
	dir := traversableTempDir(t)
	binary := filepath.Join(dir, "zedhubd")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/zedhubd") // #nosec G204 -- builds only the fixed module command into a private temp directory.
	build.WaitDelay = time.Second
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	out := &zedhubdProcessOutput{}
	build.Stdout, build.Stderr = out, out
	if err := build.Run(); err != nil {
		t.Fatalf("build zedhubd: %v (output withheld; bytes=%d)", err, out.total)
	}
	if err := os.Chmod(binary, 0o755); err != nil { // #nosec G302 -- unprivileged child must execute the test-built binary.
		t.Fatal(err)
	}
	return binary
}

func identityResetSeedState(t *testing.T, state string) {
	t.Helper()
	if _, err := keys.LoadOrCreate(state); err != nil {
		t.Fatal(err)
	}
	secret := identityResetSyntheticSecret()
	for _, name := range []string{
		identity.FileName,
		identity.PendingFileName,
		"install.state",
		"install-state.hmac.key",
		".zedhub-key-aa.tmp",
		".identity-bb.tmp",
		".install-state-cc.tmp",
	} {
		if err := os.WriteFile(filepath.Join(state, name), secret, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func identityResetCheckRedacted(t *testing.T, stdout, stderr, cfg, state string) {
	t.Helper()
	zedhubdProcessCheckOutput(t, stdout, stderr)
	output := stdout + stderr
	secret := string(identityResetSyntheticSecret())
	for _, forbidden := range []string{state, cfg, secret} {
		if strings.Contains(output, forbidden) {
			t.Fatal("reset output disclosed a path or synthetic secret (AB-21; output withheld)")
		}
	}
}

// AB-10/ADR-111/ADR-162: reset while another holder owns agent.lock exits 1 and removes nothing.
func TestAB10_IdentityResetRefusedWhileLocked(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity reset requires root (ADR-162)")
	}
	binary := identityResetBinary(t)
	cfg, state, _ := zedhubdProcessFixture(t)
	identityResetSeedState(t, state)
	lock, err := agentlock.Acquire(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lock.Release(); err != nil {
			t.Error(err)
		}
	})
	before := zedhubdProcessState(t, state)
	stdout, stderr, code := zedhubdProcessRun(t, binary, "--reset-identity", "--config", cfg)
	zedhubdProcessCheckFailure(t, stdout, stderr, code, 1)
	identityResetCheckRedacted(t, stdout, stderr, cfg, state)
	if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
		t.Fatal("refused reset mutated locked state directory (AB-10)")
	}
}

// AB-21/ADR-162: reset removes all identity files and keys, keeps agent.lock, and emits only fixed text.
func TestAB21_IdentityResetRemovesIdentityAndRedactsOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity reset requires root (ADR-162)")
	}
	binary := identityResetBinary(t)
	cfg, state, _ := zedhubdProcessFixture(t)
	identityResetSeedState(t, state)
	lock, err := agentlock.Acquire(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(state, "agent.lock")
	lockBefore, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := zedhubdProcessRun(t, binary, "--reset-identity", "--config", cfg)
	identityResetCheckRedacted(t, stdout, stderr, cfg, state)
	if code != 0 || strings.TrimSpace(stdout) == "" || stderr != "" {
		t.Fatalf("reset exit/stdout/stderr contract violated: code=%d stdoutBytes=%d stderrBytes=%d", code, len(stdout), len(stderr))
	}
	for _, name := range []string{
		identity.FileName,
		identity.PendingFileName,
		"install.state",
		"install-state.hmac.key",
		"machine.key",
		"node.key",
		"disco.key",
		".zedhub-key-aa.tmp",
		".identity-bb.tmp",
		".install-state-cc.tmp",
		identityreset.MarkerFileName,
	} {
		if _, err := os.Lstat(filepath.Join(state, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s remained after reset or inspection failed: %v", name, err)
		}
	}
	lockAfter, err := os.Lstat(lockPath)
	if err != nil {
		t.Fatal("reset removed agent.lock (ADR-111)")
	}
	st, ok := lockAfter.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(lockBefore, lockAfter) || !lockAfter.Mode().IsRegular() || lockAfter.Mode().Perm() != 0o600 || lockAfter.Size() != 0 || st.Uid != 0 {
		t.Fatal("reset altered or replaced agent.lock (ADR-111)")
	}
}

// AB-20/AB-21/ADR-162: an unprivileged run fails closed and changes nothing.
func TestAB20_IdentityResetUnprivilegedChangesNothing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity reset abuse test requires root to create fixture and drop privileges (AB-20)")
	}
	binary := identityResetBinary(t)
	cfg, state, _ := zedhubdProcessFixture(t)
	identityResetSeedState(t, state)
	before := zedhubdProcessState(t, state)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--reset-identity", "--config", cfg) // #nosec G204 -- executes only the test-built binary without a shell.
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	outBuf, errBuf := &zedhubdProcessOutput{}, &zedhubdProcessOutput{}
	cmd.Stdout, cmd.Stderr = outBuf, errBuf
	err := cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil || (err != nil && !errors.As(err, &exit)) {
		t.Fatalf("unprivileged reset did not complete normally: %v (output withheld)", err)
	}
	if outBuf.total > 64<<10 || errBuf.total > 64<<10 {
		t.Fatal("unprivileged reset output exceeded test capture bound")
	}
	stdout, stderr := outBuf.buf.String(), errBuf.buf.String()
	zedhubdProcessCheckFailure(t, stdout, stderr, cmd.ProcessState.ExitCode(), 1)
	identityResetCheckRedacted(t, stdout, stderr, cfg, state)
	if !reflect.DeepEqual(before, zedhubdProcessState(t, state)) {
		t.Fatal("unprivileged reset mutated state directory (AB-20)")
	}
}
