//go:build linux || darwin

package bootstrap

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/identityreset"
)

// ADR-162: an interrupted reset must refuse startup before any key is created.
func TestAB10_ComposeRefusesPendingResetAndCreatesNoKeys(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("state storage requires root (ADR-038)")
	}
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, identityreset.MarkerFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := compose(context.Background(), &config.Config{StateDir: state}, Options{Stderr: io.Discard})
	if !errors.Is(err, ErrResetIncomplete) || errors.Is(err, ErrStartup) {
		t.Fatalf("compose error = %v, want ErrResetIncomplete only", err)
	}
	assertAbsent(t, state, "machine.key", "node.key", "disco.key")
	entries, err := os.ReadDir(state)
	if err != nil || len(entries) != 1 || entries[0].Name() != identityreset.MarkerFileName {
		t.Fatalf("compose altered marker-bearing state dir: entries=%v err=%v", entries, err)
	}
}

// ADR-162: when compose itself hits the real marker file, run preserves
// ErrResetIncomplete and releases the lock after agentProcess.Close.
func TestAB10_RunWithRealComposePreservesErrResetIncompleteAndReleasesLock(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("state storage requires root (ADR-038)")
	}
	state := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, identityreset.MarkerFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var events []string
	d := dependencies{
		load:    func(string) (*config.Config, error) { return &config.Config{StateDir: state}, nil },
		acquire: func(string) (ownership, error) { return testLock{&events}, nil },
		compose: compose,
	}
	err := run(context.Background(), Options{Stderr: io.Discard}, d)
	if !errors.Is(err, ErrResetIncomplete) || errors.Is(err, ErrStartup) {
		t.Fatalf("run error = %v, want ErrResetIncomplete only", err)
	}
	if !reflect.DeepEqual(events, []string{"release"}) {
		t.Fatalf("events = %v, want [release]", events)
	}
	assertAbsent(t, state, "machine.key", "node.key", "disco.key")
}

// ADR-111/ADR-162: after a successful reset, agent.lock is released and can be acquired again.
func TestAB10_ResetIdentitySuccessReleasesLock(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("state storage requires root (ADR-038)")
	}
	cfgPath, state := resetConfigFixture(t)
	seedIdentityState(t, state)
	if err := ResetIdentity(context.Background(), cfgPath); err != nil {
		t.Fatalf("ResetIdentity error = %v", err)
	}
	assertAbsent(t, state, identity.FileName, identity.PendingFileName, "install.state", "install-state.hmac.key", "machine.key", "node.key", "disco.key", identityreset.MarkerFileName)
	lock, err := agentlock.Acquire(state)
	if err != nil {
		t.Fatalf("reacquiring agent.lock after reset failed: %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
}
