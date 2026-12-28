//go:build linux

package bootstrap

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

func newTestRekey(t *testing.T) (*rekey, [32]byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	current, err := keys.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := &rekey{stateDir: dir, current: current, events: NewEventLogger(io.Discard)}
	next, err := r.Stage()
	if err != nil {
		t.Fatal(err)
	}
	return r, next.PublicKeys().Node
}

// The new netmap can restart the agent before the answer to the request arrives.
func TestReauth_KeyInUseBeforeTheAnswerIsASuccess(t *testing.T) {
	r, next := newTestRekey(t)
	req := localapi.ReauthRequest{RotateOnly: true}
	if r.Reauth(t.Context(), req) == nil {
		t.Fatal("a failed request without an accepted key succeeded")
	}
	if err := r.adopt(next); err != nil {
		t.Fatal(err)
	}
	if err := r.Reauth(t.Context(), req); err != nil {
		t.Fatalf("accepted key reported as %v", err)
	}
}

func TestAgent_KeyRotationCrashRecovery(t *testing.T) {
	r, next := newTestRekey(t)
	// A crash before the answer keeps the old pair and offers the same new one.
	loaded, err := keys.LoadOrCreate(r.stateDir)
	if err != nil || loaded.PublicKeys() != r.current.PublicKeys() {
		t.Fatalf("staging changed the keys in use: %v", err)
	}
	again, err := loaded.StageNext(r.stateDir)
	if err != nil || again.PublicKeys().Node != next {
		t.Fatalf("a retry offers another key: %v", err)
	}
	// The answer got lost; the netmap names the staged key.
	err = r.run(t.Context(), func(ctx context.Context) error {
		r.observed(next)
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Error("the process did not stop for its new keys")
		}
		return nil
	})
	if err != nil || !r.RestartWanted() {
		t.Fatalf("restart=%v err=%v", r.RestartWanted(), err)
	}
	loaded, err = keys.LoadOrCreate(r.stateDir)
	if err != nil || loaded.PublicKeys().Node != next || loaded.PublicKeys().Machine != r.current.PublicKeys().Machine {
		t.Fatalf("new pair not in use after the restart: %v", err)
	}
}

func TestAB13_UnknownNodeKeyChangesNothing(t *testing.T) {
	r, next := newTestRekey(t)
	next[0] ^= 0xff
	err := r.run(t.Context(), func(ctx context.Context) error {
		r.observed(next)
		r.workers.Wait()
		return ctx.Err()
	})
	if err != nil || r.RestartWanted() {
		t.Fatalf("a foreign key restarted the agent: %v", err)
	}
	loaded, err := keys.LoadOrCreate(r.stateDir)
	if err != nil || loaded.PublicKeys() != r.current.PublicKeys() {
		t.Fatal("a foreign key changed the identity")
	}
}

func TestAB20_KeyRotationStagingPermissions(t *testing.T) {
	r, _ := newTestRekey(t)
	entries, err := os.ReadDir(r.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is open to other users: %v", e.Name(), info.Mode())
		}
	}
	dir, err := os.Stat(r.stateDir)
	if err != nil || dir.Mode().Perm() != 0o700 {
		t.Fatal("state directory is open to other users")
	}
}
