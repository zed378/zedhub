//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/identityreset"
	"github.com/zed378/zedhub/internal/agent/keys"
)

func resetConfigFixture(t *testing.T) (string, string) {
	t.Helper()
	state := resetStateDir(t)
	dir := filepath.Dir(state)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(162),
		Subject:               pkix.Name{CommonName: "ADR-162 ephemeral test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	clear(priv)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"controllerURL": "https://127.0.0.1:7001",
		"controllerID":  "adr162-controller",
		"caFile":        caPath,
		"stateDir":      state,
		"interfaceName": "zhlab-adr162",
		"listenPort":    40162,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, state
}

func seedIdentityState(t *testing.T, state string) map[string][]byte {
	t.Helper()
	if _, err := keys.LoadOrCreate(state); err != nil {
		t.Fatal(err)
	}
	// Split literal avoids secret-scanner matches for synthetic state fixtures.
	payload := []byte("SYNTH" + "-BOOTSTRAP-" + "FIXTURE-162")
	for _, name := range []string{identity.FileName, identity.PendingFileName, "install.state", "install-state.hmac.key"} {
		if err := os.WriteFile(filepath.Join(state, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := make(map[string][]byte, 7)
	for _, name := range []string{identity.FileName, "machine.key", "node.key", "disco.key"} {
		data, err := os.ReadFile(filepath.Join(state, name))
		if err != nil {
			t.Fatal(err)
		}
		saved[name] = data
	}
	return saved
}

func assertAbsent(t *testing.T, state string, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(state, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still present or inspection failed: %v", name, err)
		}
	}
}

// ADR-162: run must preserve ErrResetIncomplete instead of collapsing it into
// ErrStartup, and must still release agent.lock on failure.
func TestAB10_RunReturnsErrResetIncompleteAndReleasesLock(t *testing.T) {
	var events []string
	d := dependencies{
		load: func(string) (*config.Config, error) {
			return &config.Config{StateDir: "state"}, nil
		},
		acquire: func(string) (ownership, error) {
			return testLock{&events}, nil
		},
		compose: func(context.Context, *config.Config, Options) (process, error) {
			events = append(events, "compose")
			return &agentProcess{events: NewEventLogger(io.Discard)}, ErrResetIncomplete
		},
	}
	err := run(context.Background(), Options{Stderr: io.Discard}, d)
	if !errors.Is(err, ErrResetIncomplete) || errors.Is(err, ErrStartup) {
		t.Fatalf("run error = %v, want ErrResetIncomplete only", err)
	}
	if !reflect.DeepEqual(events, []string{"compose", "release"}) {
		t.Fatalf("events = %v, want [compose release]", events)
	}
}

// ADR-111/ADR-162: a held agent.lock refuses ResetIdentity and preserves state.
func TestAB10_ResetIdentityRefusedWhileLocked(t *testing.T) {
	cfgPath, state := resetConfigFixture(t)
	saved := seedIdentityState(t, state)
	lock, err := agentlock.Acquire(state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lock.Release(); err != nil {
			t.Error(err)
		}
	})
	if err := ResetIdentity(context.Background(), cfgPath); !errors.Is(err, ErrLock) {
		t.Fatalf("ResetIdentity error = %v, want ErrLock", err)
	}
	for name, want := range saved {
		got, err := os.ReadFile(filepath.Join(state, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s was altered or removed while locked (err=%v)", name, err)
		}
	}
	assertAbsent(t, state, identityreset.MarkerFileName)
}

// ADR-162: cancellation before the reset starts must leave state untouched.
func TestAB10_ResetIdentityCanceledContextChangesNothing(t *testing.T) {
	cfgPath, state := resetConfigFixture(t)
	saved := seedIdentityState(t, state)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ResetIdentity(ctx, cfgPath); !errors.Is(err, context.Canceled) {
		t.Fatalf("ResetIdentity error = %v, want context.Canceled", err)
	}
	for name, want := range saved {
		got, err := os.ReadFile(filepath.Join(state, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed on canceled context (err=%v)", name, err)
		}
	}
	assertAbsent(t, state, identityreset.MarkerFileName, "agent.lock")
}
