//go:build linux

package enrollflow

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/state"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestLinuxRealStoresCrashRecoveryAndFloorPreservation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("real identity/state FileStore requires root on Linux")
	}

	dir := filepath.Join(t.TempDir(), "state")
	idStore, err := identity.OpenFileStore(dir)
	if err != nil {
		t.Fatalf("OpenFileStore(identity): %v", err)
	}
	stateStore, err := state.OpenFileStore(dir)
	if err != nil {
		t.Fatalf("OpenFileStore(state): %v", err)
	}
	nodeIDKeys := newTestIdentity(t)
	pub := nodeIDKeys.PublicKeys()

	enrollCalls := 0
	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        nodeIDKeys,
		IdentityStore:   idStore,
		ProtectedRecord: stateStore,
		Enroll: func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			enrollCalls++
			return &controlv1.SelfNode{
				NetworkId:     cfg.NetworkID,
				NodeId:        testNodeID,
				NodePublicKey: append([]byte(nil), pub.Node[:]...),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an interrupted Save after Initialize by wrapping IdentityStore.
	failSave := &failingSaveIdentityStore{inner: idStore, failSave: true}
	pFailSave, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        nodeIDKeys,
		IdentityStore:   failSave,
		ProtectedRecord: stateStore,
		Enroll:          p.enroll,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := pFailSave.PrepareUp(ctx, testControllerURL, testNetworkID, generateTestKeyBytes(t)); !errors.Is(err, ErrIdentityState) {
		t.Fatalf("expected save failure, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, identity.PendingFileName)); err != nil {
		t.Fatalf("pending file missing after save failure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, identity.FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("identity.json unexpectedly exists: %v", err)
	}

	// Retry completes install.state, writes identity.json, and removes pending.
	if err := p.PrepareUp(ctx, testControllerURL, testNetworkID, generateTestKeyBytes(t)); err != nil {
		t.Fatalf("retry PrepareUp: %v", err)
	}
	if enrollCalls != 2 {
		t.Fatalf("enrollCalls = %d, want 2", enrollCalls)
	}
	if _, err := os.Stat(filepath.Join(dir, identity.PendingFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending file still present after completion: %v", err)
	}

	binding := state.ExpectedBinding{
		NetworkID:        testNetworkID,
		RecipientNodeID:  testNodeID,
		MachinePublicKey: pub.Machine,
		NodePublicKey:    pub.Node,
		ControllerOrigin: "https://controller.example:443",
	}
	rec, exists, err := stateStore.Load(binding, true)
	if err != nil || !exists || rec.RevisionFloor != 0 {
		t.Fatalf("loaded state record: exists=%v rec=%+v err=%v", exists, rec, err)
	}

	// Raise the floor and confirm subsequent PrepareUp does not reset it and rejects --network mismatch.
	rec.RevisionFloor = 42
	if err := stateStore.Save(*rec); err != nil {
		t.Fatal(err)
	}
	if err := p.PrepareUp(ctx, testControllerURL, testOtherNetID, nil); !errors.Is(err, ErrNetworkMismatch) {
		t.Fatalf("expected ErrNetworkMismatch, got %v", err)
	}
	if err := p.PrepareUp(ctx, "", "", nil); err != nil {
		t.Fatalf("enrolled PrepareUp: %v", err)
	}
	if enrollCalls != 2 {
		t.Fatalf("enrollCalls changed after enrollment: %d", enrollCalls)
	}
	after, exists, err := stateStore.Load(binding, true)
	if err != nil || !exists || after.RevisionFloor != 42 {
		t.Fatalf("revision floor modified after enrollment: exists=%v rec=%+v err=%v", exists, after, err)
	}
}

type failingSaveIdentityStore struct {
	inner    *identity.FileStore
	failSave bool
}

func (f *failingSaveIdentityStore) Load(ctx context.Context, controllerID string) (*identity.Record, error) {
	return f.inner.Load(ctx, controllerID)
}

func (f *failingSaveIdentityStore) LoadPending(ctx context.Context, controllerID, networkID string) (*identity.Pending, error) {
	return f.inner.LoadPending(ctx, controllerID, networkID)
}

func (f *failingSaveIdentityStore) SavePending(ctx context.Context, p identity.Pending) error {
	return f.inner.SavePending(ctx, p)
}

func (f *failingSaveIdentityStore) Save(ctx context.Context, r identity.Record) error {
	if f.failSave {
		return errors.New("injected save failure")
	}
	return f.inner.Save(ctx, r)
}

func (f *failingSaveIdentityStore) RemovePending(ctx context.Context, p identity.Pending) error {
	return f.inner.RemovePending(ctx, p)
}
