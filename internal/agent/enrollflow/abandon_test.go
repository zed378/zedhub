package enrollflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type abandonStore struct {
	fakeIdentityStore
	abandonErr error
}

func (s *abandonStore) AbandonPending(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.abandonErr != nil {
		return s.abandonErr
	}
	s.pending = nil
	return nil
}

func TestAB01_AB21_AbandonPendingFreshOperation(t *testing.T) {
	ctx := context.Background()
	store := &abandonStore{}
	var operations [][]byte
	p, err := New(Config{ControllerURL: testControllerURL, ControllerID: testControllerID, RootCAs: x509.NewCertPool(), Identity: newTestIdentity(t), IdentityStore: store, ProtectedRecord: &fakeProtectedRecord{}, Enroll: func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		operations = append(operations, append([]byte(nil), cfg.ClientOpID...))
		return nil, errors.New("synthetic-secret-canary")
	}})
	if err != nil {
		t.Fatal(err)
	}
	key := generateTestKeyBytes(t)
	if err := p.PrepareUp(ctx, "", testNetworkID, key); !errors.Is(err, ErrEnrollment) {
		t.Fatal(err)
	}
	if !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("credential retained")
	}
	if err := p.AbandonPending(ctx); err != nil {
		t.Fatal(err)
	}
	if store.pending != nil {
		t.Fatal("pending retained")
	}
	if err := p.PrepareUp(ctx, "", testNetworkID, nil); !errors.Is(err, ErrInvalidCredential) {
		t.Fatal("new key not required")
	}
	if err := p.PrepareUp(ctx, "", testNetworkID, generateTestKeyBytes(t)); !errors.Is(err, ErrEnrollment) {
		t.Fatal(err)
	}
	if len(operations) != 2 || bytes.Equal(operations[0], operations[1]) {
		t.Fatal("abandoned operation replayed")
	}
	store.record = &identity.Record{ControllerID: testControllerID}
	if err := p.AbandonPending(ctx); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatal("enrolled identity abandoned")
	}
	if store.pending == nil {
		t.Fatal("enrolled refusal removed pending")
	}
	store.record = nil
	store.abandonErr = errors.New("synthetic-secret-canary")
	if err := p.AbandonPending(ctx); err == nil || strings.Contains(err.Error(), "synthetic-secret-canary") {
		t.Fatal("unsafe error")
	}
}

func TestAB01_AbandonPendingRefusesRunningEnrollment(t *testing.T) {
	store := &abandonStore{}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	p, err := New(Config{ControllerURL: testControllerURL, ControllerID: testControllerID, RootCAs: x509.NewCertPool(), Identity: newTestIdentity(t), IdentityStore: store, ProtectedRecord: &fakeProtectedRecord{}, Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		close(entered)
		<-release
		return nil, errors.New("failed")
	}})
	if err != nil {
		t.Fatal(err)
	}
	key := generateTestKeyBytes(t)
	go func() { done <- p.PrepareUp(context.Background(), "", testNetworkID, key) }()
	<-entered
	err = p.AbandonPending(context.Background())
	close(release)
	if prepareErr := <-done; prepareErr != nil && err == nil {
		t.Logf("PrepareUp finished with %v", prepareErr)
	}
	if err == nil {
		t.Fatal("running enrollment abandoned")
	}
	if store.pending == nil {
		t.Fatal("running pending removed")
	}
}
