package enrollflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type observedEnrollmentContext struct {
	context.Context
	checked chan struct{}
	once    sync.Once
}

func (c *observedEnrollmentContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestAB01_AB21_QueuedEnrollmentCancellation(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	firstDone, queuedDone := make(chan error, 1), make(chan error, 1)
	store := &abandonStore{}
	p, err := New(Config{
		ControllerURL: testControllerURL, ControllerID: testControllerID,
		RootCAs: x509.NewCertPool(), Identity: newTestIdentity(t),
		IdentityStore: store, ProtectedRecord: &fakeProtectedRecord{},
		Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			close(entered)
			<-release
			return nil, errors.New("synthetic enrollment failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	firstKey := generateTestKeyBytes(t)
	go func() { firstDone <- p.PrepareUp(t.Context(), "", testNetworkID, firstKey) }()
	<-entered
	queuedKey := generateTestKeyBytes(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	observed := &observedEnrollmentContext{Context: ctx, checked: make(chan struct{})}
	queuedJoined := false
	defer func() {
		close(release)
		if err := <-firstDone; err != nil {
			t.Logf("first enrollment finished with %v", err)
		}
		if !queuedJoined {
			if err := <-queuedDone; err != nil {
				t.Logf("queued enrollment finished with %v", err)
			}
		}
	}()
	go func() { queuedDone <- p.PrepareUp(observed, "", testNetworkID, queuedKey) }()
	// ADR-098/AB-21: cancel after the entry check, while the active
	// enrollment still owns serialization and the queued call holds a secret.
	<-observed.checked
	cancel()
	select {
	case err := <-queuedDone:
		queuedJoined = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("queued enrollment = %v, want context.Canceled", err)
		}
		if !bytes.Equal(queuedKey, make([]byte, len(queuedKey))) {
			t.Fatal("canceled enrollment retained credential")
		}
		if err := p.AbandonPending(t.Context()); !errors.Is(err, ErrEnrollmentBusy) {
			t.Fatal("canceled waiter released the active enrollment's ownership")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued enrollment ignored cancellation while owner remained active")
	}
}
