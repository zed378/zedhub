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
	ctx, cancel := context.WithCancel(t.Context())
	firstJoined, queuedStarted, queuedJoined := false, false, false
	// ADR-098/AB-21: even a setup regression must release the owner and bound
	// worker joins, so the cancellation test reports instead of hanging.
	defer func() {
		cancel()
		close(release)
		if !firstJoined {
			select {
			case err := <-firstDone:
				t.Logf("first enrollment finished with %v", err)
			case <-time.After(5 * time.Second):
				t.Error("first enrollment worker did not stop after release")
			}
		}
		if queuedStarted && !queuedJoined {
			select {
			case err := <-queuedDone:
				t.Logf("queued enrollment finished with %v", err)
			case <-time.After(5 * time.Second):
				t.Error("queued enrollment worker did not stop after cancellation")
			}
		}
	}()
	go func() { firstDone <- p.PrepareUp(ctx, "", testNetworkID, firstKey) }()
	select {
	case <-entered:
	case err := <-firstDone:
		firstJoined = true
		t.Fatalf("first enrollment returned before entering exchange: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first enrollment did not enter exchange")
	}
	queuedKey := generateTestKeyBytes(t)
	observed := &observedEnrollmentContext{Context: ctx, checked: make(chan struct{})}
	queuedStarted = true
	go func() { queuedDone <- p.PrepareUp(observed, "", testNetworkID, queuedKey) }()
	// ADR-098/AB-21: cancel after the entry check, while the active
	// enrollment still owns serialization and the queued call holds a secret.
	select {
	case <-observed.checked:
	case err := <-queuedDone:
		queuedJoined = true
		t.Fatalf("queued enrollment returned before checking context: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("queued enrollment did not check context")
	}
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
