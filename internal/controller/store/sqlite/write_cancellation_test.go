package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestAB21_WriteRejectsCanceledContextBeforeDatabaseAccess(t *testing.T) {
	s, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	// P1-01/AB-21: cancellation must win over a closed pool during shutdown,
	// whichever ready select branch wins; repeat without timing dependencies.
	for attempt := range 64 {
		err := s.withWriteTx(ctx, "canceled write", func(_ *sql.Tx) error {
			t.Fatal("canceled write entered transaction callback")
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("attempt %d: write = %v, want context.Canceled", attempt, err)
		}
		if len(s.writeGate) != 0 {
			t.Fatal("canceled write retained the writer gate")
		}
	}
}

func TestAB21_WriteRejectsCancellationDuringGateAcquisition(t *testing.T) {
	s, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for attempt := range 64 {
		ctx, cancel := context.WithCancel(t.Context())
		// P1-01/AB-21: cancel while select evaluates Done, after an entry
		// check could pass but before it can acquire the available gate.
		gateCtx := cancelOnGateWaitContext{Context: ctx, cancel: cancel}
		err := s.withWriteTx(gateCtx, "canceled gate acquisition", func(_ *sql.Tx) error {
			t.Fatal("canceled write entered transaction callback")
			return nil
		})
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("attempt %d: write = %v, want context.Canceled", attempt, err)
		}
		if len(s.writeGate) != 0 {
			t.Fatal("canceled acquisition retained the writer gate")
		}
	}
}

type cancelOnGateWaitContext struct {
	context.Context
	cancel context.CancelFunc
}

func (c cancelOnGateWaitContext) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}
