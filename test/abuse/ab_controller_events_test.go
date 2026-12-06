package abuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-21: hostile dependency strings and synthetic credentials must never become
// operational log fields, even when callers supply an unknown event category.
func TestAB21_ControllerEventsCanary(t *testing.T) {
	var out bytes.Buffer
	e := serve.NewEventLogger(&out)
	canary := "synthetic-controller-canary\nlevel=INFO event=forged"
	err := errors.New(canary)
	e.Start(err)
	e.Listen(err)
	e.Rejection(canary, canary)
	for _, phase := range []string{"auth", "challenge"} {
		for _, reason := range []string{"rate", "capacity", "identity", "proof"} {
			e.Rejection(phase, reason)
		}
	}
	e.StreamOpen()
	e.StreamClose(fmt.Errorf("%s: %w", canary, context.Canceled))
	e.Publish(status.Error(codes.Unavailable, canary))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 14 {
		t.Fatalf("event count = %d, want 14", len(lines))
	}
	for _, line := range lines {
		if len(line) > 400 || strings.Contains(line, "canary") || strings.Contains(line, "forged") {
			t.Fatal("unsafe or unbounded controller event")
		}
		for _, field := range []string{"time=", "level=", "component=zedhub-controller", "event=", "outcome=", "reason="} {
			if !strings.Contains(line, field) {
				t.Fatalf("missing fixed field %s", field)
			}
		}
	}
	for _, want := range []string{"event=start", "event=listen", "event=unknown", "reason=unknown", "event=auth_rejected", "event=challenge_rejected", "reason=rate", "reason=capacity", "reason=identity", "reason=proof", "event=stream_open", "event=stream_close outcome=success reason=canceled", "event=netmap_publish outcome=failure reason=unavailable"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing sanitized event %s", want)
		}
	}
}

func TestAB21_ControllerEventsConcurrentAndDisabled(t *testing.T) {
	var out bytes.Buffer
	e := serve.NewEventLogger(&out)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				e.Publish(nil)
			}
		})
	}
	wg.Wait()
	if strings.Count(out.String(), "\n") != 160 {
		t.Fatal("concurrent event lines lost or interleaved")
	}
	var disabled *serve.EventLogger
	disabled.Publish(nil)
	serve.NewEventLogger(nil).Start(nil)
}

type controllerEventChallenge struct{ err error }

func (h controllerEventChallenge) IssueChallenge(context.Context, transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	return nil, h.err
}
func (h controllerEventChallenge) VerifyAndConsumeProof(context.Context, transport.VerifyProofInput, transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	return nil, h.err
}
func (h controllerEventChallenge) VerifyAndEnroll(context.Context, transport.VerifyEnrollInput, transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	return nil, h.err
}

func TestAB21_ControllerEventsChallengePreservesFailure(t *testing.T) {
	var out bytes.Buffer
	e := serve.NewEventLogger(&out)
	err := status.Error(codes.Unauthenticated, "synthetic-proof-secret")
	h := e.ObserveChallenge(controllerEventChallenge{err: err})
	if _, got := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{}); got != err {
		t.Fatal("challenge observer changed failure")
	}
	if _, got := h.VerifyAndConsumeProof(t.Context(), transport.VerifyProofInput{}, nil); got != err {
		t.Fatal("proof observer changed failure")
	}
	if _, got := h.VerifyAndEnroll(t.Context(), transport.VerifyEnrollInput{}, nil); got != err {
		t.Fatal("enrollment observer changed failure")
	}
	if strings.Contains(out.String(), "synthetic") || strings.Count(out.String(), "reason=unauthenticated") != 3 {
		t.Fatal("observer leaked error or invented proof/identity subclass")
	}
	if e.ObserveChallenge(nil) != nil {
		t.Fatal("nil challenge handler must remain fail closed")
	}
}
