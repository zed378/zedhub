package serve

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type canaryChallengeHandler struct{ err error }

func (h canaryChallengeHandler) IssueChallenge(context.Context, transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	return nil, h.err
}

func (h canaryChallengeHandler) VerifyAndConsumeProof(context.Context, transport.VerifyProofInput, transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	return nil, h.err
}

func (h canaryChallengeHandler) VerifyAndEnroll(context.Context, transport.VerifyEnrollInput, transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	return nil, h.err
}

type canaryRotator struct{ canaryChallengeHandler }

func (h canaryRotator) RotateNodeKey(context.Context, *transport.AuthenticatedSession, *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
	return &controlv1.SelfNode{}, h.err
}

// The transport finds key rotation by a type assertion, which a wrapper without
// the method would silently defeat.
func TestObserveChallenge_KeepsKeyRotation(t *testing.T) {
	const canary = "synthetic-rotate-secret-canary"
	for _, handlerErr := range []error{nil, status.Error(codes.PermissionDenied, canary)} {
		var out bytes.Buffer
		h := NewEventLogger(&out).ObserveChallenge(canaryRotator{canaryChallengeHandler{err: handlerErr}})
		rotator, ok := h.(transport.KeyRotator)
		if !ok {
			t.Fatal("wrapped handler lost key rotation")
		}
		self, err := rotator.RotateNodeKey(t.Context(), nil, nil)
		if self == nil || err != handlerErr {
			t.Fatalf("RotateNodeKey = %v, %v; want the handler result", self, err)
		}
		if strings.Contains(out.String(), "canary") {
			t.Fatal("observer logged dependency data")
		}
		if want := handlerErr != nil; want != strings.Contains(out.String(), "event=auth_rejected outcome=failure reason=permission_denied") {
			t.Fatalf("events = %q", out.String())
		}
	}
	h := NewEventLogger(&bytes.Buffer{}).ObserveChallenge(canaryChallengeHandler{})
	if _, err := h.(transport.KeyRotator).RotateNodeKey(t.Context(), nil, nil); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("handler without rotation: %v", err)
	}
}

// AB-21: the production decorator must classify dependency failures without
// logging their payloads, while preserving the handler result for transport.
func TestAB21_ChallengeObserverExcludesDependencySecrets(t *testing.T) {
	const canary = "synthetic-challenge-secret-canary\nevent=forged"
	for _, handlerErr := range []error{nil, status.Error(codes.Unauthenticated, canary)} {
		var out bytes.Buffer
		h := NewEventLogger(&out).ObserveChallenge(canaryChallengeHandler{err: handlerErr})
		challenge, issueErr := h.IssueChallenge(t.Context(), transport.IssueChallengeInput{})
		session, proofErr := h.VerifyAndConsumeProof(t.Context(), transport.VerifyProofInput{}, nil)
		enrollment, enrollErr := h.VerifyAndEnroll(t.Context(), transport.VerifyEnrollInput{}, nil)
		if challenge != nil || session != nil || enrollment != nil || issueErr != handlerErr || proofErr != handlerErr || enrollErr != handlerErr {
			t.Fatal("observer changed handler results")
		}
		if strings.Contains(out.String(), "canary") || strings.Contains(out.String(), "forged") {
			t.Fatal("challenge observer logged dependency secret data")
		}
		if handlerErr == nil {
			if out.Len() != 0 {
				t.Fatal("successful handler calls emitted rejection events")
			}
			continue
		}
		if strings.Count(out.String(), "\n") != 3 ||
			strings.Count(out.String(), "event=challenge_rejected outcome=failure reason=unauthenticated") != 1 ||
			strings.Count(out.String(), "event=auth_rejected outcome=failure reason=unauthenticated") != 2 {
			t.Fatal("handler rejection events lost their bounded categories")
		}
	}
}
