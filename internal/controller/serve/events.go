package serve

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/console"
	"github.com/zed378/zedhub/internal/controller/relayfeed"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// EventLogger accepts only bounded categories, never request data or error text
// (AB-21). It creates no worker; the operator owns the destination (PG-29).
type EventLogger struct {
	logger      *slog.Logger
	destination io.Writer
	meter       *telemetry
}

// ADR-125/AB-21: all handlers share the same lock when writing a complete line.
type eventDestination struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *eventDestination) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// NewEventLogger serializes complete lines through slog's handler (AB-21).
// A nil destination disables output without changing controller behavior.
func NewEventLogger(w io.Writer) *EventLogger {
	if w == nil {
		w = io.Discard
	}
	destination := &eventDestination{w: w}
	handler := slog.NewTextHandler(destination, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && attr.Key == slog.TimeKey {
				return slog.Time(slog.TimeKey, attr.Value.Time().UTC())
			}
			return attr
		},
	})
	return &EventLogger{logger: slog.New(handler).With("component", "zedhub-controller"), destination: destination}
}

func (e *EventLogger) emit(event, reason string, failed bool) {
	if e == nil {
		return
	}
	level, outcome := slog.LevelInfo, "success"
	if failed {
		level, outcome = slog.LevelError, "failure"
	}
	e.logger.Log(context.Background(), level, "controller event", "event", event, "outcome", outcome, "reason", reason)
}

// Start records the startup result supplied by its process owner (AB-21).
func (e *EventLogger) Start(err error) { e.emit("start", controllerErrorClass(err), err != nil) }

// HistoryEpoch records ADR-114 durable history-epoch reservation outcome (AB-21).
func (e *EventLogger) HistoryEpoch(err error) {
	e.emit("history_epoch", controllerErrorClass(err), err != nil)
}

// Listen records binding's result without a listener address or path (AB-21).
func (e *EventLogger) Listen(err error) { e.emit("listen", controllerErrorClass(err), err != nil) }

// Console records whether the embedded web console can be used (ADR-215).
func (e *EventLogger) Console(err error) {
	reason := controllerErrorClass(err)
	switch {
	case errors.Is(err, console.ErrNotBuilt):
		reason = "not_built"
	case errors.Is(err, console.ErrInvalidBuild):
		reason = "invalid_build"
	}
	e.emit("console", reason, err != nil)
}

// Shutdown records controller server/publisher teardown outcome (AB-21).
func (e *EventLogger) Shutdown(err error) { e.emit("shutdown", controllerErrorClass(err), err != nil) }

// Rejection lets the enforcing layer report an exact known category (AB-05/21).
// It must not infer proof versus identity or rate versus capacity from messages.
func (e *EventLogger) Rejection(phase, reason string) {
	event := "unknown"
	switch phase {
	case "auth":
		event = "auth_rejected"
	case "challenge":
		event = "challenge_rejected"
	}
	switch reason {
	case "rate", "capacity", "identity", "proof":
	default:
		reason = "unknown"
	}
	e.emit(event, reason, true)
}

// StreamOpen records a Connect admitted by the transport, not a subscription
// request or a successful proof (ADR-048, AB-21).
func (e *EventLogger) StreamOpen() { e.emit("stream_open", "none", false) }

// StreamClose keeps cancellation and EOF distinct from service faults (AB-21).
func (e *EventLogger) StreamClose(err error) {
	reason := controllerErrorClass(err)
	e.emit("stream_close", reason, err != nil && reason != "canceled" && reason != "eof")
}

// Publish reports an actual enqueue/send outcome; subscription completion is
// not evidence of successful publication (ADR-030, AB-21).
func (e *EventLogger) Publish(err error) {
	e.emit("netmap_publish", controllerErrorClass(err), err != nil)
}

// Maintenance records a failed removed-node pruning pass, or the first success
// after a failure; ordinary passes are not logged (ADR-153, AB-21).
func (e *EventLogger) Maintenance(err error) {
	e.emit("maintenance", controllerErrorClass(err), err != nil)
}

// relayFeedLimitedInterval bounds log lines for calls refused by the feed's own
// limits, because those refusals are not rate limited themselves (initial value).
const relayFeedLimitedInterval = time.Minute

// relayFeedObserver logs refused and failed relay feed calls. Successful calls
// repeat every 30 s per relay and are not logged (ADR-166, AB-21).
type relayFeedObserver struct {
	events *EventLogger
	now    func() time.Time

	mu          sync.Mutex
	lastLimited time.Time
}

func (o *relayFeedObserver) ObserveFetchState(outcome relayfeed.Outcome) {
	switch outcome {
	case relayfeed.OutcomeSuccess:
	case relayfeed.OutcomeLimited:
		now := o.now()
		o.mu.Lock()
		due := o.lastLimited.IsZero() || now.Sub(o.lastLimited) >= relayFeedLimitedInterval
		if due {
			o.lastLimited = now
		}
		o.mu.Unlock()
		if due {
			o.events.emit("relay_feed", "resource_exhausted", true)
		}
	case relayfeed.OutcomeUnauthenticated:
		o.events.emit("relay_feed", "unauthenticated", true)
	case relayfeed.OutcomeUnavailable:
		o.events.emit("relay_feed", "unavailable", true)
	default:
		o.events.emit("relay_feed", "failure", true)
	}
}

func controllerErrorClass(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, transport.ErrAdmissionExhausted):
		return "resource_exhausted"
	case errors.Is(err, transport.ErrQueueOverflow):
		return "queue_overflow"
	case errors.Is(err, store.ErrBusy):
		return "busy"
	}
	// The current handler deliberately collapses distinct rejection causes into
	// these codes. Preserve that ambiguity rather than parsing text (AB-21).
	switch status.Code(err) {
	case codes.Canceled:
		return "canceled"
	case codes.DeadlineExceeded:
		return "deadline"
	case codes.ResourceExhausted:
		return "resource_exhausted"
	case codes.Unauthenticated:
		return "unauthenticated"
	case codes.PermissionDenied:
		return "permission_denied"
	case codes.InvalidArgument:
		return "invalid_argument"
	case codes.FailedPrecondition:
		return "failed_precondition"
	case codes.Unavailable:
		return "unavailable"
	case codes.Aborted:
		return "aborted"
	default:
		return "failure"
	}
}

// ObserveChallenge preserves handler behavior and records rejection codes only
// (AB-21). Keeping nil unchanged preserves transport's fail-closed configuration.
func (e *EventLogger) ObserveChallenge(h transport.ChallengeHandler) transport.ChallengeHandler {
	if h == nil {
		return nil
	}
	return observedChallenge{handler: h, events: e}
}

type observedChallenge struct {
	handler transport.ChallengeHandler
	events  *EventLogger
}

func (e *EventLogger) countChallenge(err error) {
	if e != nil {
		e.meter.challenge(err)
	}
}

func (h observedChallenge) IssueChallenge(ctx context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	result, err := h.handler.IssueChallenge(ctx, in)
	h.events.countChallenge(err)
	if err != nil {
		h.events.emit("challenge_rejected", controllerErrorClass(err), true)
	}
	return result, err
}

func (h observedChallenge) VerifyAndConsumeProof(ctx context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	result, err := h.handler.VerifyAndConsumeProof(ctx, in, admit)
	h.events.countChallenge(err)
	if err != nil {
		h.events.emit("auth_rejected", controllerErrorClass(err), true)
	}
	return result, err
}

// RotateNodeKey keeps the optional transport.KeyRotator visible through the
// wrapper (ADR-208).
func (h observedChallenge) RotateNodeKey(ctx context.Context, session *transport.AuthenticatedSession, req *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error) {
	rotator, ok := h.handler.(transport.KeyRotator)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "key rotation unavailable")
	}
	result, err := rotator.RotateNodeKey(ctx, session, req)
	h.events.countChallenge(err)
	if err != nil {
		h.events.emit("auth_rejected", controllerErrorClass(err), true)
	}
	return result, err
}

func (h observedChallenge) VerifyAndEnroll(ctx context.Context, in transport.VerifyEnrollInput, admit transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	result, err := h.handler.VerifyAndEnroll(ctx, in, admit)
	h.events.countChallenge(err)
	if err != nil {
		h.events.emit("auth_rejected", controllerErrorClass(err), true)
	}
	return result, err
}
