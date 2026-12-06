//go:build linux

package bootstrap

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// EventLogger emits bounded categories, never dependency error text, identifiers
// or protocol data (P1-10, AB-21). It starts no worker and owns no destination.
type EventLogger struct {
	mu     sync.Mutex
	writer io.Writer
	logger *slog.Logger
	gateMu sync.Mutex
	gate   string
}

// NewEventLogger shares one writer owner with attemptLogger (AB-21). Nil disables
// output; the process operator owns stderr storage and rotation (PG-29).
func NewEventLogger(w io.Writer) *EventLogger {
	if existing, ok := w.(*EventLogger); ok && existing != nil {
		return existing
	}
	if w == nil {
		w = io.Discard
	}
	e := &EventLogger{writer: w}
	e.logger = slog.New(slog.NewTextHandler(e, nil)).With("component", "zedhubd")
	return e
}

// Write serializes attempt and structured event lines on the same sink (AB-21).
func (e *EventLogger) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.writer.Write(p)
}

func (e *EventLogger) emit(event string, err error, attrs ...any) {
	if e == nil {
		return
	}
	level, outcome := slog.LevelInfo, "success"
	if err != nil {
		level, outcome = slog.LevelError, "failure"
	}
	attrs = append(attrs, "event", event, "outcome", outcome, "reason", eventErrorClass(err))
	if err != nil || event == "apply" {
		attrs = append(attrs, "detail", eventErrorDetail(err))
	}
	e.logger.Log(context.Background(), level, "agent event", attrs...)
}

// Startup reports completed process phases using fixed names only (P1-10/AB-21).
func (e *EventLogger) Startup(phase string, err error) {
	switch phase {
	case "config", "ownership", "identity", "dataplane", "recovery", "composition", "supervisor", "shutdown":
	default:
		phase = "unknown"
	}
	e.emit("startup", err, "phase", phase)
}

// Enrollment reports preparation's result, including reuse of saved identity,
// without exporting the supplied key or binding (ADR-105/108, AB-21).
func (e *EventLogger) Enrollment(err error) { e.emit("enrollment", err) }

// Control is the existing control.ClientConfig.StateObserver seam (AB-21).
func (e *EventLogger) Control(s control.ClientStatus) {
	state := s.State
	switch state {
	case control.StateDisconnected, control.StateDialing, control.StateAuthenticating, control.StateConnected, control.StateBackoff, control.StateTLSError, control.StateStopped:
	default:
		state = "unknown"
	}
	e.emit("control_state", nil, "state", string(state))
}

// Apply reports an apply outcome without dumping a candidate or error (AB-21).
func (e *EventLogger) Apply(err error) { e.emit("apply", err) }

// Gate records reported installation state transitions only. A failed isolation
// is unknown containment, never proof that the kernel gate closed (ADR-055).
func (e *EventLogger) Gate(s install.Status, reason string) {
	if e == nil {
		return
	}
	state := "closed"
	if s.GateOpen {
		state = "open"
	}
	if s.IsolationFailed {
		state = "unknown"
	}
	switch reason {
	case "startup", "recovery", "apply", "apply_failed", "integrity", "lease_expired", "lease_check_failed", "down":
	default:
		reason = "unknown"
	}
	e.gateMu.Lock()
	defer e.gateMu.Unlock()
	if e.gate == state {
		return
	}
	e.gate = state
	if s.IsolationFailed {
		e.emit("gate", install.ErrFilterIsolationFailed, "state", state, "cause", reason)
		return
	}
	e.logger.Info("agent event", "event", "gate", "state", state, "reason", reason)
}

// eventErrorDetail preserves the existing reason while classifying wrapped
// dependency causes without reading their possibly sensitive text (P1-10, AB-21).
func eventErrorDetail(err error) string {
	if err == nil {
		return "none"
	}
	if errors.Is(err, context.Canceled) {
		return "context_canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		if errors.Is(err, filter.ErrTransactionUnknownOutcome) {
			return "nft_timeout"
		}
		return "context_deadline"
	}
	for _, c := range []struct {
		err  error
		name string
	}{
		{filter.ErrTransactionUnknownOutcome, "nft_outcome_unknown"},
		{filter.ErrTransactionFailed, "nft_command_failed"},
		{filter.ErrReadbackMismatch, "nft_readback"},
		{filter.ErrUnsupportedNFTVersion, "nft_version"},
		{filter.ErrNFTVersionProbeFailed, "nft_version_probe"},
		{wg.ErrOutcomeUnknown, "wg_outcome_unknown"},
		{wg.ErrVerificationMismatch, "wg_verification"},
		{wg.ErrIsolationFailed, "wg_isolation"},
		{install.ErrFilterIsolationFailed, "isolation_failed"},
		{install.ErrFilterUnavailable, "filter_unavailable"},
	} {
		if errors.Is(err, c.err) {
			return c.name
		}
	}
	return "other"
}

func eventErrorClass(err error) string {
	if err == nil {
		return "none"
	}
	for _, c := range []struct {
		err  error
		name string
	}{
		{context.Canceled, "canceled"}, {context.DeadlineExceeded, "deadline"},
		{agentnetmap.ErrConflictingDuplicate, "conflicting_duplicate"},
		{agentnetmap.ErrPolicyRevisionConflict, "policy_integrity"},
		{agentnetmap.ErrSequenceDivergence, "sequence"},
		{agentnetmap.ErrIdentityMismatch, "identity"},
		{agentnetmap.ErrLeaseExpired, "lease_expired"}, {install.ErrLeaseExpired, "lease_expired"},
		{install.ErrFilterIsolationFailed, "isolation_failed"}, {install.ErrFilterUnavailable, "filter_unavailable"},
		{enrollflow.ErrInvalidCredential, "credential"}, {enrollflow.ErrEnrollment, "enrollment"},
		{enrollflow.ErrIdentityState, "identity_state"}, {enrollflow.ErrProtectedState, "protected_state"},
		{enrollflow.ErrNetworkMismatch, "binding"}, {enrollflow.ErrControllerMismatch, "binding"},
		{enrollflow.ErrInvalidBinding, "binding"}, {enrollflow.ErrNetworkRequired, "network_required"},
		{ErrConfig, "config"}, {ErrLock, "ownership"}, {ErrShutdown, "shutdown"}, {ErrStartup, "startup"},
	} {
		if errors.Is(err, c.err) {
			return c.name
		}
	}
	switch status.Code(err) {
	case codes.ResourceExhausted:
		return "resource_exhausted"
	case codes.Unauthenticated:
		return "unauthenticated"
	case codes.PermissionDenied:
		return "permission_denied"
	case codes.Unavailable:
		return "unavailable"
	default:
		return "failure"
	}
}

type observedApplier struct {
	agentnetmap.ViewApplier
	status func() install.Status
	events *EventLogger
}

func (a observedApplier) ApplyView(ctx context.Context, v agentnetmap.CandidateView) error {
	err := a.ViewApplier.ApplyView(ctx, v)
	a.events.Apply(err)
	reason := "apply"
	if err != nil {
		reason = "apply_failed"
	}
	a.events.Gate(a.status(), reason)
	return err
}

func (a observedApplier) OnIntegrityError(ctx context.Context, err error) {
	a.ViewApplier.OnIntegrityError(ctx, err)
	a.events.Apply(err)
	a.events.Gate(a.status(), "integrity")
}
