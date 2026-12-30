//go:build linux || windows || darwin

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"

	"github.com/zed378/zedhub/internal/agent/agentmetrics"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/dns"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/install"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/portmap"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// EventLogger emits bounded categories, never dependency error text, identifiers
// or protocol data (P1-10, AB-21). It starts no worker and owns no destination.
type EventLogger struct {
	mu      sync.Mutex
	writer  io.Writer
	logger  *slog.Logger
	gateMu  sync.Mutex
	gate    string
	metrics *agentmetrics.Metrics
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
	meter, err := agentmetrics.New()
	if err != nil {
		panic("invalid agent metrics catalog")
	}
	e := &EventLogger{writer: w, metrics: meter}
	e.logger = slog.New(slog.NewTextHandler(e, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			// ADR-125: host timezone never changes event timestamp semantics.
			if attr.Key == slog.TimeKey && attr.Value.Kind() == slog.KindTime {
				attr.Value = slog.TimeValue(attr.Value.Time().UTC())
			}
			return attr
		},
	})).With("component", "zedhubd")
	return e
}

// Write serializes attempt and structured event lines on the same sink (AB-21).
func (e *EventLogger) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// slog writes each line with one call.
	e.metrics.Event(bytes.Contains(p, []byte(" outcome=failure ")))
	return e.writer.Write(p)
}

func (e *EventLogger) emit(event string, err error, attrs ...any) {
	e.emitDetail(event, err, eventErrorDetail(err), attrs...)
}

func (e *EventLogger) emitDetail(event string, err error, detail string, attrs ...any) {
	if e == nil {
		return
	}
	level, outcome := slog.LevelInfo, "success"
	if err != nil {
		level, outcome = slog.LevelError, "failure"
	}
	attrs = append(attrs, "event", event, "outcome", outcome, "reason", eventErrorClass(err))
	if err != nil || event == "apply" {
		attrs = append(attrs, "detail", detail)
	}
	e.logger.Log(context.Background(), level, "agent event", attrs...)
}

// Startup reports completed process phases using fixed names only (P1-10/AB-21).
func (e *EventLogger) Startup(phase string, err error) {
	switch phase {
	case "config", "ownership", "identity", "dataplane", "recovery", "composition", "supervisor", "rekey", "shutdown":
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
	case control.StateDisconnected, control.StateDialing, control.StateAuthenticating, control.StateConnected, control.StateBackoff, control.StateTLSError, control.StateDialFailed, control.StateStopped:
	default:
		state = "unknown"
	}
	e.emit("control_state", nil, "state", string(state))
}

// ControlAttempt replaces free-form attempt diagnostics with fixed fields (AB-21).
func (e *EventLogger) ControlAttempt(err error) {
	if e == nil || err == nil {
		return
	}
	category := control.AttemptCategory(err)
	if errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		category = "sequence_divergence"
	}
	e.logger.Error("agent event", "event", "control_attempt", "outcome", "failure", "reason", category, "detail", category)
}

// attemptLogger shares the structured event sink and never formats errors (AB-21).
func attemptLogger(w io.Writer) func(error) {
	if w == nil {
		return nil
	}
	return NewEventLogger(w).ControlAttempt
}

// RuntimeExit names why the overlay supervision loop stopped on its own, so a
// lab can tell a lost control session from a lease failure (AB-21). Only fixed
// categories are written, never error text.
func (e *EventLogger) RuntimeExit(err error) {
	if e == nil || err == nil {
		return
	}
	detail := "other"
	switch {
	case errors.Is(err, agentruntime.ErrControlSessionStopped):
		detail = "control_session_stopped"
	case errors.Is(err, agentruntime.ErrLeaseCheck):
		detail = "lease_check"
	case errors.Is(err, agentruntime.ErrShutdown):
		detail = "shutdown_failed"
	}
	e.logger.Error("agent event", "event", "runtime_exit", "outcome", "failure", "reason", "runtime", "detail", detail)
}

// Apply reports an apply outcome without dumping a candidate or error (AB-21).
func (e *EventLogger) Apply(err error) { e.emit("apply", err) }

// Disco reports fixed categories of probes, hints, key registration, relays and
// candidates (P2-02, P2-03 and P2-06 section 20, AB-09, AB-21). Anything outside
// the lists becomes "other".
func (e *EventLogger) Disco(event, reason string, failed bool) {
	e.disco(event, reason, failed)
}

// PortMapping reports the state of the router mapping (P2-08 section 20, AB-21).
func (e *EventLogger) PortMapping(p portmap.Protocol, r portmap.Reason) {
	failed := r != portmap.ReasonActive && r != portmap.ReasonRemoved && r != portmap.ReasonNotOffered
	e.disco("port_mapping", string(r), failed, "protocol", p.String())
}

// DNS reports the state of internal DNS without names or addresses (ADR-209, AB-21).
func (e *EventLogger) DNS(reason string, failed bool) { e.disco("dns", reason, failed) }

// Subnets reports the state of subnet routes without prefixes (ADR-214, AB-21).
func (e *EventLogger) Subnets(reason string, failed bool) { e.disco("subnet_routes", reason, failed) }

// Exits records what happens to the exit of this host. It never names the exit
// (AB-21).
func (e *EventLogger) Exits(reason string, failed bool) { e.disco("exit", reason, failed) }

func (e *EventLogger) disco(event, reason string, failed bool, attrs ...any) {
	if e == nil {
		return
	}
	var allowed []string
	switch event {
	case "disco_probe":
		allowed = []string{"none", "malformed", "rate_limited", "unknown_peer", "auth_failed", "replay", "mismatch", "queue_full"}
	case "disco_hint":
		allowed = []string{"accepted", "cooldown", "unknown_peer"}
	case "disco_key":
		allowed = []string{"registered", "refused"}
	case "home_relay":
		allowed = []string{"selected", "changed", "lost", "refused", "published"}
	case "relay_path":
		allowed = []string{"up", "down"}
	case "path_select":
		allowed = []string{"upgraded", "switched", "fallback", "direct_rejected"}
	case "candidate_publish":
		allowed = []string{"accepted", "rejected", "rate_limited", "unavailable"}
	case "prober":
		allowed = []string{"confirmed", "dormant", "stale_evicted", "candidate_refused", "probe_rate_limited", "hint_requested"}
	case "port_mapping":
		allowed = []string{"active", "not_offered", "refused", "unusable", "lost", "removed"}
	case "dns":
		allowed = []string{"active", "disabled", "unavailable", "host_failed", "listen_failed", "modified_externally", "restore_failed", dns.ReasonUpstreamFailed, dns.ReasonUpstreamLoop, dns.ReasonMalformed, dns.ReasonRateLimited}
	case "subnet_routes":
		allowed = []string{offerAccepted, offerRefused, offerUnsupported, "refresh_failed", "conflict", "forwarding_off"}
	case "exit":
		allowed = []string{offerAccepted, offerRefused, offerUnsupported, "selected", "cleared", "revoked", "choice_unreadable", "routing_failed", "save_failed", "install_failed", "clear_failed", "refresh_failed", "forwarding_off"}
	case "network":
		allowed = []string{"changed", "monitor_degraded"}
	default:
		return
	}
	if !slices.Contains(allowed, reason) {
		reason = "other"
	}
	level, outcome := slog.LevelInfo, "success"
	if failed {
		level, outcome = slog.LevelWarn, "failure"
	}
	attrs = append([]any{"event", event, "outcome", outcome, "reason", reason}, attrs...)
	e.logger.Log(context.Background(), level, "agent event", attrs...)
}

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
		for _, cause := range []struct {
			err  error
			name string
		}{
			{control.ErrCauseStreamClosed, "cause_stream_closed"},
			{control.ErrCauseReconnect, "cause_reconnect"},
			{control.ErrCauseApplyFailed, "cause_apply_failed"},
			{control.ErrCauseShutdown, "cause_shutdown"},
			{control.ErrCauseViewRevoked, "cause_view_revoked"},
			{control.ErrCauseInstallerTeardown, "cause_installer_teardown"},
			{control.ErrCauseRequestCanceled, "cause_request_canceled"},
		} {
			if errors.Is(err, cause.err) {
				return cause.name
			}
		}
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
		// First: a refused version also joins the error of the close command.
		{filter.ErrUnsupportedNFTVersion, "nft_version"},
		{filter.ErrTransactionUnknownOutcome, "nft_outcome_unknown"},
		{filter.ErrTransactionFailed, "nft_command_failed"},
		{filter.ErrReadbackMismatch, "nft_readback"},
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
	observedErr := err
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		// P1-10/AB-21: only the allowlisted cause category reaches the sink;
		// callers retain the original apply error and cancellation semantics.
		observedErr = errors.Join(err, context.Canceled, context.Cause(ctx))
	}
	a.events.emitDetail("apply", err, eventErrorDetail(observedErr))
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
