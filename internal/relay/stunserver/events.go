package stunserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
)

// EventLogger emits fixed lifecycle events only, matching internal/controller/serve
// (ADR-125, AB-09, AB-21). It never accepts client addresses, transaction IDs,
// configuration paths, or raw error text.
type EventLogger struct {
	logger *slog.Logger
}

type eventDestination struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *eventDestination) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// NewEventLogger writes UTC slog text lines to w. A nil writer discards output.
func NewEventLogger(w io.Writer) *EventLogger {
	if w == nil {
		w = io.Discard
	}
	dest := &eventDestination{w: w}
	handler := slog.NewTextHandler(dest, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, attr slog.Attr) slog.Attr {
			if len(groups) == 0 && attr.Key == slog.TimeKey {
				return slog.Time(slog.TimeKey, attr.Value.Time().UTC())
			}
			return attr
		},
	})
	return &EventLogger{logger: slog.New(handler).With("component", "zedhub-relay")}
}

// Start records the relay startup outcome without paths or raw errors (AB-21).
func (e *EventLogger) Start(reason string, failed bool) {
	e.emit("start", sanitizeReason(reason), failed)
}

// Listen records listener bind outcome without listener addresses (AB-21).
func (e *EventLogger) Listen(reason string, failed bool) {
	e.emit("listen", sanitizeReason(reason), failed)
}

// Shutdown records relay shutdown outcome (AB-21).
func (e *EventLogger) Shutdown(err error) {
	e.emit("shutdown", errorClass(err), err != nil)
}

// ClockSkew records a transition to >30 s clock difference between controller
// and relay without logging any timestamp or difference value (ADR-166, AB-21).
func (e *EventLogger) ClockSkew() {
	e.emit("clock_skew", "clock_skew", true)
}

// FeedState records a change in the outcome of relay state feed fetches. A
// relay whose feed stays failed refuses new admissions, so operators must see it.
func (e *EventLogger) FeedState(category string) {
	e.emit("feed", sanitizeReason(category), category != "none")
}

// RelayListen records TCP/TLS forwarding listener bind outcome without
// addresses or raw error text (P2-05 section 20.1, AB-09, AB-21).
func (e *EventLogger) RelayListen(reason string, failed bool) {
	sanitized, outFailed := sanitizeEvent(reason, failed, isRelayListenReason)
	e.emit("relay_listen", sanitized, outFailed)
}

// TLSReload records a SIGHUP certificate reload outcome without paths or raw
// error text (P2-05 sections 13.1 and 20.1, ADR-177, AB-21).
func (e *EventLogger) TLSReload(reason string, failed bool) {
	sanitized, outFailed := sanitizeEvent(reason, failed, isTLSReloadReason)
	e.emit("tls_reload", sanitized, outFailed)
}

// RelayState records a change in relay verifier state freshness without
// timestamps, identifiers, or raw errors (P2-05 sections 13.6 and 20.1, AB-21).
func (e *EventLogger) RelayState(reason string, failed bool) {
	sanitized, outFailed := sanitizeEvent(reason, failed, isRelayStateReason)
	e.emit("relay_state", sanitized, outFailed)
}

func (e *EventLogger) emit(event, reason string, failed bool) {
	if e == nil {
		return
	}
	level, outcome := slog.LevelInfo, "success"
	if failed {
		level, outcome = slog.LevelError, "failure"
	}
	e.logger.Log(context.Background(), level, "relay event", "event", event, "outcome", outcome, "reason", reason)
}

func sanitizeEvent(reason string, failed bool, allow func(string) bool) (string, bool) {
	if !allow(reason) {
		return "failure", true
	}
	if reason == "none" && failed {
		return "failure", true
	}
	return reason, failed
}

func isRelayListenReason(reason string) bool {
	switch reason {
	case "none", "config", "unsupported", "listen", "tls", "custody", "cert", "key", "failure":
		return true
	default:
		return false
	}
}

func isTLSReloadReason(reason string) bool {
	switch reason {
	case "none", "custody", "read", "pem", "cert", "key", "mismatch", "expired", "tls", "unsupported", "failure":
		return true
	default:
		return false
	}
}

func isRelayStateReason(reason string) bool {
	switch reason {
	case "none", "state_stale", "state", "feed", "unauthenticated", "clock_skew",
		"tls", "oversized", "challenge", "canceled", "deadline", "failure":
		return true
	default:
		return false
	}
}

func sanitizeReason(reason string) string {
	switch reason {
	case "none", "config", "unsupported", "listen", "identity", "feed", "clock_skew",
		"tls", "oversized", "unauthenticated", "challenge", "state", "canceled", "deadline", "failure":
		return reason
	default:
		return "failure"
	}
}

func errorClass(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	default:
		return "failure"
	}
}
