package daemon

import (
	"context"
	"errors"
	"sync"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

var ErrHandlerBinding = errors.New("agent daemon: lifecycle handler unavailable")

// ForwardingHandler breaks the socket/supervisor construction cycle (ADR-109).
// Create it before the socket, pass it as SupervisorConfig.Handler, then Bind
// before Run. The zero value rejects requests until bound; binding is one-shot.
type ForwardingHandler struct {
	mu         sync.RWMutex
	supervisor *Supervisor
	handler    *lifecycle.Handler
}

var _ localapi.Handler = (*ForwardingHandler)(nil)

// Bind preserves the supplied managed-runtime diagnostic providers, but forces
// mutations through the supervisor's admission and cancellation path (ADR-109).
// Credentials are never queued or stored by this forwarding layer (AB-21).
func (h *ForwardingHandler) Bind(s *Supervisor, deps lifecycle.Dependencies) error {
	if h == nil || s == nil {
		return ErrHandlerBinding
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if s.used || h.handler != nil || s.cfg.Handler != h {
		return ErrHandlerBinding
	}
	deps.Runtime = s
	handler, err := lifecycle.New(deps)
	if err != nil {
		return ErrHandlerBinding
	}
	h.handler, h.supervisor = handler, s
	return nil
}

func (h *ForwardingHandler) boundTo(s *Supervisor) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handler != nil && h.supervisor == s
}

func (h *ForwardingHandler) Handle(ctx context.Context, req localapi.Request) (localapi.Response, error) {
	// Also erase the decoded credential payload on the unbound/error path,
	// before lifecycle has an opportunity to own that cleanup (AB-21).
	if req.Method == "up" {
		defer clear(req.Payload)
	}
	var handler *lifecycle.Handler
	if h != nil {
		h.mu.RLock()
		handler = h.handler
		h.mu.RUnlock()
	}
	if handler == nil {
		return localapi.Response{Version: localapi.ProtocolVersion, Error: &localapi.RPCError{Code: "INTERNAL", Message: "local lifecycle unavailable"}}, nil
	}
	return handler.Handle(ctx, req)
}
