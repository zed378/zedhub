// Package daemon composes the existing P1 agent subsystems without weakening
// their ownership, deny-barrier, or fresh-snapshot checks (P1-10, ADR-057).
package daemon

import (
	"context"
	"errors"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

var ErrSocket = errors.New("agent daemon: local socket failed")

// Socket is implemented by localapi.Server; it owns peer credentials and the
// lifetime lock. Run does not duplicate its authorization checks (ADR-044/059).
type Socket interface {
	Listen() error
	Serve(context.Context) error
	Close() error
}

// Run starts the socket only after keys and closed restart recovery succeed,
// then owns and joins the socket and runtime workers before returning (P1-10).
// Callers supply explicit timing values while PG-34 remains open.
func Run(ctx context.Context, cfg agentruntime.Config, socket Socket) (result error) {
	if socket == nil {
		return ErrSocket
	}
	attempted := false
	joined := make(chan struct{})
	defer func() {
		select {
		case <-joined:
			if attempted && socket.Close() != nil {
				result = errors.Join(result, ErrSocket)
			}
		default:
			// ADR-098/111, AB-05: retain socket ownership when the runtime's
			// join budget expires; a child may still be using the socket.
		}
	}()
	if cfg.Control == nil {
		return agentruntime.ErrInvalidConfig
	}
	cfg.Control = socketSession{socket: socket, control: cfg.Control, attempted: &attempted, joined: joined}
	r, err := agentruntime.New(cfg)
	if err != nil {
		return agentruntime.ErrInvalidConfig
	}
	return r.Run(ctx)
}

type socketSession struct {
	socket    Socket
	control   agentruntime.ControlSession
	attempted *bool
	joined    chan struct{}
}

func (s socketSession) Run(ctx context.Context) error {
	defer close(s.joined)
	*s.attempted = true
	if err := s.socket.Listen(); err != nil {
		return ErrSocket
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	socketDone := make(chan error, 1)
	controlDone := make(chan error, 1)
	go func() { socketDone <- s.socket.Serve(ctx) }()
	go func() { controlDone <- s.control.Run(ctx) }()
	var result error
	select {
	case <-socketDone: //nolint:errcheck // Replaced by ErrSocket so its text never surfaces (AB-21).
		result = ErrSocket
		cancel()
		<-controlDone //nolint:errcheck // Only the join matters; the socket failure is the result.
	case err := <-controlDone:
		result = err
		cancel()
		<-socketDone //nolint:errcheck // Only the join matters; the control result is returned.
	}
	return result
}
