package daemon

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

var (
	ErrSupervisorConfig   = errors.New("agent daemon: invalid supervisor configuration")
	ErrSupervisorStopped  = errors.New("agent daemon: supervisor unavailable")
	ErrSupervisorStartup  = errors.New("agent daemon: enrolled startup failed")
	ErrSupervisorShutdown = errors.New("agent daemon: shutdown incomplete")
)

// Overlay is the process-owned managed runtime. Up's request deadline bounds
// readiness only; Down must cancel and join the overlay within ctx (ADR-109/110).
// Implementations must serialize session replacement, including after timeout.
type Overlay interface {
	Up(context.Context, string, string, string) error
	Down(context.Context) error
}

type SupervisorConfig struct {
	Runtime Overlay
	Socket  Socket
	// Handler, when supplied, must be bound to this supervisor before Listen.
	// Nil preserves existing callers that supply their own dispatch (P1-10).
	Handler *ForwardingHandler
	// Reauth replaces the node keys on an enrolled agent (ADR-208).
	Reauth          func(context.Context, localapi.ReauthRequest) error
	Enrolled        bool
	ShutdownTimeout time.Duration
	StartupTimeout  time.Duration
}

// Supervisor keeps the local service alive across overlay sessions (ADR-109).
// Bootstrap owns the independent process-lifetime lock (ADR-111). Callers must
// construct Runtime with a process lifetime, never a local request context.
type Supervisor struct {
	cfg      SupervisorConfig
	mu       sync.Mutex
	used     bool
	serving  bool
	stopping bool
	lifetime context.Context
	active   int
	drained  chan struct{}
	startup  *supervisorStartup
}

type supervisorStartup struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // Published by closing done (AB-05).
}

// Snapshot forwards supervision facts for the optional ADR-143 socket status
// field without authorizing packets or bypassing mutation admission.
func (s *Supervisor) Snapshot() agentruntime.RuntimeStatus {
	if s != nil {
		if source, ok := s.cfg.Runtime.(interface {
			Snapshot() agentruntime.RuntimeStatus
		}); ok {
			return source.Snapshot()
		}
	}
	return agentruntime.RuntimeStatus{}
}

func NewSupervisor(cfg SupervisorConfig) (*Supervisor, error) {
	if cfg.Runtime == nil || cfg.Socket == nil || cfg.ShutdownTimeout < 0 || cfg.StartupTimeout < 0 {
		return nil, ErrSupervisorConfig
	}
	// ADR-098/110 initial values, not measured shutdown/readiness guarantees.
	if cfg.ShutdownTimeout == 0 {
		cfg.ShutdownTimeout = 10 * time.Second
	}
	if cfg.StartupTimeout == 0 {
		cfg.StartupTimeout = 60 * time.Second
	}
	return &Supervisor{cfg: cfg, drained: make(chan struct{})}, nil
}

// Run owns the socket and enrolled startup workers. It is single-use: a failed
// join must never permit replacement workers over lingering ones (AB-05/10).
func (s *Supervisor) Run(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrSupervisorConfig
	}
	s.mu.Lock()
	if s.used {
		s.mu.Unlock()
		return ErrSupervisorStopped
	}
	if s.cfg.Handler != nil && !s.cfg.Handler.boundTo(s) {
		s.mu.Unlock()
		return ErrHandlerBinding
	}
	s.used = true
	s.mu.Unlock()
	if err := s.cfg.Socket.Listen(); err != nil {
		s.mu.Lock()
		s.stopping = true
		close(s.drained)
		s.mu.Unlock()
		if s.cfg.Socket.Close() != nil {
			return errors.Join(ErrSocket, ErrSupervisorShutdown)
		}
		return ErrSocket
	}
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	var startup *supervisorStartup
	var startupCtx context.Context
	if s.cfg.Enrolled {
		var stop context.CancelFunc
		startupCtx, stop = context.WithTimeout(lifetime, s.cfg.StartupTimeout)
		defer stop()
		startup = &supervisorStartup{cancel: stop, done: make(chan struct{})}
	}
	s.mu.Lock()
	s.lifetime = lifetime
	// Publish cancellation before serving: Down can beat the automatic worker
	// to admission and must still prevent it from reconnecting (ADR-109).
	s.startup = startup
	s.serving = true
	s.mu.Unlock()
	socketDone := make(chan struct{})
	go func() {
		// AB-21: dependency diagnostics never cross the process error boundary.
		_ = s.cfg.Socket.Serve(lifetime)
		close(socketDone)
	}()
	var startupDone <-chan struct{}
	if startup != nil {
		startupDone = startup.done
		go func() {
			defer startup.cancel()
			startup.err = s.Up(startupCtx, "", "", "")
			close(startup.done)
		}()
	}
	var result error
	socketJoined, startupJoined := false, startup == nil
	waiting := true
	for waiting {
		select {
		case <-ctx.Done():
			waiting = false
		case <-socketDone:
			socketJoined = true
			result = ErrSocket
			waiting = false
		case <-startupDone:
			startupJoined = true
			startupDone = nil
			err := startup.err
			// A local Up may already own startup, or Down may cancel it while
			// this readiness wait runs; neither ends the daemon (ADR-109).
			if err != nil && !errors.Is(err, agentruntime.ErrNotConnected) &&
				!errors.Is(err, agentruntime.ErrAlreadyRunning) && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
				result = ErrSupervisorStartup
				waiting = false
			}
		}
	}
	// ADR-145: drains and socket joins share the runtime's two-budget limit.
	shutdownCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*s.cfg.ShutdownTimeout)
	defer stop()
	s.mu.Lock()
	s.stopping = true
	s.serving = false
	if s.active == 0 {
		close(s.drained)
	}
	s.mu.Unlock()
	cancel()
	// Up preparation can still be entering the managed runtime when shutdown
	// begins. Drain it before the final Down, so no late admission can recreate
	// an overlay after teardown has reported success (ADR-109, AB-10).
	drainOK := true
	select {
	case <-s.drained:
	case <-shutdownCtx.Done():
		drainOK = false
		result = errors.Join(result, ErrSupervisorShutdown)
	}
	teardownOK := s.cfg.Runtime.Down(shutdownCtx) == nil
	if !teardownOK {
		result = errors.Join(result, ErrSupervisorShutdown)
	}
	if !socketJoined {
		select {
		case <-socketDone:
		case <-shutdownCtx.Done():
			return errors.Join(result, ErrSupervisorShutdown)
		}
	}
	if !startupJoined {
		select {
		case <-startupDone:
		case <-shutdownCtx.Done():
			return errors.Join(result, ErrSupervisorShutdown)
		}
	}
	// A failed managed join may leave a control writer alive. Keep resources
	// quarantined rather than imply safe ownership release (AB-05, ADR-111).
	if !teardownOK || !drainOK {
		return result
	}
	if s.cfg.Socket.Close() != nil {
		result = errors.Join(result, ErrSocket)
	}
	return result
}

// begin prevents new local mutations during teardown and cancels admitted
// requests when the process stops, without retaining credentials (AB-21).
func (s *Supervisor) begin(ctx context.Context) (context.Context, func(), error) {
	if s == nil || ctx == nil {
		return nil, nil, ErrSupervisorConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	if !s.serving || s.stopping {
		s.mu.Unlock()
		return nil, nil, ErrSupervisorStopped
	}
	s.active++
	lifetime := s.lifetime
	s.mu.Unlock()
	opCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(lifetime, cancel)
	return opCtx, func() {
		stop()
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.active--
		if s.stopping && s.active == 0 {
			close(s.drained)
		}
	}, nil
}

// Up forwards readiness to the managed runtime; it never infers an open gate
// from the presence of a process or socket (ADR-110).
func (s *Supervisor) Up(ctx context.Context, controllerURL, networkID, preAuthKey string) error {
	opCtx, finish, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	return s.cfg.Runtime.Up(opCtx, controllerURL, networkID, preAuthKey)
}

type loginUnsupportedError struct{}

func (loginUnsupportedError) Error() string          { return agentruntime.ErrPrepareUp.Error() }
func (loginUnsupportedError) Unwrap() error          { return agentruntime.ErrPrepareUp }
func (loginUnsupportedError) LocalErrorCode() string { return "UNIMPLEMENTED" }

// UpLogin forwards one interactive login step using the same process
// cancellation and shutdown drain as Up, preserving *agentruntime.PendingError.
func (s *Supervisor) UpLogin(ctx context.Context, controllerURL, networkID string, newCode bool) error {
	opCtx, finish, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	login, ok := s.cfg.Runtime.(interface {
		UpLogin(context.Context, string, string, bool) error
	})
	if !ok {
		return loginUnsupportedError{}
	}
	return login.UpLogin(opCtx, controllerURL, networkID, newCode)
}

type reauthError struct{ code string }

func (e reauthError) Error() string          { return agentruntime.ErrPrepareUp.Error() }
func (e reauthError) Unwrap() error          { return agentruntime.ErrPrepareUp }
func (e reauthError) LocalErrorCode() string { return e.code }

// Reauth forwards one key replacement request using the same process
// cancellation and shutdown drain as Up (ADR-208, AB-21).
func (s *Supervisor) Reauth(ctx context.Context, req localapi.ReauthRequest) error {
	opCtx, finish, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	if !req.Valid() {
		return reauthError{code: "INVALID_ARGUMENT"}
	}
	if s.cfg.Reauth == nil {
		return reauthError{code: "UNIMPLEMENTED"}
	}
	return s.cfg.Reauth(opCtx, req)
}

// AbandonPending preserves Managed's optional enrollment operation while using
// the same process cancellation and shutdown drain as Up (ADR-117, AB-21).
func (s *Supervisor) AbandonPending(ctx context.Context) error {
	opCtx, finish, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	abandoner, ok := s.cfg.Runtime.(agentruntime.PendingAbandoner)
	if !ok {
		return agentruntime.ErrAbandonPending
	}
	return abandoner.AbandonPending(opCtx)
}

// Down removes the overlay while the local socket continues serving (ADR-109).
func (s *Supervisor) Down(ctx context.Context) error {
	opCtx, finish, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	s.mu.Lock()
	startup := s.startup
	s.mu.Unlock()
	if startup != nil {
		startup.cancel()
		// Joining also covers a worker not scheduled yet. It cannot publish
		// another automatic Up after this local Down succeeds (ADR-109).
		select {
		case <-startup.done:
		case <-opCtx.Done():
			return opCtx.Err()
		}
	}
	return s.cfg.Runtime.Down(opCtx)
}
