package runtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

var ErrPrepareUp = errors.New("agent runtime: enrollment preparation failed")

// PendingError is the answer of a controller that did not make a node yet.
type PendingError = localapi.PendingError

type preparationError struct{ code string }

func (e preparationError) Error() string          { return ErrPrepareUp.Error() }
func (e preparationError) Unwrap() error          { return ErrPrepareUp }
func (e preparationError) LocalErrorCode() string { return e.code }

// AB-21/P1-11/P1-12: retain only fixed preparation codes and pending results,
// never dependency diagnostics or their unwrap chain, which may contain secrets.
func sanitizePreparationError(err error) error {
	var pending *PendingError
	if errors.As(err, &pending) {
		return &PendingError{
			Reason:             pending.Reason,
			UserCode:           pending.UserCode,
			LoginOrigin:        pending.LoginOrigin,
			MachineFingerprint: pending.MachineFingerprint,
			ExpiresAtUnix:      pending.ExpiresAtUnix,
		}
	}
	var coded interface{ LocalErrorCode() string }
	if errors.As(err, &coded) {
		switch code := coded.LocalErrorCode(); code {
		case "NOT_ENROLLED", "ENROLLMENT_FAILED", "CONTROLLER_UNREACHABLE", "TIMEOUT", "INVALID_ARGUMENT", "UNIMPLEMENTED", "BUSY", "INTERNAL":
			return preparationError{code: code}
		}
	}
	return ErrPrepareUp
}

// ErrNotConnected means that the operation ended before verified gate readiness.
// The process-owned connection attempt continues (ADR-110).
var ErrNotConnected = errors.New("agent runtime: not connected")

// UpPreparer loads or enrolls the identity and binds the already-constructed
// control session before Run. It must honor cancellation and must not retain
// the borrowed credential bytes, their derivatives, or the controller argument
// in diagnostic output (ADR-032, ADR-101, AB-21). Empty inputs mean use existing
// configuration/identity; the implementation validates any requested override.
type UpPreparer interface {
	PrepareUp(context.Context, string, string, []byte) error
}

// LoginPreparer is optional so existing pre-auth-only preparers keep working.
type LoginPreparer interface {
	PrepareLogin(ctx context.Context, controllerURL, networkID string, newCode bool) error
}

// RuntimeStatus reports supervision facts, not packet authorization. Compose
// ADR-099 state with the installer and authenticated peer views; Running alone
// never means that the gate is open (ADR-057, AB-13).
type RuntimeStatus struct {
	Running  bool
	Starting bool
	// Abandoning is true only while pending enrollment state is being removed
	// (ADR-143). It is intentionally separate from Starting.
	Abandoning          bool
	Stopping            bool
	ControllerConnected bool
}

// Managed adapts Runtime to the local lifecycle Up/Down seam (P1-10). Its
// process context owns the reconnect worker; returning from a local request
// does not cancel an established tunnel. Down cancels and joins that worker.
type Managed struct {
	parent  context.Context
	runtime *Runtime
	prepare UpPreparer
	mu      sync.Mutex
	current *managedRun
}

type managedRun struct {
	cancel     context.CancelCauseFunc
	done       chan struct{}
	started    chan struct{}
	gateChecks chan chan bool
	starting   bool
	abandoning bool
	stopping   bool
	err        error
}

func NewManaged(parent context.Context, runtime *Runtime, prepare UpPreparer) (*Managed, error) {
	if parent == nil || runtime == nil || prepare == nil {
		return nil, ErrInvalidConfig
	}
	return &Managed{parent: parent, runtime: runtime, prepare: prepare}, nil
}

// Up is idempotent after startup; concurrent startup is refused rather than
// queueing enrollment secrets (AB-05, AB-21). ADR-110 success requires an open
// gate; a request deadline does not stop a prepared connection attempt.
func (m *Managed) Up(ctx context.Context, controllerURL, networkID, preauthKey string) error {
	return m.up(ctx, controllerURL, networkID, preauthKey, false, false)
}

// UpLogin runs one interactive login step without a pre-auth key (ADR-205,
// ADR-206). While pending, the runtime state stays as before the call.
func (m *Managed) UpLogin(ctx context.Context, controllerURL, networkID string, newCode bool) error {
	return m.up(ctx, controllerURL, networkID, "", true, newCode)
}

func (m *Managed) up(ctx context.Context, controllerURL, networkID, preauthKey string, login, newCode bool) error {
	if m == nil || ctx == nil || len(controllerURL) > localapi.MaxControllerURLBytes || len(networkID) > 36 || len(preauthKey) > localapi.MaxPreauthKeyBytes {
		return ErrInvalidConfig
	}
	if newCode && !login || login && preauthKey != "" {
		return preparationError{code: "INVALID_ARGUMENT"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.parent.Err(); err != nil {
		return err
	}
	var loginPrep LoginPreparer
	if login {
		var ok bool
		loginPrep, ok = m.prepare.(LoginPreparer)
		if !ok {
			return preparationError{code: "UNIMPLEMENTED"}
		}
	}
	m.mu.Lock()
	if old := m.current; old != nil {
		select {
		case <-old.done:
		default:
			busy := old.starting || old.abandoning || old.stopping
			m.mu.Unlock()
			if busy {
				return ErrAlreadyRunning
			}
			// ADR-107/113: explicit network and controller bindings must still be
			// checked while active. Enrolled preparation is side-effect free.
			if networkID != "" || controllerURL != "" {
				var err error
				if login {
					err = loginPrep.PrepareLogin(ctx, controllerURL, networkID, newCode)
				} else {
					key := []byte(preauthKey)
					err = m.prepare.PrepareUp(ctx, controllerURL, networkID, key)
					clear(key)
				}
				if err != nil {
					return sanitizePreparationError(err)
				}
			}
			return m.waitConnected(ctx, old)
		}
	}
	prev := m.current
	runCtx, cancel := context.WithCancelCause(m.parent)
	op := &managedRun{cancel: cancel, done: make(chan struct{}), started: make(chan struct{}), gateChecks: make(chan chan bool), starting: true}
	m.current = op
	m.mu.Unlock()

	// AB-21: the sole mutable copy is borrowed synchronously and wiped before
	// the process worker starts. No closure or persistent field captures it.
	stopRequestCancel := context.AfterFunc(ctx, func() { cancel(control.ErrCauseRequestCanceled) })
	defer stopRequestCancel()
	var err error
	if login {
		err = loginPrep.PrepareLogin(runCtx, controllerURL, networkID, newCode)
	} else {
		key := []byte(preauthKey)
		err = m.prepare.PrepareUp(runCtx, controllerURL, networkID, key)
		clear(key)
	}
	// ADR-110: only preparation borrows the request lifetime. Once prepared,
	// the process owns reconnecting even if the readiness wait times out.
	stopRequestCancel()
	if err != nil || runCtx.Err() != nil {
		result := sanitizePreparationError(err)
		if runCtx.Err() != nil {
			result = context.Canceled
		}
		cancel(control.ErrCauseApplyFailed)
		var pending *PendingError
		if errors.As(result, &pending) {
			// Restore previous runtime state and avoid retaining UserCode in op.err.
			m.mu.Lock()
			op.starting, op.stopping = false, false
			close(op.done)
			if m.current == op {
				m.current = prev
			}
			m.mu.Unlock()
			return result
		}
		m.finish(op, result)
		return result
	}
	go func() {
		err := m.runtime.run(runCtx, func() {
			m.mu.Lock()
			op.starting = false
			close(op.started)
			m.mu.Unlock()
		}, op.gateChecks)
		cancel(control.ErrCauseShutdown)
		m.finish(op, err)
	}()
	return m.waitConnected(ctx, op)
}

func (m *Managed) waitConnected(ctx context.Context, op *managedRun) error {
	select {
	case <-op.started:
	case <-op.done:
		return m.completedUp(op)
	case <-ctx.Done():
		return ErrNotConnected
	}
	// ADR-098/110: poll the existing gate/lease authority at the configured
	// lease cadence. A controller-connected status is never authorization.
	ticker := time.NewTicker(m.runtime.cfg.LeaseCheckInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return ErrNotConnected
		}
		m.mu.Lock()
		stopping := op.stopping
		m.mu.Unlock()
		if stopping {
			return ErrNotConnected
		}
		select {
		case <-op.done:
			return m.completedUp(op)
		default:
		}
		// ADR-110: the owned runtime worker performs checks that may wait for
		// the installation lock. The request can leave on its own deadline;
		// the buffered reply cannot strand that worker after it leaves.
		reply := make(chan bool, 1)
		select {
		case <-ctx.Done():
			return ErrNotConnected
		case <-op.done:
			return m.completedUp(op)
		case op.gateChecks <- reply:
		}
		var open bool
		select {
		case <-ctx.Done():
			return ErrNotConnected
		case <-op.done:
			return m.completedUp(op)
		case open = <-reply:
		}
		if open {
			// AB-10: linearize readiness with Down so a result from an
			// overlay being removed can never acknowledge a later session.
			m.mu.Lock()
			ready := m.current == op && !op.stopping && ctx.Err() == nil && m.parent.Err() == nil
			select {
			case <-op.done:
				ready = false
			default:
			}
			m.mu.Unlock()
			if ready {
				return nil
			}
			return ErrNotConnected
		}
		select {
		case <-ctx.Done():
			return ErrNotConnected
		case <-op.done:
			return m.completedUp(op)
		case <-ticker.C:
		}
	}
}

func (m *Managed) completedUp(op *managedRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if op.err != nil {
		return op.err
	}
	return ErrNotConnected
}

func (m *Managed) finish(op *managedRun, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	op.err = err
	op.starting, op.stopping = false, false
	close(op.done)
}

// Down honors the caller's deadline without abandoning ownership of a worker
// that has not exited. A new Up cannot overlap it (AB-05, ADR-098).
func (m *Managed) Down(ctx context.Context) error {
	if m == nil || ctx == nil {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*m.runtime.cfg.ShutdownTimeout)
	defer cancel()
	m.mu.Lock()
	op := m.current
	if op == nil {
		m.mu.Unlock()
		return nil
	}
	op.stopping = true
	op.cancel(control.ErrCauseShutdown)
	m.mu.Unlock()
	// A finished operation must not race an already expired deadline in the
	// select below; otherwise a completed teardown can be reported as timed out.
	select {
	case <-op.done:
		return m.finishDown(op)
	default:
	}
	select {
	case <-op.done:
		return m.finishDown(op)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Managed) finishDown(op *managedRun) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	op.stopping = false
	if errors.Is(op.err, ErrShutdown) {
		return ErrShutdown
	}
	return nil
}

func (m *Managed) Snapshot() RuntimeStatus {
	if m == nil {
		return RuntimeStatus{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	op := m.current
	if op == nil {
		return RuntimeStatus{}
	}
	select {
	case <-op.done:
		return RuntimeStatus{}
	default:
	}
	st := RuntimeStatus{Starting: op.starting, Abandoning: op.abandoning, Stopping: op.stopping, Running: !op.starting && !op.abandoning && !op.stopping}
	if source, ok := m.runtime.cfg.Control.(interface{ Status() control.ClientStatus }); ok && st.Running {
		st.ControllerConnected = source.Status().State == control.StateConnected
	}
	return st
}
