package runtime

import (
	"context"
	"errors"
	"sync"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

var ErrPrepareUp = errors.New("agent runtime: enrollment preparation failed")

// UpPreparer loads or enrolls the identity and binds the already-constructed
// control session before Run. It must honor cancellation and must not retain
// the borrowed credential bytes, their derivatives, or the controller argument
// in diagnostic output (ADR-032, ADR-101, AB-21). Empty inputs mean use existing
// configuration/identity; the implementation validates any requested override.
type UpPreparer interface {
	PrepareUp(context.Context, string, []byte) error
}

// RuntimeStatus reports supervision facts, not packet authorization. Compose
// ADR-099 state with the installer and authenticated peer views; Running alone
// never means that the gate is open (ADR-057, AB-13).
type RuntimeStatus struct {
	Running             bool
	Starting            bool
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
	cancel   context.CancelFunc
	done     chan struct{}
	starting bool
	stopping bool
	err      error
}

func NewManaged(parent context.Context, runtime *Runtime, prepare UpPreparer) (*Managed, error) {
	if parent == nil || runtime == nil || prepare == nil {
		return nil, ErrInvalidConfig
	}
	return &Managed{parent: parent, runtime: runtime, prepare: prepare}, nil
}

// Up is idempotent after startup; concurrent startup is refused rather than
// queueing enrollment secrets (AB-05, AB-21). Success acknowledges closed
// installer recovery and worker startup, not authentication or an open gate.
func (m *Managed) Up(ctx context.Context, controllerURL, preauthKey string) error {
	if m == nil || ctx == nil || len(controllerURL) > localapi.MaxControllerURLBytes || len(preauthKey) > localapi.MaxPreauthKeyBytes {
		return ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.parent.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if old := m.current; old != nil {
		select {
		case <-old.done:
		default:
			busy := old.starting || old.stopping
			m.mu.Unlock()
			if busy {
				return ErrAlreadyRunning
			}
			return nil
		}
	}
	runCtx, cancel := context.WithCancel(m.parent)
	op := &managedRun{cancel: cancel, done: make(chan struct{}), starting: true}
	m.current = op
	m.mu.Unlock()

	// AB-21: the sole mutable copy is borrowed synchronously and wiped before
	// the process worker starts. No closure or persistent field captures it.
	stopRequestCancel := context.AfterFunc(ctx, cancel)
	defer stopRequestCancel()
	key := []byte(preauthKey)
	err := m.prepare.PrepareUp(runCtx, controllerURL, key)
	clear(key)
	if err != nil || runCtx.Err() != nil {
		result := ErrPrepareUp
		if runCtx.Err() != nil {
			result = context.Canceled
		}
		cancel()
		m.finish(op, result)
		return result
	}
	ready := make(chan error, 1)
	go func() {
		err := m.runtime.run(runCtx, ready)
		cancel()
		m.finish(op, err)
	}()
	select {
	case err := <-ready:
		if err != nil {
			<-op.done
			return err
		}
		m.mu.Lock()
		op.starting = false
		m.mu.Unlock()
		if ctx.Err() != nil {
			cancel()
			return ctx.Err()
		}
		if runCtx.Err() != nil {
			return context.Canceled
		}
		return nil
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	}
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
	ctx, cancel := context.WithTimeout(ctx, m.runtime.cfg.ShutdownTimeout)
	defer cancel()
	m.mu.Lock()
	op := m.current
	if op == nil {
		m.mu.Unlock()
		return nil
	}
	op.stopping = true
	op.cancel()
	m.mu.Unlock()
	select {
	case <-op.done:
		m.mu.Lock()
		defer m.mu.Unlock()
		op.stopping = false
		if errors.Is(op.err, ErrShutdown) {
			return ErrShutdown
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
	st := RuntimeStatus{Starting: op.starting, Stopping: op.stopping, Running: !op.starting && !op.stopping}
	if source, ok := m.runtime.cfg.Control.(interface{ Status() control.ClientStatus }); ok && st.Running {
		st.ControllerConnected = source.Status().State == control.StateConnected
	}
	return st
}
