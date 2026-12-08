// Package runtime coordinates the P1 Linux agent process lifecycle. Concrete
// transport and platform components are supplied through consumer-side seams
// so startup, reconnect ownership, lease checks, and teardown can be tested.
package runtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/install"
)

var (
	ErrInvalidConfig         = errors.New("agent runtime: invalid configuration")
	ErrKeyLoad               = errors.New("agent runtime: failed to load machine identity")
	ErrInstallerStart        = errors.New("agent runtime: failed to initialize closed installation")
	ErrControlSessionStopped = errors.New("agent runtime: control session stopped unexpectedly")
	ErrLeaseCheck            = errors.New("agent runtime: failed to enforce installation lease")
	ErrShutdown              = errors.New("agent runtime: shutdown failed")
	ErrRevisionFloorSeed     = errors.New("agent runtime: failed to seed protected revision floor")
	ErrAlreadyRunning        = errors.New("agent runtime: already running")
)

// KeyStore returns the machine public key used to bind protected installation
// state. Private material remains inside the key package and authenticator.
type KeyStore interface {
	LoadMachinePublicKey(ctx context.Context) ([32]byte, error)
}

// Installer owns protected state, the nftables gate, and the WireGuard device.
// Start performs restart recovery closed and loads the durable revision floor;
// Down removes only owned state. Those platform steps stay inside the existing
// deny-barrier implementation rather than being duplicated here.
type Installer interface {
	Start(ctx context.Context, machinePublicKey [32]byte) error
	Status() install.Status
	CheckLease(ctx context.Context) (bool, error)
	Down(ctx context.Context) error
}

// NetmapSource validates snapshots/deltas and sends every accepted view to the
// installer behind its deny barrier. CheckLease closes the gate on expiry while
// allowing the control session to reconnect for fresh authenticated state.
type NetmapSource interface {
	control.NetmapHandler
	SeedRevisionFloor(floor uint64) error
	CheckLease(ctx context.Context) bool
}

// ControlSession owns the outbound authenticated reconnect loop, already
// configured with Netmaps as its stream handler. Temporary controller failures
// must be retried internally; Run returns only on cancellation or a fatal error.
type ControlSession interface {
	Run(ctx context.Context) error
}

// Ticker exposes clock ticks without binding lifecycle tests to wall time.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

// Clock supplies the periodic lease-check ticker.
type Clock interface {
	NewTicker(interval time.Duration) Ticker
}

type realClock struct{}
type realTicker struct{ ticker *time.Ticker }

func (realClock) NewTicker(interval time.Duration) Ticker {
	return realTicker{ticker: time.NewTicker(interval)}
}
func (t realTicker) C() <-chan time.Time { return t.ticker.C }
func (t realTicker) Stop()               { t.ticker.Stop() }

// Config contains already-constructed P1 subsystem adapters. The control
// session must already be configured to use Netmaps as its stream handler.
type Config struct {
	Keys               KeyStore
	Installer          Installer
	Control            ControlSession
	Netmaps            NetmapSource
	Clock              Clock
	LeaseCheckInterval time.Duration
	ShutdownTimeout    time.Duration
	// CancelProbes ends outstanding overlay probe scopes before joining the
	// writer and detaching the receiver (ADR-109, AB-12/13). It must not block.
	CancelProbes func()
	// ExitObserver receives the reason the supervision loop stopped by itself
	// (not a process shutdown), before teardown starts. It must not block and
	// must not retain or print the error text (AB-21).
	ExitObserver func(error)
}

// Runtime supervises one daemon lifecycle. It starts the protected installer
// before network activity, checks netmap validity while the control client
// reconnects, and joins the session before tearing down owned data-plane state.
type Runtime struct {
	cfg Config

	mu               sync.Mutex
	running          bool
	lingeringSession <-chan error
}

// New validates all dependencies and timing bounds before the daemon starts.
func New(cfg Config) (*Runtime, error) {
	if cfg.Keys == nil || cfg.Installer == nil || cfg.Control == nil || cfg.Netmaps == nil ||
		cfg.LeaseCheckInterval <= 0 || cfg.ShutdownTimeout <= 0 {
		return nil, ErrInvalidConfig
	}
	if cfg.Clock == nil {
		cfg.Clock = realClock{}
	}
	return &Runtime{cfg: cfg}, nil
}

// Run starts a single agent lifecycle and blocks until shutdown or a fatal
// control-worker exit. Installer.Start implements ADR-057 fresh-snapshot-only
// recovery; no cached record can reopen the gate. The netmap receiver continues
// lease checks during controller outages while the session retries.
func (r *Runtime) Run(ctx context.Context) error {
	return r.run(ctx, nil, nil)
}

// run acknowledges startup only after closed recovery succeeds (ADR-057).
func (r *Runtime) run(ctx context.Context, started func(), gateChecks <-chan chan bool) (result error) {
	if r == nil || ctx == nil || r.cfg.Keys == nil || r.cfg.Installer == nil ||
		r.cfg.Control == nil || r.cfg.Netmaps == nil ||
		r.cfg.LeaseCheckInterval <= 0 || r.cfg.ShutdownTimeout <= 0 {
		return ErrInvalidConfig
	}

	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return ErrAlreadyRunning
	}
	if r.lingeringSession != nil {
		// AB-05: refuse a new control stream while a timed-out previous
		// ControlSession.Run goroutine has not exited yet.
		select {
		case <-r.lingeringSession: //nolint:errcheck // Only the exit of the old session matters.
			r.lingeringSession = nil
		default:
			r.mu.Unlock()
			return ErrAlreadyRunning
		}
	}
	r.running = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	// ADR-145: the second budget must not inherit the installer's expired
	// first-budget context value when filter failure needs link isolation.
	containmentBase := context.WithoutCancel(ctx)
	ctx, beginShutdown, releaseContainment := install.WithContainmentBudget(ctx, r.cfg.ShutdownTimeout)
	defer releaseContainment()
	downAfterFailure := func() error {
		r.cancelProbes()
		return r.detachAndDown(beginShutdown())
	}
	if ctx.Err() != nil {
		return downAfterFailure()
	}

	machinePublicKey, err := r.cfg.Keys.LoadMachinePublicKey(ctx)
	if err != nil || machinePublicKey == ([32]byte{}) {
		return errors.Join(ErrKeyLoad, downAfterFailure())
	}
	if ctx.Err() != nil {
		return downAfterFailure()
	}
	if err := r.cfg.Installer.Start(ctx, machinePublicKey); err != nil {
		return errors.Join(ErrInstallerStart, downAfterFailure())
	}
	// The protected installer record remains the sole floor authority. Seed the
	// volatile receiver before any control writer can offer a snapshot (ADR-089,
	// ADR-109); a failure leaves startup closed and aborts composition.
	if err := r.cfg.Netmaps.SeedRevisionFloor(r.cfg.Installer.Status().RevisionFloor); err != nil {
		return errors.Join(ErrRevisionFloorSeed, downAfterFailure())
	}
	if ctx.Err() != nil {
		return downAfterFailure()
	}

	clock := r.cfg.Clock
	if clock == nil {
		clock = realClock{}
	}
	ticker := clock.NewTicker(r.cfg.LeaseCheckInterval)
	if ticker == nil {
		return errors.Join(ErrInvalidConfig, downAfterFailure())
	}
	defer ticker.Stop()

	runCtx, cancel := context.WithCancelCause(ctx)
	sessionDone := make(chan error, 1)
	go func() {
		sessionDone <- r.cfg.Control.Run(runCtx)
	}()
	if started != nil {
		started()
	}

	sessionExited := false
	for result == nil && !sessionExited && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case reply := <-gateChecks:
			// ADR-110: checks share the runtime owner instead of blocking a
			// local request on the installer's lock. Replies have capacity one.
			open, err := r.cfg.Installer.CheckLease(runCtx)
			if err != nil && ctx.Err() == nil {
				result = ErrLeaseCheck
			}
			reply <- open && err == nil && runCtx.Err() == nil
		case sessionErr := <-sessionDone:
			sessionExited = true
			_ = sessionErr
			if ctx.Err() == nil {
				// Do not propagate dependency errors: control implementations may
				// wrap credentials or transport details that must not reach callers.
				result = ErrControlSessionStopped
			}
		case <-ticker.C():
			if ctx.Err() != nil {
				continue
			}
			// Receiver expiry callbacks close the timed gate. A false result is a
			// closed offline state, not a reason to stop bounded reconnection.
			if _, err := r.cfg.Installer.CheckLease(runCtx); err != nil {
				// ADR-098/109: shutdown can interrupt a lease check after the
				// pre-check above; expected cancellation is not a runtime fault.
				if ctx.Err() == nil {
					result = ErrLeaseCheck
				}
				continue
			}
			_ = r.cfg.Netmaps.CheckLease(runCtx)
		}
	}
	if result != nil && r.cfg.ExitObserver != nil {
		r.cfg.ExitObserver(result)
	}
	shutdownCtx := beginShutdown()
	cancel(control.ErrCauseShutdown)
	r.cancelProbes()

	shutdownFailed := false
	// ADR-145 supersedes ADR-098's shared total: close the gate before the
	// control join, then give containment one fresh ShutdownTimeout. The total
	// is bounded by twice ShutdownTimeout (10 s per budget, initial value),
	// including gate closure in the first budget; there is no third wait.
	if closer, ok := r.cfg.Installer.(interface{ CloseGateOnExpiry(context.Context) error }); ok {
		if err := closer.CloseGateOnExpiry(shutdownCtx); err != nil {
			shutdownFailed = true
		}
	} else if r.cfg.Installer.Status().GateOpen {
		// Legacy closed-only adapters may omit the closure seam, but an open
		// gate without containment support cannot report successful shutdown.
		shutdownFailed = true
	}
	if !sessionExited {
		select {
		case sessionErr := <-sessionDone:
			_ = sessionErr
			sessionExited = true
		case <-shutdownCtx.Done():
			r.mu.Lock()
			r.lingeringSession = sessionDone
			r.mu.Unlock()
			shutdownFailed = true
		}
	}
	containmentCtx, containmentCancel := context.WithTimeout(containmentBase, r.cfg.ShutdownTimeout)
	defer containmentCancel()
	if err := r.detachAndDown(containmentCtx); err != nil {
		shutdownFailed = true
	}
	if shutdownFailed {
		result = errors.Join(result, ErrShutdown)
	}
	return result
}

func (r *Runtime) cancelProbes() {
	if r.cfg.CancelProbes != nil {
		r.cfg.CancelProbes()
	}
}

func (r *Runtime) detachAndDown(ctx context.Context) error {
	// U138/ADR-109: invoke only after the control writer has stopped, never
	// synchronously inside a receiver apply callback. New receivers can honor
	// the shared shutdown deadline; the legacy method remains usable afterward.
	var result error
	if source, ok := r.cfg.Netmaps.(interface{ DetachContext(context.Context) error }); ok {
		if err := source.DetachContext(ctx); err != nil {
			result = ErrShutdown
		}
	} else if source, ok := r.cfg.Netmaps.(interface{ Detach() }); ok {
		source.Detach()
	}
	// AB-10/ADR-098: failed volatile cleanup must not bypass host containment.
	// Attempt Down with the same budget and retain failure even if it succeeds.
	if err := r.cfg.Installer.Down(ctx); err != nil {
		result = ErrShutdown
	}
	return result
}
