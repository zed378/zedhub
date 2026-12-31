// Package bootstrap owns process-lifetime composition and exclusion (ADR-111).
package bootstrap

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/config"
)

var (
	ErrUnsupported = errors.New("agent bootstrap: unsupported operating system")
	ErrConfig      = errors.New("agent bootstrap: invalid configuration")
	ErrLock        = errors.New("agent bootstrap: state directory unavailable or already held")
	ErrStartup     = errors.New("agent bootstrap: startup failed")
	ErrShutdown    = errors.New("agent bootstrap: shutdown incomplete")
	// ErrResetIncomplete refuses startup until an interrupted reset is repeated (ADR-162).
	ErrResetIncomplete = errors.New("agent bootstrap: identity reset incomplete")
	// ErrResetRefused reports a reset that changed nothing (ADR-162).
	ErrResetRefused = errors.New("agent bootstrap: identity reset refused")
	// ErrClearExit reports that the traffic can still be blocked (ADR-216).
	ErrClearExit = errors.New("agent bootstrap: clearing the exit failed")
)

// Options contains process inputs only; credentials enter through the local API.
type Options struct {
	ConfigPath string
	SocketPath string
	Stderr     io.Writer
	Version    string // of this program, for the status
}

type ownership interface{ Release() error }
type process interface {
	Run(context.Context) error
	Close(context.Context) error
}

// restarter is a process that ended to be composed again, because the node has
// new keys (ADR-208). The exclusive lock stays held in between.
type restarter interface{ RestartWanted() bool }
type dependencies struct {
	load    func(string) (*config.Config, error)
	acquire func(string) (ownership, error)
	compose func(context.Context, *config.Config, Options) (process, error)
}

var quarantined struct {
	sync.Mutex
	resources []retainedResources
}

type retainedResources struct {
	lock    ownership
	process process
}

func retain(lock ownership, p process) {
	// ADR-111: keep strong references after a failed join; os.File's finalizer
	// must not release exclusion while a dependency still owns a writer.
	quarantined.Lock()
	defer quarantined.Unlock()
	quarantined.resources = append(quarantined.resources, retainedResources{lock, p})
}

// Run blocks for the process lifetime. Dependency diagnostics never cross this
// boundary because they may contain paths or credentials (AB-21).
func Run(ctx context.Context, opts Options) error { return platformRun(ctx, opts) }

// ResetIdentity removes the local enrollment and keys of a stopped agent, so the
// next start creates a new node identity (ADR-162).
func ResetIdentity(ctx context.Context, configPath string) error {
	return platformReset(ctx, configPath)
}

// ClearExit ends the choice of an exit on a stopped agent and gives the host its
// direct way to the internet back (ADR-216).
func ClearExit(ctx context.Context, configPath string) error {
	return platformClearExit(ctx, configPath)
}

func run(ctx context.Context, opts Options, d dependencies) (result error) {
	if ctx == nil || d.load == nil || d.acquire == nil || d.compose == nil {
		return ErrConfig
	}
	if ctx.Err() != nil {
		return nil
	}
	cfg, err := d.load(opts.ConfigPath)
	if err != nil || cfg == nil {
		return ErrConfig
	}
	if ctx.Err() != nil {
		return nil
	}
	lock, err := d.acquire(cfg.StateDir)
	if err != nil || lock == nil {
		return ErrLock
	}
	release := true
	var p process
	defer func() {
		// ADR-111: incomplete teardown retains exclusion until the OS closes the
		// descriptor at process exit; a live writer never loses ownership here.
		if release && lock.Release() != nil {
			result = errors.Join(result, ErrShutdown)
		}
		if !release {
			retain(lock, p)
		}
	}()
	for {
		if ctx.Err() != nil {
			return nil
		}
		var again bool
		p, again, release, result = runOnce(ctx, cfg, opts, d)
		if !again || result != nil {
			return result
		}
	}
}

// runOnce composes, runs and closes one process. release is false if the
// teardown did not finish and the lock must stay held.
func runOnce(ctx context.Context, cfg *config.Config, opts Options, d dependencies) (p process, again, release bool, result error) {
	release = true
	p, err := d.compose(ctx, cfg, opts)
	if err != nil {
		startup := ErrStartup
		if errors.Is(err, ErrResetIncomplete) {
			startup = ErrResetIncomplete
		}
		if p != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if p.Close(cleanup) != nil {
				return p, false, false, errors.Join(startup, ErrShutdown)
			}
		}
		return p, false, true, startup
	}
	if p == nil {
		return nil, false, true, ErrStartup
	}
	if ctx.Err() == nil && p.Run(ctx) != nil {
		result = ErrStartup
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if p.Close(cleanup) != nil {
		return p, false, false, errors.Join(result, ErrShutdown)
	}
	r, ok := p.(restarter)
	return p, ok && r.RestartWanted(), true, result
}
