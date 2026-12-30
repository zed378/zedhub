//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/hostlinux"
	"github.com/zed378/zedhub/internal/agent/identityreset"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// withStoppedAgent takes the same lock as the daemon, so f never races a running
// agent (ADR-111).
func withStoppedAgent(ctx context.Context, configPath string, f func(*config.Config) error) error {
	if ctx == nil {
		return ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg, err := config.Load(configPath)
	if err != nil || cfg == nil {
		return ErrConfig
	}
	lock, err := agentlock.Acquire(cfg.StateDir)
	if err != nil {
		return ErrLock
	}
	// A failed release does not undo the change, and process exit frees the lock.
	defer func() { _ = lock.Release() }()
	// Cancellation stops a change before it begins; once begun it runs to the end.
	if err := ctx.Err(); err != nil {
		return err
	}
	// The backup of the host resolver belongs to the old run (ADR-209).
	restoreHostDNS(ctx, cfg, NewEventLogger(nil))
	return f(cfg)
}

func platformReset(ctx context.Context, configPath string) error {
	return withStoppedAgent(ctx, configPath, func(cfg *config.Config) error {
		switch err := identityreset.Reset(cfg.StateDir); {
		case err == nil:
			return nil
		case errors.Is(err, identityreset.ErrIncomplete):
			return ErrResetIncomplete
		default:
			return ErrResetRefused
		}
	})
}

// platformClearExit removes the routing first: if it fails, the choice stays and
// the command can run again.
func platformClearExit(ctx context.Context, configPath string) error {
	return withStoppedAgent(ctx, configPath, func(cfg *config.Config) error {
		store, err := state.OpenFileStore(cfg.StateDir)
		if err != nil {
			return ErrClearExit
		}
		dp, err := hostlinux.NewDataplane(*cfg)
		if err != nil {
			return ErrClearExit
		}
		defer func() { _ = dp.Close() }()
		router, ok := dp.(exitRouter)
		if !ok {
			return ErrUnsupported // PG-62
		}
		if router.SetExit(ctx, wg.ExitRouting{}) != nil || store.ClearExit() != nil {
			return ErrClearExit
		}
		return nil
	})
}
