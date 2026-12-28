//go:build linux

package bootstrap

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/agentlock"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/identityreset"
)

// platformReset takes the same lock as the daemon, so a running agent keeps its
// identity and the reset never races a key user (ADR-111, ADR-162).
func platformReset(ctx context.Context, configPath string) error {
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
	// A failed release does not undo the reset, and process exit frees the lock.
	defer func() { _ = lock.Release() }()
	// Cancellation stops a reset before it begins; once begun it runs to the end.
	if err := ctx.Err(); err != nil {
		return err
	}
	// The backup of the host resolver belongs to the old run (ADR-209).
	restoreHostDNS(ctx, cfg, NewEventLogger(nil))
	switch err := identityreset.Reset(cfg.StateDir); {
	case err == nil:
		return nil
	case errors.Is(err, identityreset.ErrIncomplete):
		return ErrResetIncomplete
	default:
		return ErrResetRefused
	}
}
