//go:build windows

package bootstrap_test

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
)

// The parts exist, but nothing joins them yet. Until then the agent must refuse to
// start (P4-06).
func TestAB10_WindowsAgentStillRefusesToStart(t *testing.T) {
	ctx := context.Background()
	if err := bootstrap.Run(ctx, bootstrap.Options{}); !errors.Is(err, bootstrap.ErrUnsupported) {
		t.Errorf("run: %v", err)
	}
	if err := bootstrap.ResetIdentity(ctx, "unused"); !errors.Is(err, bootstrap.ErrUnsupported) {
		t.Errorf("reset: %v", err)
	}
}
