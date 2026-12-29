//go:build windows

package bootstrap_test

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/bootstrap"
	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/hostlinux"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// The storage and the local pipe work, but the network parts do not exist yet.
// Until they do, the agent must refuse to start (P4-06).
func TestAB10_WindowsAgentStillRefusesToStart(t *testing.T) {
	ctx := context.Background()
	if err := bootstrap.Run(ctx, bootstrap.Options{}); !errors.Is(err, bootstrap.ErrUnsupported) {
		t.Errorf("run: %v", err)
	}
	if err := bootstrap.ResetIdentity(ctx, "unused"); !errors.Is(err, bootstrap.ErrUnsupported) {
		t.Errorf("reset: %v", err)
	}
	if _, err := hostlinux.NewDataplane(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}); !errors.Is(err, hostlinux.ErrUnsupportedPlatform) {
		t.Errorf("dataplane: %v", err)
	}
	if _, err := hostlinux.NewFilter(config.Config{InterfaceName: "zhlab-wg", ListenPort: 51820}); !errors.Is(err, hostlinux.ErrUnsupportedPlatform) {
		t.Errorf("filter: %v", err)
	}
	if _, err := wg.NewManager(wg.ManagerConfig{}); !errors.Is(err, wg.ErrUnsupportedPlatform) {
		t.Errorf("WireGuard: %v", err)
	}
}
