// Package hostlinux constructs the host backends of Linux, Windows and macOS
// without changing host state.
// Installer.Start owns closed-filter recovery before device setup (ADR-055/057).
package hostlinux

import (
	"context"
	"errors"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

var (
	ErrInvalidConfig       = errors.New("hostlinux: invalid host configuration")
	ErrUnsupportedPlatform = errors.New("hostlinux: host backends are unsupported on this operating system")
)

// Dataplane preserves installer operations, public-only diagnostics and final
// handle closure; Close follows installer teardown and precedes lock release
// (ADR-099/111). No constructor creates an interface or opens a host socket.
type Dataplane interface {
	wg.Dataplane
	PeerHandshakes(context.Context) (wg.Handshakes, error)
	Close() error
}

// NewDataplane prepares the ADR-002 default wireguard-go backend. Interface,
// addresses and routes remain owned by the existing WireGuard manager.
func NewDataplane(cfg config.Config) (Dataplane, error) {
	wc, _, err := hostConfigs(cfg)
	if err != nil {
		return nil, err
	}
	return newDataplane(wc)
}

// NewFilter preserves the concrete manager's ADR-100 version gate and optional
// ADR-106 CloseGateOnVersionRefusal capability. The installer must establish
// protected ownership before invoking that capability; construction grants none.
// On Windows and macOS the filter is part of dp, which must come from NewDataplane.
func NewFilter(cfg config.Config, dp Dataplane) (filter.Manager, error) {
	_, fc, err := hostConfigs(cfg)
	if err != nil {
		return nil, err
	}
	return newFilter(fc, dp)
}

func hostConfigs(cfg config.Config) (wg.ManagerConfig, filter.Config, error) {
	// ADR-104: propagate the validated name unchanged to both host backends.
	// Reject zero rather than inventing another default beyond config.Parse.
	if cfg.ListenPort == 0 || filter.ValidateInterfaceName(cfg.InterfaceName) != nil {
		return wg.ManagerConfig{}, filter.Config{}, ErrInvalidConfig
	}
	return wg.ManagerConfig{
		InterfaceName: cfg.InterfaceName,
		Backend:       wg.BackendUserspace,
		ListenPort:    int(cfg.ListenPort),
	}, filter.Config{
		TableName:          filter.DefaultTableName,
		InterfaceName:      cfg.InterfaceName,
		TransactionTimeout: filter.DefaultTransactionTimeout,
		NFTBinary:          "nft",
	}, nil
}
