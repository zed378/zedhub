//go:build windows

package hostlinux

import (
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/pktfilter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// windowsDataplane keeps the one filter that both the installer and WireGuard use
// (ADR-218).
type windowsDataplane struct {
	*wg.Manager
	filter *pktfilter.Filter
}

func newDataplane(cfg wg.ManagerConfig) (Dataplane, error) {
	f, err := pktfilter.New(pktfilter.Config{
		InterfaceName: cfg.InterfaceName,
		Clock:         windows.DurationSinceBoot, // It also counts the time asleep.
		OwnPort:       uint16(cfg.ListenPort),    // #nosec G115 -- comes from a uint16
	})
	if err != nil {
		return nil, ErrInvalidConfig
	}
	cfg.Wrap = func(d tun.Device) tun.Device { return pktfilter.Wrap(d, f) }
	m, err := wg.NewManager(cfg)
	if err != nil {
		return nil, err
	}
	return &windowsDataplane{Manager: m, filter: f}, nil
}

func newFilter(_ filter.Config, dp Dataplane) (filter.Manager, error) {
	w, ok := dp.(*windowsDataplane)
	if !ok || w == nil {
		return nil, ErrInvalidConfig
	}
	return w.filter, nil
}
