//go:build windows || darwin

package hostlinux

import (
	"golang.zx2c4.com/wireguard/tun"

	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/pktfilter"
	"github.com/zed378/zedhub/internal/agent/wg"
)

// inProcessDataplane keeps the one filter that both the installer and WireGuard use
// (ADR-218, ADR-223).
type inProcessDataplane struct {
	*wg.Manager
	filter *pktfilter.Filter
}

func newDataplane(cfg wg.ManagerConfig) (Dataplane, error) {
	f, err := pktfilter.New(pktfilter.Config{
		InterfaceName: cfg.InterfaceName,
		Clock:         sleepingClock,
		OwnPort:       uint16(cfg.ListenPort), // #nosec G115 -- comes from a uint16
	})
	if err != nil {
		return nil, ErrInvalidConfig
	}
	cfg.Wrap = func(d tun.Device) tun.Device { return pktfilter.Wrap(d, f) }
	m, err := wg.NewManager(cfg)
	if err != nil {
		return nil, err
	}
	return &inProcessDataplane{Manager: m, filter: f}, nil
}

func newFilter(_ filter.Config, dp Dataplane) (filter.Manager, error) {
	w, ok := dp.(*inProcessDataplane)
	if !ok || w == nil {
		return nil, ErrInvalidConfig
	}
	return w.filter, nil
}
