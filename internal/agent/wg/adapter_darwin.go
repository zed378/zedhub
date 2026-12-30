//go:build darwin

package wg

import (
	"errors"
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/zed378/zedhub/internal/agent/bypass"
)

// macOS numbers the tunnel interfaces itself, so the configured name is not used (ADR-223).
const choosesAdapterName = false

func newHostNetwork() hostNetwork { return macNetwork{} }

func avoidTunnel(id uint64) { bypass.SetTunnel(uint32(id)) } // #nosec G115 -- an interface index

func openAdapter(_ string, mtu int) (tun.Device, string, uint64, error) {
	dev, err := tun.CreateTUN("utun", mtu)
	if err != nil {
		return nil, "", 0, fmt.Errorf("create adapter: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		return nil, "", 0, errors.Join(errDevice, dev.Close())
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, "", 0, errors.Join(errDevice, dev.Close())
	}
	return dev, name, uint64(ifi.Index), nil // #nosec G115 -- a positive index
}
