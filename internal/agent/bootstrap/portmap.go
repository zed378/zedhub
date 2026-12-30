package bootstrap

import (
	"context"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/discovery"
	"github.com/zed378/zedhub/internal/agent/portmap"
)

// viewNotifiers tells all users of the WireGuard socket about a new view.
type viewNotifiers struct {
	*discovery.Service
	ports *portMapping
}

func (n viewNotifiers) NotifyBindChanged() {
	n.Service.NotifyBindChanged()
	n.ports.notifyBindChanged()
}

// portMapping runs the router mapping, or nothing when the host administrator
// turned it off (ADR-187).
type portMapping struct{ service *portmap.Service }

func newPortMapping(cfg *config.Config, dataplane any, finder *discovery.Service, overlay func() []netip.Prefix, onEvent func(portmap.Protocol, portmap.Reason)) *portMapping {
	source, ok := dataplane.(muxBindSource)
	ifname := adapterName(dataplane, cfg.InterfaceName)
	if !cfg.PortMapping || !ok {
		return &portMapping{}
	}
	return &portMapping{service: portmap.New(portmap.Config{
		Clients: portmap.DefaultClients(),
		Gateway: func() (portmap.Gateway, bool) { return portmap.DefaultGateway(ifname()) },
		Port: func() uint16 {
			// A starting device has a random port for a moment.
			if m := source.MuxBind(); m != nil && m.Port() == cfg.ListenPort {
				return cfg.ListenPort
			}
			return 0
		},
		Overlay:  overlay,
		OnMapped: finder.SetMapped,
		OnEvent:  onEvent,
	})}
}

func (p *portMapping) notifyBindChanged() {
	if p.service != nil {
		p.service.NotifyBindChanged()
	}
}

func (p *portMapping) networkChanged() {
	if p.service != nil {
		p.service.NetworkChanged()
	}
}

func (p *portMapping) current() (portmap.Protocol, netip.AddrPort, bool) {
	if p.service == nil {
		return portmap.ProtocolNone, netip.AddrPort{}, false
	}
	return p.service.Current()
}

// Run keeps the mapping until ctx ends and deletes it before the device closes.
func (p *portMapping) Run(ctx context.Context) error {
	if p.service == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return p.service.Run(ctx)
}
