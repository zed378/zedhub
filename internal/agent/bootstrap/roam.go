package bootstrap

import (
	"context"
	"net"

	"github.com/zed378/zedhub/internal/agent/netmon"
)

// affectedFunc tells whether a connection cannot go on in the new network.
type affectedFunc = func(local, remote net.Addr) bool

// roaming tells the parts of a session that the host changed network (ADR-189).
type roaming struct {
	monitor *netmon.Monitor
	events  discoEvents
	// addresses drop what belongs to the old network and look for new ones.
	addresses []func()
	// connections close what the change affects and dial again.
	connections []func(affectedFunc)
}

func newRoaming(overlay func() string, events discoEvents, addresses []func(), connections []func(affectedFunc)) *roaming {
	r := &roaming{events: events, addresses: addresses, connections: connections}
	r.monitor = netmon.New(netmon.Config{
		Overlay:    overlay,
		OnChange:   func(c netmon.Change) { r.react(c.Affected) },
		OnDegraded: func() { r.event("monitor_degraded", true) },
	})
	return r
}

// react forgets the old addresses first: a new control stream publishes what
// discovery knows at that moment.
func (r *roaming) react(affected affectedFunc) {
	r.event("changed", false)
	for _, changed := range r.addresses {
		changed()
	}
	for _, changed := range r.connections {
		changed(affected)
	}
}

func (r *roaming) event(reason string, failed bool) {
	if r.events != nil {
		r.events.Disco("network", reason, failed)
	}
}

func (r *roaming) Run(ctx context.Context) error { return r.monitor.Run(ctx) }
