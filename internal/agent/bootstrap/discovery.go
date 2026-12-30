package bootstrap

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/discovery"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// muxBindSource is the part of the WireGuard manager that shares its socket.
type muxBindSource interface{ MuxBind() *wg.MuxBind }

// adapterName tells how the system calls the tunnel. Only macOS chooses the name
// itself, so it is the configured one while no other is known.
func adapterName(dataplane any, configured string) func() string {
	named, _ := dataplane.(interface{ AdapterName() string })
	return func() string {
		if named != nil {
			if name := named.AdapterName(); name != "" {
				return name
			}
		}
		return configured
	}
}

type viewNotifier interface {
	NotifyRelayMapChanged()
	NotifyBindChanged()
}

// overlayAddrs holds the node's own overlay addresses, which are never
// candidates (P2-01 section 12). Receiver callbacks write it, discovery reads it.
type overlayAddrs struct {
	current atomic.Pointer[[]netip.Addr]
}

func (o *overlayAddrs) get() []netip.Addr {
	if p := o.current.Load(); p != nil {
		return *p
	}
	return nil
}

func (o *overlayAddrs) set(self *controlv1.SelfNode) {
	addrs := make([]netip.Addr, 0, len(self.GetAddresses()))
	for _, raw := range self.GetAddresses() {
		if p, err := netip.ParsePrefix(raw); err == nil {
			addrs = append(addrs, p.Addr())
		}
	}
	o.current.Store(&addrs)
}

// discoveryApplier tells discovery about each installed view. It runs under the
// receiver's lock, so it only signals and never waits for discovery.
type discoveryApplier struct {
	agentnetmap.ViewApplier
	overlay  *overlayAddrs
	notifier viewNotifier
}

func (a discoveryApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	if err := a.ViewApplier.ApplyView(ctx, c); err != nil {
		return err
	}
	a.overlay.set(c.EffectiveView.GetSelf())
	a.notifier.NotifyBindChanged()
	a.notifier.NotifyRelayMapChanged()
	return nil
}

// lateRelayMaps breaks the construction cycle: discovery reads the receiver,
// and the receiver's applier signals discovery.
type lateRelayMaps struct{ receiver *agentnetmap.Receiver }

func (m *lateRelayMaps) RelayMap() *controlv1.RelayMap {
	if m.receiver == nil {
		return nil
	}
	return m.receiver.RelayMap()
}

func newDiscovery(dataplane any, ifname func() string, maps discovery.RelayMapReader, overlay *overlayAddrs, onRound func(map[netip.AddrPort]time.Duration)) *discovery.Service {
	source, _ := dataplane.(muxBindSource)
	return discovery.New(discovery.Config{
		Bind: func() discovery.STUNBind {
			if source == nil {
				return nil
			}
			return source.MuxBind()
		},
		RelayMaps:        maps,
		OverlayInterface: ifname,
		OverlayAddrs:     overlay.get,
		OnRound:          onRound,
	})
}

// runWithDiscovery runs discovery beside the control session and joins it
// before returning, so it has stopped before the installer removes the device
// and its socket. Discovery cannot end or fail the session (P2-01, AB-10).
func runWithDiscovery(ctx context.Context, discover, session func(context.Context) error) error {
	discoverCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = discover(discoverCtx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	return session(ctx)
}
