//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"errors"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/config"
	"github.com/zed378/zedhub/internal/agent/hostdns"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
)

func newDNSService(cfg *config.Config, ifname func() string, events dnsEvents) (*dnsService, error) {
	listen, err := netip.ParseAddrPort(cfg.DNSListen)
	if err != nil {
		return nil, ErrStartup
	}
	return &dnsService{
		host: hostdns.New(hostdns.Options{StateDir: cfg.StateDir, Mode: hostdns.Mode(cfg.DNSMode)}), manual: cfg.DNSMode == config.DNSModeNone,
		listen: listen, ifname: ifname, events: events, check: dnsCheckInterval, wake: make(chan struct{}, 1),
	}, nil
}

// restoreHostDNS undoes what a crashed agent left behind. It runs before the
// agent looks up its controller, which the dead resolver would prevent.
func restoreHostDNS(ctx context.Context, cfg *config.Config, events dnsEvents) {
	ctx, cancel := context.WithTimeout(ctx, dnsRestoreTimeout)
	defer cancel()
	reportRestore(hostdns.New(hostdns.Options{StateDir: cfg.StateDir, Mode: hostdns.Mode(cfg.DNSMode)}).Restore(ctx), events)
}

func reportRestore(err error, events dnsEvents) {
	switch {
	case err == nil:
	case errors.Is(err, hostdns.ErrModified):
		events.DNS("modified_externally", false)
	default:
		events.DNS("restore_failed", true)
	}
}

// dnsApplier tells the service about each installed view, under the lock of the
// receiver.
type dnsApplier struct {
	agentnetmap.ViewApplier
	dns   *dnsService
	exits *exitService
}

func (a dnsApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	if err := a.ViewApplier.ApplyView(ctx, c); err != nil {
		return err
	}
	a.dns.setView(c.EffectiveView)
	a.exits.setView(c.EffectiveView)
	return nil
}

func (a dnsApplier) OnIntegrityError(ctx context.Context, err error) {
	a.dns.clearNames()
	a.exits.clearView()
	a.ViewApplier.OnIntegrityError(ctx, err)
}
