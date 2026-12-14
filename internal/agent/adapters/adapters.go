package adapters

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controlproto"
)

var ErrUnavailable = errors.New("adapters: local diagnostics unavailable")

type RuntimeSource interface {
	Snapshot() agentruntime.RuntimeStatus
}
type ControlSource interface{ Status() control.ClientStatus }
type HandshakeSource interface {
	PeerHandshakes(context.Context) (wg.Handshakes, error)
}

type Config struct {
	NodeID     string
	NetworkID  string
	Runtime    RuntimeSource
	Control    ControlSource
	Installed  InstalledSource
	Handshakes HandshakeSource
}

// Adapter implements the local read and authorization seams. Handshake and
// controller facts are diagnostic only; neither can grant authority (AB-12).
type Adapter struct{ cfg Config }

var _ lifecycle.StatusProvider = (*Adapter)(nil)
var _ lifecycle.PeerDirectory = (*Adapter)(nil)
var _ ping.Authorization = (*Adapter)(nil)

func New(cfg Config) (*Adapter, error) {
	if cfg.Runtime == nil || cfg.Installed == nil || (cfg.NodeID == "") != (cfg.NetworkID == "") {
		return nil, ErrUnavailable
	}
	if cfg.NodeID != "" && (controlproto.ValidateCanonicalUUID(cfg.NodeID) != nil || controlproto.ValidateCanonicalUUID(cfg.NetworkID) != nil) {
		return nil, ErrUnavailable
	}
	return &Adapter{cfg: cfg}, nil
}

func (a *Adapter) active() (InstalledView, context.Context) {
	if a == nil || a.cfg.Runtime == nil || a.cfg.Installed == nil || a.cfg.NodeID == "" || a.cfg.NetworkID == "" {
		return InstalledView{}, nil
	}
	r := a.cfg.Runtime.Snapshot()
	if !r.Running || r.Starting || r.Stopping {
		return InstalledView{}, nil
	}
	v, lifetime := a.cfg.Installed.Installed()
	if lifetime == nil || lifetime.Err() != nil || !validView(v) {
		return InstalledView{}, nil
	}
	d, ok := lifetime.Deadline()
	if !ok || d.After(v.Deadline) {
		return InstalledView{}, nil
	}
	for _, p := range v.Peers {
		if p.NodeID == a.cfg.NodeID {
			return InstalledView{}, nil
		}
	}
	return v, lifetime
}

func (a *Adapter) Status(ctx context.Context) (lifecycle.Status, error) {
	if a == nil || a.cfg.Runtime == nil || a.cfg.Installed == nil || ctx == nil {
		return lifecycle.Status{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return lifecycle.Status{}, err
	}
	r := a.cfg.Runtime.Snapshot()
	s := lifecycle.Status{State: "down", NodeID: a.cfg.NodeID, NetworkID: a.cfg.NetworkID, Addresses: []string{}, Peers: []lifecycle.StatusPeer{}}
	if r.Abandoning {
		s.State = "abandoning"
		s.Abandoning = true
	} else if (r.Running || r.Starting) && !r.Stopping {
		s.State = "connecting"
	}
	if r.Running && !r.Stopping {
		if a.cfg.Control != nil {
			s.ControllerConnected = a.cfg.Control.Status().State == control.StateConnected
		} else {
			s.ControllerConnected = r.ControllerConnected
		}
	}
	v, lifetime := a.active()
	if lifetime == nil {
		return s, nil
	}
	handshakes := wg.Handshakes{}
	if a.cfg.Handshakes != nil {
		var err error
		handshakes, err = a.cfg.Handshakes.PeerHandshakes(ctx)
		if ctx.Err() != nil {
			return lifecycle.Status{}, ctx.Err()
		}
		// Recheck after blocking readback so teardown cannot disclose an old view.
		if lifetime.Err() != nil {
			return s, nil
		}
		if err != nil {
			return lifecycle.Status{}, ErrUnavailable
		}
	}
	rAfter := a.cfg.Runtime.Snapshot()
	if rAfter.Abandoning {
		s.State = "abandoning"
		s.Abandoning = true
		s.ControllerConnected = false
		return s, nil
	}
	if !rAfter.Running || rAfter.Starting || rAfter.Stopping {
		if (!rAfter.Running && !rAfter.Starting) || rAfter.Stopping {
			s.State = "down"
			s.ControllerConnected = false
		}
		return s, nil
	}
	if lifetime.Err() != nil {
		return s, nil
	}
	if a.cfg.Control != nil {
		s.ControllerConnected = a.cfg.Control.Status().State == control.StateConnected
	} else {
		s.ControllerConnected = rAfter.ControllerConnected
	}
	s.State, s.GateOpen, s.LeaseExpires = "connected", true, v.Installation.LeaseExpiresUnixS
	if !s.ControllerConnected {
		s.State = "offline-lease"
	}
	for _, p := range v.Installation.OwnAddresses {
		s.Addresses = append(s.Addresses, p.String())
	}
	for _, p := range v.Peers {
		peer := lifecycle.StatusPeer{NodeID: p.NodeID, Addresses: []string{}}
		for _, addr := range p.Addresses {
			peer.Addresses = append(peer.Addresses, addr.String())
		}
		if stamp := handshakes[p.NodePublicKey]; !stamp.IsZero() && stamp.Unix() > 0 {
			peer.LastHandshake = stamp.Unix()
		}
		s.Peers = append(s.Peers, peer)
	}
	return s, nil
}

func (a *Adapter) ResolvePeer(ctx context.Context, selector string) (lifecycle.Peer, bool, error) {
	if a == nil || a.cfg.Runtime == nil || a.cfg.Installed == nil || ctx == nil {
		return lifecycle.Peer{}, false, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return lifecycle.Peer{}, false, err
	}
	if len(selector) == 0 || len(selector) > 256 {
		return lifecycle.Peer{}, false, nil
	}
	addr, addrErr := netip.ParseAddr(selector)
	if addrErr != nil && controlproto.ValidateCanonicalUUID(selector) != nil {
		return lifecycle.Peer{}, false, nil
	}
	if addrErr == nil && !validAddress(addr) {
		return lifecycle.Peer{}, false, nil
	}
	v, lifetime := a.active()
	if lifetime == nil {
		return lifecycle.Peer{}, false, nil
	}
	for _, p := range v.Peers {
		if p.NodeID == selector || addrErr == nil && slices.Contains(p.Addresses, addr) {
			if lifetime.Err() != nil {
				return lifecycle.Peer{}, false, nil
			}
			addresses := slices.Clone(p.Addresses)
			if addrErr == nil {
				// ADR-116: an explicit overlay address must not let the
				// lifecycle family selection redirect the probe to another IP.
				addresses = []netip.Addr{addr}
			}
			return lifecycle.Peer{NodeID: p.NodeID, Addresses: addresses, Active: true, MayInitiateEcho: p.MayInitiateEcho}, true, nil
		}
	}
	return lifecycle.Peer{}, false, nil
}

func (a *Adapter) ProbeContext(ctx context.Context, target netip.Addr) (context.Context, error) {
	if a == nil || a.cfg.Runtime == nil || a.cfg.Installed == nil || ctx == nil || ctx.Err() != nil || !validAddress(target) {
		return nil, ping.ErrProbeUnauthorized
	}
	v, lifetime := a.active()
	if lifetime == nil {
		return nil, ping.ErrProbeUnauthorized
	}
	for _, p := range v.Peers {
		if !p.MayInitiateEcho || !slices.Contains(p.Addresses, target) {
			continue
		}
		deadline, _ := lifetime.Deadline()
		deadlineCtx, stopDeadline := context.WithDeadline(ctx, deadline)
		probe, cancel := context.WithCancelCause(deadlineCtx)
		stop := context.AfterFunc(lifetime, func() { cancel(context.Cause(lifetime)) })
		// Both timers and callbacks have an owner and stop when the probe ends.
		context.AfterFunc(probe, func() { stop(); cancel(control.ErrCauseViewRevoked); stopDeadline() })
		if lifetime.Err() != nil || probe.Err() != nil || !time.Now().Before(v.Deadline) {
			cancel(control.ErrCauseViewRevoked)
			return nil, ping.ErrProbeUnauthorized
		}
		return probe, nil
	}
	return nil, ping.ErrProbeUnauthorized
}
