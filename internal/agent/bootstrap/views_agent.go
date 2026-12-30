//go:build linux || windows || darwin

package bootstrap

import (
	"context"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/agent/adapters"
	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/agentmetrics"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/ping"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/wg"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type installBarrier interface {
	Apply(context.Context, admission.View, [32]byte) error
	CloseGateOnExpiry(context.Context) error
	Status() install.Status
}

// installedApplier is called under the receiver's serialized apply owner. It
// never calls Receiver.Detach here: that would reenter its mutex (U150).
type installedApplier struct {
	installer installBarrier
	views     *adapters.Views
	machine   [32]byte
	local     admission.LocalIdentity
	// managed names the peers whose path the agent chooses. It is called just
	// before an install, so that removed peers lose their path first.
	managed func(agentnetmap.CandidateView) map[string]bool
}

func (a installedApplier) OnIntegrityError(ctx context.Context, _ error) {
	a.views.Detach()
	_ = a.installer.CloseGateOnExpiry(ctx)
}
func (a installedApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	a.views.Detach()
	v, peers, deadline, err := materialize(c, a.local)
	if err != nil {
		return err
	}
	if a.managed != nil {
		managed := a.managed(c)
		for i := range v.Peers {
			v.Peers[i].PathManaged = managed[v.Peers[i].NodeID]
		}
	}
	if err := a.installer.Apply(ctx, v, a.machine); err != nil {
		return err
	}
	// ADR-055/099: publish only the installer-confirmed generation, with a
	// monotonic deadline computed before the potentially blocking barrier.
	status := a.installer.Status()
	view := adapters.InstalledView{Installation: status, Peers: peers, Deadline: deadline, Netmap: agentnetmap.StatusSnapshot{HasInstalled: true, HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision, LeaseExpiresUnixS: c.LeaseExpiresUnixS}, KeyExpiresUnixS: v.Self.NodeKeyExpiresUnixS, DNSDomain: dnsDomain(c.EffectiveView.GetDnsConfig())}
	if err := a.views.Publish(view); err != nil {
		_ = a.installer.CloseGateOnExpiry(ctx)
		return ErrStartup
	}
	return nil
}

// materialize follows daemon.viewApplier's existing P1 conversion; bootstrap
// additionally projects the same verified generation for local adapters.
func materialize(c agentnetmap.CandidateView, local admission.LocalIdentity) (admission.View, []agentnetmap.AuthorizedPeer, time.Time, error) {
	s := c.EffectiveView
	if s == nil || controlproto.ValidateStrictP1SnapshotForVersion(s, local.NetworkID, local.NodeID, c.ProtocolMinor) != nil {
		return admission.View{}, nil, time.Time{}, ErrStartup
	}
	v := admission.View{NetworkID: local.NetworkID, RecipientNodeID: local.NodeID, HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision, IsSnapshot: c.IsSnapshot, EnvelopeDigest: c.EnvelopeDigest, AuthDigest: c.AuthDigest}
	v.MonotonicDeadline, v.BaseDeadline, v.PeerExpiry = c.MonotonicDeadline, c.BaseDeadline, c.PeerExpiry
	if c.IsSnapshot {
		v.LeaseIssuedUnixS = c.LeaseIssuedUnixS
		v.LeaseExpiresUnixS = c.LeaseExpiresUnixS
	} else {
		// ADR-045/051: retained snapshot lease metadata is for projections;
		// admission requires a delta to carry no lease timestamps (P1-10).
		if c.Seq == 0 {
			return v, nil, time.Time{}, ErrStartup
		}
		v.BaseSeq = c.Seq - 1
	}
	self := s.GetSelf()
	v.Self = admission.SelfConfig{NodeID: self.GetNodeId(), NetworkID: self.GetNetworkId(), LifecycleState: nodeLifecycle(self.GetLifecycleState()), NodeKeyExpiresUnixS: self.GetNodeKeyExpiresUnixS()}
	copy(v.Self.NodePublicKey[:], self.GetNodePublicKey())
	var err error
	v.Policy, err = daemon.PolicyFromFilter(s.GetPolicyFilter())
	if err != nil {
		return admission.View{}, nil, time.Time{}, ErrStartup
	}
	v.Self.Addresses, err = hostPrefixes(self.GetAddresses())
	if err != nil {
		return v, nil, time.Time{}, err
	}
	// Preserve the receiver's unextended snapshot deadline across deltas. Key
	// cutoffs can shorten it, never extend it (ADR-045, AB-13).
	deadline := c.MonotonicDeadline
	peers := make([]agentnetmap.AuthorizedPeer, 0, len(s.GetPeers()))
	for _, p := range s.GetPeers() {
		peer := admission.PeerConfig{NodeID: p.GetNodeId(), LifecycleState: nodeLifecycle(p.GetLifecycleState()), NodeKeyExpiresUnixS: p.GetNodeKeyExpiresUnixS(), MayInitiateEcho: p.GetMayInitiateEcho()}
		copy(peer.NodePublicKey[:], p.GetNodePublicKey())
		peer.AllowedIPs, err = hostPrefixes(p.GetAllowedIps())
		if err != nil {
			return v, nil, time.Time{}, err
		}
		if peer.Routes, err = hostPrefixes(p.GetRoutes()); err != nil {
			return v, nil, time.Time{}, err
		}
		for _, raw := range p.GetEndpoints() {
			ep, err := netip.ParseAddrPort(raw)
			if err != nil {
				return v, nil, time.Time{}, ErrStartup
			}
			peer.Endpoints = append(peer.Endpoints, ep)
		}
		v.Peers = append(v.Peers, peer)
		visible := agentnetmap.AuthorizedPeer{NodeID: peer.NodeID, Name: p.GetNodeName(), NodePublicKey: peer.NodePublicKey, MayInitiateEcho: peer.MayInitiateEcho, LeaseExpiresUnixS: c.LeaseExpiresUnixS}
		for _, prefix := range peer.AllowedIPs {
			visible.Addresses = append(visible.Addresses, prefix.Addr())
		}
		visible.SetEchoAddresses(s.GetPolicyFilter())
		peers = append(peers, visible)
	}
	for _, g := range s.GetInboundGrants() {
		ips, err := hostPrefixes(g.GetSourceIps())
		if err != nil {
			return v, nil, time.Time{}, err
		}
		v.InboundGrants = append(v.InboundGrants, admission.InboundGrant{GrantID: g.GetGrantId(), SourceNodeID: g.GetSourceNodeId(), SourceIPs: ips})
	}
	return v, peers, deadline, nil
}

// dnsDomain is the domain of the peer names, or empty while DNS is off.
func dnsDomain(cfg *controlv1.DnsConfig) string {
	if cfg == nil {
		return ""
	}
	return cfg.GetNetworkName() + "." + cfg.GetBaseDomain()
}

func hostPrefixes(raw []string) ([]netip.Prefix, error) {
	result := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, ErrStartup
		}
		result = append(result, p)
	}
	return result, nil
}
func nodeLifecycle(s controlv1.NodeLifecycleState) admission.NodeLifecycleState {
	switch s {
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE:
		return admission.LifecycleActive
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_PENDING:
		return admission.LifecyclePending
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED:
		return admission.LifecycleDisabled
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_EXPIRED:
		return admission.LifecycleExpired
	case controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED:
		return admission.LifecycleRemoved
	default:
		return admission.LifecycleUnspecified
	}
}

type localViews struct {
	rekey     *rekey
	slot      *sessionSlot
	managed   adapters.RuntimeSource
	dataplane hostDataplane
	exits     *exitService
	metrics   *agentmetrics.Metrics
}

// peerPaths reads the path that the WireGuard bind uses, not what probes found
// (P2-10 section 08).
type peerPaths struct{ dataplane any }

func (p peerPaths) PeerPath(key [32]byte) (string, bool) {
	source, ok := p.dataplane.(muxBindSource)
	if !ok {
		return "", false
	}
	bind := source.MuxBind()
	if bind == nil {
		return "", false
	}
	choice, managed := bind.PeerPath(key)
	if !managed {
		return "", false
	}
	switch choice.Kind {
	case wg.PathDirect:
		return localapi.PathDirect, true
	case wg.PathRelay:
		return localapi.PathRelay, true
	default:
		return localapi.PathNone, true
	}
}

func (v *localViews) adapter() (*adapters.Adapter, error) {
	s := v.slot.get()
	if s == nil {
		return nil, adapters.ErrUnavailable
	}
	return adapters.New(adapters.Config{NodeID: s.record.NodeID, NetworkID: s.record.NetworkID, Runtime: v.managed, Control: s.control, Installed: s.views, Handshakes: v.dataplane, Paths: peerPaths{v.dataplane}})
}
func (v *localViews) Status(ctx context.Context) (lifecycle.Status, error) {
	a, err := v.adapter()
	if err != nil {
		if err := ctx.Err(); err != nil {
			return lifecycle.Status{}, err
		}
		status := lifecycle.Status{State: "down", Addresses: []string{}, Peers: []lifecycle.StatusPeer{}}
		v.exits.fill(&status)
		return status, nil
	}
	status, err := a.Status(ctx)
	if err == nil && v.rekey != nil {
		// Only a hint for the user: an unreadable directory shows up elsewhere.
		status.KeyChangePending, _ = v.rekey.Staged()
	}
	if s := v.slot.get(); err == nil && s != nil {
		status.InterfaceName = adapterName(v.dataplane, "")()
		status.DNSState, status.DNSBaseDomain = s.dns.status()
		s.subnets.fill(&status)
		v.exits.fill(&status)
	}
	return status, err
}

func (v *localViews) Metrics(ctx context.Context) (string, error) {
	status, err := v.Status(ctx)
	if err != nil {
		return "", err
	}
	return string(v.metrics.Text(metricsSnapshot(status))), nil
}

func metricsSnapshot(status lifecycle.Status) agentmetrics.Snapshot {
	s := agentmetrics.Snapshot{Connected: status.ControllerConnected, GateOpen: status.GateOpen}
	for _, p := range status.Peers {
		switch p.Path {
		case localapi.PathDirect:
			s.Direct++
		case localapi.PathRelay:
			s.Relay++
		default:
			s.None++
		}
	}
	return s
}

func (v *localViews) Netcheck(ctx context.Context) (localapi.NetcheckResult, error) {
	status, err := v.Status(ctx)
	if err != nil {
		return localapi.NetcheckResult{}, err
	}
	s := v.slot.get()
	if s == nil || !status.GateOpen {
		return localapi.NetcheckResult{}, agentruntime.ErrNotConnected
	}
	return netcheck(ctx, netcheckSources{
		discovery: s.discovery,
		mapping:   s.ports.current,
		home:      s.paths.selector.Current,
		homeUp:    s.paths.manager.HomeConnected,
		connected: func() bool { return s.control.Status().State == control.StateConnected },
	})
}
func (v *localViews) ResolvePeer(ctx context.Context, selector string) (lifecycle.Peer, bool, error) {
	a, err := v.adapter()
	if err != nil {
		return lifecycle.Peer{}, false, nil
	}
	return a.ResolvePeer(ctx, selector)
}
func (v *localViews) ProbeContext(ctx context.Context, target netip.Addr) (context.Context, error) {
	a, err := v.adapter()
	if err != nil {
		return nil, ping.ErrProbeUnauthorized
	}
	return a.ProbeContext(ctx, target)
}
