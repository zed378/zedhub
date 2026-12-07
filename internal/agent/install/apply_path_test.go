package install

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/wg"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// Only the host boundary is substituted; the receiver, admission compiler and
// installer execute their real validation and barrier logic (AB-11/12/13).
type pathFilter struct {
	fakeFilter
	policy admission.FilterPolicy
	live   bool
}

func (f *pathFilter) ReplaceSets(ctx context.Context, p admission.FilterPolicy) error {
	if f.open {
		return errors.New("policy replacement while gate open")
	}
	if err := f.fakeFilter.ReplaceSets(ctx, p); err != nil {
		return err
	}
	f.policy, f.live = p, false
	return nil
}

type pathDevice struct {
	fakeDevice
	spec wg.DeviceSpec
}

func (d *pathDevice) Apply(ctx context.Context, s wg.DeviceSpec) error {
	if d.open {
		return errors.New("peer replacement while gate open")
	}
	if err := d.fakeDevice.Apply(ctx, s); err != nil {
		return err
	}
	d.spec = s
	return nil
}

type pathApplier struct{ installer *Installer }

func (a pathApplier) OnIntegrityError(ctx context.Context, _ error) {
	_ = a.installer.CloseGateOnExpiry(ctx)
}

func (a pathApplier) ApplyView(ctx context.Context, c agentnetmap.CandidateView) error {
	s := c.EffectiveView
	v := admission.View{
		NetworkID: s.GetSelf().GetNetworkId(), RecipientNodeID: s.GetSelf().GetNodeId(),
		HistoryEpoch: c.HistoryEpoch, Seq: c.Seq, PolicyRevision: c.PolicyRevision,
		IsSnapshot: c.IsSnapshot, AuthDigest: c.AuthDigest, EnvelopeDigest: c.EnvelopeDigest,
		MonotonicDeadline: c.MonotonicDeadline,
		Self: admission.SelfConfig{NetworkID: s.GetSelf().GetNetworkId(), NodeID: s.GetSelf().GetNodeId(),
			LifecycleState:      admission.NodeLifecycleState(s.GetSelf().GetLifecycleState()),
			NodePublicKey:       [32]byte(s.GetSelf().GetNodePublicKey()),
			NodeKeyExpiresUnixS: s.GetSelf().GetNodeKeyExpiresUnixS()},
	}
	if c.IsSnapshot {
		v.LeaseIssuedUnixS, v.LeaseExpiresUnixS = c.LeaseIssuedUnixS, c.LeaseExpiresUnixS
	} else {
		v.BaseSeq = c.Seq - 1
	}
	for _, p := range s.GetSelf().GetAddresses() {
		v.Self.Addresses = append(v.Self.Addresses, netip.MustParsePrefix(p))
	}
	for _, p := range s.GetPeers() {
		peer := admission.PeerConfig{NodeID: p.GetNodeId(), NodePublicKey: [32]byte(p.GetNodePublicKey()),
			LifecycleState: admission.NodeLifecycleState(p.GetLifecycleState()), NodeKeyExpiresUnixS: p.GetNodeKeyExpiresUnixS(), MayInitiateEcho: p.GetMayInitiateEcho()}
		for _, ip := range p.GetAllowedIps() {
			peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix(ip))
		}
		for _, ep := range p.GetEndpoints() {
			peer.Endpoints = append(peer.Endpoints, netip.MustParseAddrPort(ep))
		}
		v.Peers = append(v.Peers, peer)
	}
	for _, g := range s.GetInboundGrants() {
		grant := admission.InboundGrant{GrantID: g.GetGrantId(), SourceNodeID: g.GetSourceNodeId()}
		for _, ip := range g.GetSourceIps() {
			grant.SourceIPs = append(grant.SourceIPs, netip.MustParsePrefix(ip))
		}
		v.InboundGrants = append(v.InboundGrants, grant)
	}
	return a.installer.Apply(ctx, v, [32]byte{2})
}

func pathSnapshot() *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: "11111111-1111-4111-8111-111111111111", RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 2000,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111", LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey: append([]byte{1}, make([]byte, 31)...), Addresses: []string{"100.64.0.1/32", "fd12::1/128"}, NodeKeyExpiresUnixS: 5000},
			Peers: []*controlv1.PeerView{{NodeId: "33333333-3333-4333-8333-333333333333", NodePublicKey: bytes.Repeat([]byte{2}, 32), LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				AllowedIps: []string{"100.64.0.2/32", "fd12::2/128"}, NodeKeyExpiresUnixS: 5000, MayInitiateEcho: true}},
			InboundGrants: []*controlv1.InboundEchoGrant{{GrantId: "grant", SourceNodeId: "33333333-3333-4333-8333-333333333333", SourceIps: []string{"100.64.0.2/32", "fd12::2/128"}}},
		}}}
}

func pathReceiver(t *testing.T, h *harness) (*agentnetmap.Receiver, *Installer, *pathFilter, *pathDevice, *fakeClock) {
	t.Helper()
	i, _ := setup(t, h)
	f, d := &pathFilter{fakeFilter: fakeFilter{h}}, &pathDevice{fakeDevice: fakeDevice{h}}
	i.filter, i.dataplane = f, d
	clock := i.clock.(*fakeClock)
	env := pathSnapshot()
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: [32]byte{1}, InitialRevisionFloor: i.Status().RevisionFloor,
		Applier: pathApplier{i}, MonoNow: clock.NowMono, WallNow: clock.NowWall})
	if err != nil {
		t.Fatal(err)
	}
	return r, i, f, d, clock
}

func pathRevoke() *controlv1.NetmapEnvelope {
	e := pathSnapshot()
	e.Seq, e.BaseSeq, e.PolicyRevision = 2, 1, 2
	e.LeaseIssuedUnixS, e.LeaseExpiresUnixS = 0, 0
	e.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{RemovePeerIds: []string{"33333333-3333-4333-8333-333333333333"}, FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}}}
	return e
}

func TestAB11_AB12_ApplyPathRevocation(t *testing.T) {
	ctx := context.Background()
	h := &harness{}
	r, i, f, d, _ := pathReceiver(t, h)
	if err := r.HandleNetmap(ctx, pathSnapshot()); err != nil {
		t.Fatal(err)
	}
	if len(d.spec.Peers) != 1 || len(f.policy.GrantOut4) != 1 || len(f.policy.GrantIn6) != 1 {
		t.Fatal("initial dual-stack permission missing")
	}
	f.live = true
	h.events = nil
	if err := r.HandleNetmap(ctx, pathRevoke()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.events, []string{"close", "pending", "replace", "apply", "verify-filter", "verify-device", "commit", "open"}) {
		t.Fatalf("revocation barrier: %v", h.events)
	}
	if !i.Status().GateOpen || f.live || len(d.spec.Peers) != 0 || len(f.policy.Peer4)+len(f.policy.Peer6)+len(f.policy.GrantIn4)+len(f.policy.GrantIn6)+len(f.policy.GrantOut4)+len(f.policy.GrantOut6) != 0 {
		t.Fatal("revocation retained peer, grant or live state")
	}
}

func TestAB12_ApplyPathVisibilityDoesNotGrantInitiation(t *testing.T) {
	h := &harness{}
	r, _, f, d, _ := pathReceiver(t, h)
	e := pathSnapshot()
	e.GetSnapshot().Peers[0].MayInitiateEcho = false
	e.GetSnapshot().InboundGrants = nil
	if err := r.HandleNetmap(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if len(d.spec.Peers) != 1 || d.spec.Peers[0].NodeID != "33333333-3333-4333-8333-333333333333" ||
		!reflect.DeepEqual(d.spec.Peers[0].AllowedIPs, []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd12::2/128")}) {
		t.Fatal("installed peers or AllowedIPs escaped the materialized view")
	}
	if len(f.policy.GrantIn4)+len(f.policy.GrantIn6)+len(f.policy.GrantOut4)+len(f.policy.GrantOut6) != 0 {
		t.Fatal("reciprocal visibility created packet permission")
	}
	// A recipient with no disclosed peers must get no WireGuard peer or grant
	// inferred from a previous recipient's view (ADR-029, AB-12).
	h = &harness{}
	r, _, f, d, _ = pathReceiver(t, h)
	e.GetSnapshot().Peers = nil
	if err := r.HandleNetmap(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if len(d.spec.Peers)+len(f.policy.Peer4)+len(f.policy.Peer6) != 0 {
		t.Fatal("empty view disclosed another peer")
	}
}

func TestAB11_ApplyPathRevocationFailureStaysClosed(t *testing.T) {
	for _, step := range []string{"close", "pending", "replace", "apply", "verify-filter", "verify-device", "commit", "open"} {
		t.Run(step, func(t *testing.T) {
			h := &harness{}
			r, i, _, _, _ := pathReceiver(t, h)
			if err := r.HandleNetmap(context.Background(), pathSnapshot()); err != nil {
				t.Fatal(err)
			}
			h.fail = step
			if err := r.HandleNetmap(context.Background(), pathRevoke()); err == nil {
				t.Fatal("injected failure accepted")
			}
			if h.open || i.Status().GateOpen || r.Status().Seq != 1 {
				t.Fatal("failed revocation opened path or advanced receiver")
			}
		})
	}
}

func TestAB13_ApplyPathLeaseAndRestart(t *testing.T) {
	ctx := context.Background()
	h := &harness{}
	r, i, _, _, clock := pathReceiver(t, h)
	if err := r.HandleNetmap(ctx, pathSnapshot()); err != nil {
		t.Fatal(err)
	}
	clock.now = time.Unix(2000, 0)
	if r.CheckLease(ctx) || h.open || i.Status().GateOpen {
		t.Fatal("expired receiver lease retained path")
	}
	r, i, _, _, _ = pathReceiver(t, h)
	if h.open || i.Status().HasActiveSessionSnapshot {
		t.Fatal("restart reopened committed disk state")
	}
	if err := r.HandleNetmap(ctx, pathRevoke()); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		t.Fatalf("restart delta: %v", err)
	}
	fresh := pathSnapshot()
	fresh.HistoryEpoch = 2
	if err := r.HandleNetmap(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if !h.open || !i.Status().HasActiveSessionSnapshot {
		t.Fatal("fresh authenticated snapshot failed to reconcile")
	}
}

func TestAB13_ApplyPathSlowClockPeerKeyCutoff(t *testing.T) {
	h := &harness{}
	r, i, _, _, clock := pathReceiver(t, h)
	clock.now = time.Unix(500, 0)
	e := pathSnapshot()
	e.GetSnapshot().Peers[0].NodeKeyExpiresUnixS = 1400
	if err := r.HandleNetmap(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	clock.now = time.Unix(600, 0)
	// Controller issue=1000, peer cutoff=1100: authority lasts at most 100s,
	// even though the local wall clock is 500s slow (ADR-045, AB-13).
	if open, err := i.CheckLease(context.Background()); err != nil || open || h.open {
		t.Fatalf("slow clock extended peer authority: open=%v err=%v", open, err)
	}
}
