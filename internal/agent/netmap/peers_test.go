package netmap

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type peerViewApplier struct{ fail atomic.Bool }

func (a *peerViewApplier) ApplyView(context.Context, CandidateView) error {
	if a.fail.Load() {
		return errors.New("synthetic install failure")
	}
	return nil
}

func (*peerViewApplier) OnIntegrityError(context.Context, error) {}

func peerViewSnapshot() *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{ProtocolMajor: 1,
		NetworkId: "11111111-1111-4111-8111-111111111111", RecipientNodeId: "22222222-2222-4222-8222-222222222222",
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 2000,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{NodeId: "22222222-2222-4222-8222-222222222222", NetworkId: "11111111-1111-4111-8111-111111111111",
				NodePublicKey: bytes.Repeat([]byte{1}, 32), LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				Addresses: []string{"100.64.0.1/32", "fd12::1/128"}, NodeKeyExpiresUnixS: 5000},
			Peers: []*controlv1.PeerView{{NodeId: "33333333-3333-4333-8333-333333333333", NodePublicKey: bytes.Repeat([]byte{2}, 32),
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, AllowedIps: []string{"100.64.0.2/32", "fd12::2/128"},
				NodeKeyExpiresUnixS: 5000, MayInitiateEcho: true}},
		}}}
}

func peerViewReceiver(t *testing.T) (*Receiver, *peerViewApplier, *atomic.Int64) {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(1500)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	env := peerViewSnapshot()
	a := &peerViewApplier{}
	var key [32]byte
	copy(key[:], env.GetSnapshot().GetSelf().GetNodePublicKey())
	r, err := NewReceiver(ReceiverConfig{NetworkID: env.NetworkId, NodeID: env.RecipientNodeId, SelfNodePubKey: key,
		Applier: a, MonoNow: now, WallNow: now})
	if err != nil {
		t.Fatal(err)
	}
	return r, a, clock
}

func TestAB12_AuthorizedPeersCopiedInstalledView(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("uninstalled peers disclosed")
	}
	env := peerViewSnapshot()
	if err := r.HandleNetmap(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	peers := r.AuthorizedPeers()
	if len(peers) != 1 || peers[0].NodeID != "33333333-3333-4333-8333-333333333333" || !peers[0].MayInitiateEcho ||
		peers[0].LeaseExpiresUnixS != 2000 || !bytes.Equal(peers[0].NodePublicKey[:], bytes.Repeat([]byte{2}, 32)) ||
		len(peers[0].Addresses) != 2 || peers[0].Addresses[0] != netip.MustParseAddr("100.64.0.2") || peers[0].Addresses[1] != netip.MustParseAddr("fd12::2") {
		t.Fatal("installed peer projection is incomplete")
	}
	if !slices.Equal(peers[0].EchoAddresses, peers[0].Addresses) {
		t.Fatal("legacy grant did not cover both addresses")
	}
	peers[0].EchoAddresses[0] = netip.Addr{}
	peers[0].Addresses[0] = netip.MustParseAddr("192.0.2.1")
	peers[0].NodePublicKey[0] = 9
	peers[0].NodeID = "changed"
	peers[0].MayInitiateEcho = false
	env.GetSnapshot().Peers[0].AllowedIps[0] = "192.0.2.2/32"
	fresh := r.AuthorizedPeers()
	if !slices.Equal(fresh[0].EchoAddresses, fresh[0].Addresses) || fresh[0].Addresses[0].String() != "100.64.0.2" || fresh[0].NodePublicKey[0] != 2 || fresh[0].NodeID != "33333333-3333-4333-8333-333333333333" || !fresh[0].MayInitiateEcho {
		t.Fatal("caller can mutate installed peer view")
	}
}

func TestAB11AuthorizedPeersEchoFamily(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	if _, err := r.BuildSubscribeRequest(t.Context(), controlproto.ProtocolVersion{Major: 1, Minor: 2}); err != nil {
		t.Fatal(err)
	}
	env := peerViewSnapshot()
	env.ProtocolMinor = 2
	p := env.GetSnapshot().Peers[0]
	p.MayInitiateEcho = false
	env.GetSnapshot().PolicyFilter = &controlv1.PolicyFilter{
		InboundRules: []*controlv1.PolicyRule{{PeerNodeId: p.NodeId, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO}},
		OutboundRules: []*controlv1.PolicyRule{
			{PeerNodeId: p.NodeId, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_UDP, DestinationPorts: []*controlv1.PortRange{{FromPort: 53, ToPort: 53}}},
			{PeerNodeId: p.NodeId, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV6, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO},
		},
	}
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		peers := r.AuthorizedPeers()
		if len(peers) != 1 || !slices.Equal(peers[0].EchoAddresses, []netip.Addr{netip.MustParseAddr("fd12::2")}) {
			t.Fatal("outbound echo did not stay confined to IPv6")
		}
		peers[0].EchoAddresses[0] = peers[0].Addresses[0]
	}
}

func TestAB12_AuthorizedPeersRevocationAndRejection(t *testing.T) {
	for _, kind := range []string{"remove", "echo-revoke", "malformed", "identity", "conflict", "apply-failure", "detach", "self-disabled"} {
		t.Run(kind, func(t *testing.T) {
			r, a, _ := peerViewReceiver(t)
			ctx := context.Background()
			if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
				t.Fatal(err)
			}
			env := peerViewSnapshot()
			env.Seq, env.PolicyRevision = 2, 2
			wantError := true
			switch kind {
			case "remove":
				env.BaseSeq, env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 1, 0, 0
				env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{RemovePeerIds: []string{"33333333-3333-4333-8333-333333333333"}, FilterUpdate: &controlv1.InboundFilterUpdate{ReplaceAll: true}}}
				wantError = false
			case "echo-revoke":
				env.GetSnapshot().Peers[0].MayInitiateEcho = false
				wantError = false
			case "malformed":
				env.ProtocolMajor = 99
			case "identity":
				env.RecipientNodeId = "44444444-4444-4444-8444-444444444444"
			case "conflict":
				env.Seq, env.PolicyRevision = 1, 1
				env.GetSnapshot().Peers[0].MayInitiateEcho = false
			case "apply-failure":
				a.fail.Store(true)
			case "detach":
				r.Detach()
			case "self-disabled":
				env.GetSnapshot().Self.LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
			}
			if kind != "detach" {
				if err := r.HandleNetmap(ctx, env); (err != nil) != wantError {
					t.Fatalf("unexpected apply result: %v", err)
				}
			}
			got := r.AuthorizedPeers()
			if kind == "echo-revoke" {
				if len(got) != 1 || got[0].MayInitiateEcho || len(got[0].EchoAddresses) != 0 {
					t.Fatal("echo permission survived revocation or reciprocal peer disappeared")
				}
			} else if len(got) != 0 {
				t.Fatal("invalidated peers disclosed")
			}
		})
	}
}

func TestAB13_AuthorizedPeersExpireBeforeMonitorTick(t *testing.T) {
	for _, expiry := range []int64{5000, 1850} {
		t.Run(time.Unix(expiry, 0).String(), func(t *testing.T) {
			r, _, clock := peerViewReceiver(t)
			env := peerViewSnapshot()
			env.GetSnapshot().Peers[0].NodeKeyExpiresUnixS = expiry
			if err := r.HandleNetmap(context.Background(), env); err != nil {
				t.Fatal(err)
			}
			cutoff := int64(2000)
			if expiry == 1850 {
				cutoff = 1550
			}
			clock.Store(cutoff - 1)
			if len(r.AuthorizedPeers()) != 1 {
				t.Fatal("valid peer expired early")
			}
			clock.Store(cutoff)
			if len(r.AuthorizedPeers()) != 0 {
				t.Fatal("expired peer disclosed before lease monitor ran")
			}
			clock.Store(1500)
			if len(r.AuthorizedPeers()) != 0 {
				t.Fatal("clock rewind revived expired peer view")
			}
		})
	}
}

func TestAB12_AuthorizedPeersRecoverOnlyAfterFreshSnapshot(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	ctx := context.Background()
	if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
		t.Fatal(err)
	}
	bad := peerViewSnapshot()
	bad.ProtocolMajor = 99
	if err := r.HandleNetmap(ctx, bad); err == nil {
		t.Fatal("malformed update accepted")
	}
	if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("duplicate revived rejected view")
	}
	fresh := peerViewSnapshot()
	fresh.Seq = 2
	if err := r.HandleNetmap(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedPeers()) != 1 {
		t.Fatal("fresh authenticated installation did not restore peers")
	}
	r.Detach()
	delta := peerViewSnapshot()
	delta.Seq, delta.BaseSeq, delta.PolicyRevision = 3, 2, 2
	delta.LeaseIssuedUnixS, delta.LeaseExpiresUnixS = 0, 0
	delta.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
		RemovePeerIds: []string{"33333333-3333-4333-8333-333333333333"},
		FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
	}}
	if err := r.HandleNetmap(ctx, delta); !errors.Is(err, ErrSequenceDivergence) {
		t.Fatalf("delta after detach: %v", err)
	}
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("delta after detach revived peers")
	}
}

func TestAB12_AuthorizedPeersConcurrentApplyAndDetach(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	var readers sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				peers := r.AuthorizedPeers()
				if len(peers) > 1 || (len(peers) == 1 && (len(peers[0].Addresses) != 2 || !peers[0].MayInitiateEcho)) {
					t.Error("partial installed view observed")
					return
				}
				if len(peers) == 1 {
					peers[0].Addresses[0] = netip.Addr{}
				}
			}
		})
	}
	for range 100 {
		if err := r.HandleNetmap(context.Background(), peerViewSnapshot()); err != nil {
			t.Error(err)
			break
		}
		r.Detach()
	}
	close(stop)
	readers.Wait()
	if len(r.AuthorizedPeers()) != 0 {
		t.Fatal("peers survived final detach")
	}
}

// AB-11: a ping rule counts for its own peer, family and direction only.
func TestAB11_EchoAddressesFollowTheirOwnRule(t *testing.T) {
	const self, other = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	v4, v6 := netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd12::2")
	rule := func(peer string, family controlv1.AddressFamily, protocol controlv1.RuleProtocol) *controlv1.PolicyRule {
		return &controlv1.PolicyRule{PeerNodeId: peer, Family: family, Protocol: protocol}
	}
	const (
		ip4, ip6  = controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, controlv1.AddressFamily_ADDRESS_FAMILY_IPV6
		echo, tcp = controlv1.RuleProtocol_RULE_PROTOCOL_ECHO, controlv1.RuleProtocol_RULE_PROTOCOL_TCP
	)
	for name, tc := range map[string]struct {
		filter *controlv1.PolicyFilter
		want   []netip.Addr
	}{
		"one family":      {&controlv1.PolicyFilter{OutboundRules: []*controlv1.PolicyRule{rule(self, ip6, echo)}}, []netip.Addr{v6}},
		"another peer":    {&controlv1.PolicyFilter{OutboundRules: []*controlv1.PolicyRule{rule(other, ip4, echo)}}, nil},
		"other protocol":  {&controlv1.PolicyFilter{OutboundRules: []*controlv1.PolicyRule{rule(self, ip4, tcp)}}, nil},
		"other direction": {&controlv1.PolicyFilter{InboundRules: []*controlv1.PolicyRule{rule(self, ip4, echo)}}, nil},
		"empty policy":    {&controlv1.PolicyFilter{}, nil},
		"no policy":       {nil, []netip.Addr{v4, v6}},
	} {
		// The old value and the flag must not survive a policy.
		p := AuthorizedPeer{NodeID: self, Addresses: []netip.Addr{v4, v6}, EchoAddresses: []netip.Addr{v4}, MayInitiateEcho: true}
		p.SetEchoAddresses(tc.filter)
		if !slices.Equal(p.EchoAddresses, tc.want) {
			t.Errorf("%s: %v, want %v", name, p.EchoAddresses, tc.want)
		}
	}
}
