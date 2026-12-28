package daemon

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestViewMappingPreservesRoutesAndRouteRules(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	const peer = "33333333-3333-4333-8333-333333333333"
	b := new(captureBarrier)
	a := viewApplier{installer: b, local: admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}}
	key := make([]byte, 32)
	key[0] = 1
	peerKey := make([]byte, 32)
	peerKey[0] = 2

	s := &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{
			NodeId: node, NetworkId: network, NodePublicKey: key,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			Addresses:           []string{"100.64.0.1/32", "fd00::1/128"},
			NodeKeyExpiresUnixS: 2000000000,
		},
		Peers: []*controlv1.PeerView{{
			NodeId: peer, NodePublicKey: peerKey,
			AllowedIps:          []string{"100.64.0.2/32", "fd00::2/128"},
			Routes:              []string{"192.0.2.0/24", "2001:db8:50::/48"},
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: 2000000000,
		}},
		PolicyFilter: &controlv1.PolicyFilter{
			InboundRouteRules: []*controlv1.RouteRule{{
				PeerNodeId:        peer,
				DestinationPrefix: "198.51.100.0/24",
				Protocol:          controlv1.RuleProtocol_RULE_PROTOCOL_TCP,
				DestinationPorts:  []*controlv1.PortRange{{FromPort: 8000, ToPort: 8010}},
			}},
			OutboundRouteRules: []*controlv1.RouteRule{
				{
					PeerNodeId:        peer,
					DestinationPrefix: "192.0.2.0/24",
					Protocol:          controlv1.RuleProtocol_RULE_PROTOCOL_ECHO,
				},
				{
					PeerNodeId:        peer,
					DestinationPrefix: "2001:db8:50::/48",
					Protocol:          controlv1.RuleProtocol_RULE_PROTOCOL_ECHO,
				},
			},
		},
	}
	c := agentnetmap.CandidateView{EffectiveView: s, ProtocolMinor: 5, HistoryEpoch: 1, Seq: 2, PolicyRevision: 3}
	if err := a.ApplyView(context.Background(), c); err != nil {
		t.Fatalf("ApplyView failed: %v", err)
	}
	wantRoutes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:50::/48")}
	if !slices.Equal(b.view.Peers[0].Routes, wantRoutes) {
		t.Fatalf("Routes = %v, want %v", b.view.Peers[0].Routes, wantRoutes)
	}
	wantIn := []admission.RouteRule{{
		PeerNodeID:  peer,
		Destination: netip.MustParsePrefix("198.51.100.0/24"),
		Protocol:    admission.RuleTCP,
		Ports:       []admission.PortRange{{From: 8000, To: 8010}},
	}}
	wantOut := []admission.RouteRule{
		{
			PeerNodeID:  peer,
			Destination: netip.MustParsePrefix("192.0.2.0/24"),
			Protocol:    admission.RuleEcho,
		},
		{
			PeerNodeID:  peer,
			Destination: netip.MustParsePrefix("2001:db8:50::/48"),
			Protocol:    admission.RuleEcho,
		},
	}
	if !reflect.DeepEqual(b.view.Policy.InboundRoutes, wantIn) || !reflect.DeepEqual(b.view.Policy.OutboundRoutes, wantOut) {
		t.Fatalf("route rules altered: in=%+v out=%+v", b.view.Policy.InboundRoutes, b.view.Policy.OutboundRoutes)
	}
}
