package netmap

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB13_RouterExpiryRemovesRouteAndRules(t *testing.T) {
	ctx := context.Background()
	env := twoPeerSnapshot(5)
	snap := env.GetSnapshot()
	snap.Peers[0].Routes = []string{"192.0.2.0/24"}
	snap.Peers[1].Routes = []string{"198.51.100.0/24"}
	snap.PolicyFilter.InboundRouteRules = []*controlv1.RouteRule{
		{PeerNodeId: soonPeer, DestinationPrefix: "203.0.113.0/24", Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO},
		{PeerNodeId: longPeer, DestinationPrefix: "203.0.113.0/24", Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO},
	}
	snap.PolicyFilter.OutboundRouteRules = []*controlv1.RouteRule{
		{PeerNodeId: soonPeer, DestinationPrefix: "192.0.2.0/24", Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO},
		{PeerNodeId: longPeer, DestinationPrefix: "198.51.100.0/24", Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO},
	}

	r, a, clock := newCaptureReceiver(t)
	if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 5}); err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(ctx, env); err != nil {
		t.Fatal(err)
	}
	clock.Store(1600 - int64(PeerExpiryLead/time.Second))
	if !r.CheckLease(ctx) || len(a.candidates) != 2 {
		t.Fatalf("expired router not removed: %d views", len(a.candidates))
	}

	after := a.candidates[1].EffectiveView
	if len(after.GetPeers()) != 1 || after.GetPeers()[0].GetNodeId() != longPeer || !slices.Equal(after.GetPeers()[0].GetRoutes(), []string{"198.51.100.0/24"}) {
		t.Fatalf("unexpected peers after expiry: %+v", after.GetPeers())
	}
	f := after.GetPolicyFilter()
	if len(f.GetInboundRouteRules()) != 1 || f.GetInboundRouteRules()[0].GetPeerNodeId() != longPeer {
		t.Fatalf("inbound route rules after expiry: %+v", f.GetInboundRouteRules())
	}
	if len(f.GetOutboundRouteRules()) != 1 || f.GetOutboundRouteRules()[0].GetPeerNodeId() != longPeer || f.GetOutboundRouteRules()[0].GetDestinationPrefix() != "198.51.100.0/24" {
		t.Fatalf("outbound route rules after expiry: %+v", f.GetOutboundRouteRules())
	}
}
