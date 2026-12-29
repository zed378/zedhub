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

// AB-13: an exit whose key ends loses its rules, and a changed local choice
// installs the same view again without renewing its lease.
func TestAB13_ExitExpiryAndReinstall(t *testing.T) {
	ctx := context.Background()
	env := twoPeerSnapshot(6)
	exits := []*controlv1.PolicyRule{echoRule(soonPeer), echoRule(longPeer)}
	env.GetSnapshot().PolicyFilter.InboundExitRules = exits
	env.GetSnapshot().PolicyFilter.OutboundExitRules = exits
	r, a, clock := newCaptureReceiver(t)
	if err := r.Reinstall(ctx); err != nil || len(a.candidates) != 0 {
		t.Fatal("reinstalled without a view")
	}
	if _, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 6}); err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(ctx, env); err != nil {
		t.Fatal(err)
	}
	if err := r.Reinstall(ctx); err != nil || len(a.candidates) != 2 {
		t.Fatalf("view not installed again: %v, %d views", err, len(a.candidates))
	}
	first, again := a.candidates[0], a.candidates[1]
	if !again.PeerExpiry || again.IsSnapshot || again.EnvelopeDigest != first.EnvelopeDigest || !again.MonotonicDeadline.Equal(first.MonotonicDeadline) ||
		len(again.EffectiveView.GetPolicyFilter().GetOutboundExitRules()) != 2 {
		t.Fatalf("unexpected view: %+v", again)
	}
	clock.Store(1600 - int64(PeerExpiryLead/time.Second))
	if !r.CheckLease(ctx) || len(a.candidates) != 3 {
		t.Fatal("expired exit not removed")
	}
	f := a.candidates[2].EffectiveView.GetPolicyFilter()
	if len(f.GetInboundExitRules()) != 1 || len(f.GetOutboundExitRules()) != 1 || f.GetOutboundExitRules()[0].GetPeerNodeId() != longPeer {
		t.Fatalf("exit rules after expiry: %+v", f)
	}
	r.applier = &failingApplier{captureCandidateApplier: a}
	if err := r.Reinstall(ctx); err == nil || r.AuthorizedPeers() != nil || len(a.integrity) != 1 {
		t.Fatal("a failed reinstall left the view in use")
	}
	clock.Store(5000)
	if err := r.Reinstall(ctx); err != nil {
		t.Fatal(err)
	}
}
