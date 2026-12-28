package netmap

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ADR-216: an agent before 1.6 gets the rest of its view, but no exit rule and no
// peer that it would know only through one.
func TestAB10_ExitsByVersion(t *testing.T) {
	web := []store.PortSpan{{From: 443, To: 443}}
	any4 := store.PeerPermission{Protocol: "tcp", Ports: web}
	lan := netip.MustParsePrefix("192.0.2.0/24")
	mixed := store.PeerSnapshot{
		Outbound: []store.PeerPermission{any4}, ExitsOut: []store.PeerPermission{any4},
		RoutesOut: []store.RoutePermission{{Destination: lan, Protocol: "tcp", Ports: web}}, Routes: []netip.Prefix{lan},
	}
	onlyExit := store.PeerSnapshot{ExitsIn: []store.PeerPermission{any4}}
	in := policyInput(t, mixed, onlyExit)
	for _, minor := range []uint32{2, 5, 6} {
		v, err := compileSnapshotViewForVersion(in, 500, minor)
		if err != nil {
			t.Fatal(err)
		}
		if err := controlproto.ValidateStrictP1SnapshotForVersion(v, v.GetSelf().GetNetworkId(), v.GetSelf().GetNodeId(), minor); err != nil {
			t.Errorf("1.%d: %v", minor, err)
		}
		f := v.GetPolicyFilter()
		if minor < controlproto.ExitNodesMinor {
			if controlproto.HasExits(f) || len(v.Peers) != 1 || len(f.GetOutboundRules()) != 1 {
				t.Errorf("1.%d: %+v", minor, v)
			}
			continue
		}
		if len(v.Peers) != 2 || len(f.GetOutboundExitRules()) != 1 || len(f.GetInboundExitRules()) != 1 ||
			f.GetOutboundExitRules()[0].GetPeerNodeId() != v.Peers[0].GetNodeId() || f.GetInboundExitRules()[0].GetPeerNodeId() != v.Peers[1].GetNodeId() {
			t.Errorf("1.6: %+v", v)
		}
		// Hard rule 6: the default route is never among the addresses of a peer.
		for _, p := range v.Peers {
			for _, a := range append(p.GetAllowedIps(), p.GetRoutes()...) {
				if netip.MustParsePrefix(a).Bits() == 0 {
					t.Errorf("peer %s has the default route", p.GetNodeId())
				}
			}
		}
	}
	in.PolicyActive = false
	if v, err := compileSnapshotViewForVersion(in, 500, 6); err != nil || controlproto.HasExits(v.PolicyFilter) {
		t.Errorf("without a policy: %+v, %v", v, err)
	}
	in.PolicyActive = true
	if v, err := compileSnapshotViewForVersion(in, 702, 6); err != nil || len(v.PolicyFilter.GetOutboundExitRules()) != 0 {
		t.Errorf("after the expiry of the exit: %+v, %v", v, err)
	}
}

// AB-19: only an approval brings the exit to a subscriber, and a revocation takes it away.
func TestAB19_ExitApprovalReachesSubscribers(t *testing.T) {
	ctx := context.Background()
	const now = int64(1770000000)
	s, netID, client, exit := setupRelayMapDB(t, now)
	actor := store.ID{1}
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(now, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	if err := hub.SetExitOffer(ctx, netID, exit, true, false); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListExits(ctx, netID, store.SubnetRouteFilter{}, store.PageRequest{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("offers: %+v, %v", page, err)
	}
	exitID := page.Items[0].RouteID
	decide := func(action string, at int64) {
		t.Helper()
		run := s.ApproveExit
		if action == store.AuditActionExitRevoke {
			run = s.RevokeExit
		}
		audit := routeTestAudit(action, &exitID, at)
		audit.TargetType = "exit_route"
		if _, err := run(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: exitID, ActorID: actor, NowUnix: at, Audit: audit}); err != nil {
			t.Fatal(err)
		}
	}
	decide(store.AuditActionExitApprove, now)
	docID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Appendf(nil, `{"version":2,"groups":[],"allow":[
		{"sources":["node:%s"],"destinations":["exit:%s","node:%s"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`, client, exit, exit)
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{
		NetworkID: netID, DocumentID: docID, UserID: actor, Actor: "user:test", NowUnix: now, Document: doc,
	}); err != nil {
		t.Fatal(err)
	}
	sent := make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, ctx, hub, netID, client, 6, sent)()
	env := recvEnv(t, sent)
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, 6); err != nil {
		t.Fatal(err)
	}
	if n := len(env.GetSnapshot().GetPolicyFilter().GetOutboundExitRules()); n != 1 {
		t.Fatalf("snapshot has %d exit rules", n)
	}
	for i, step := range []struct {
		action string
		want   int
	}{{store.AuditActionExitRevoke, 0}, {store.AuditActionExitApprove, 1}} {
		if step.want == 1 {
			// The offer alone changes nothing.
			if err := hub.SetExitOffer(ctx, netID, exit, true, false); err != nil {
				t.Fatal(err)
			}
			if err := hub.PollOnce(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case env := <-sent:
				t.Fatalf("an offer without approval was sent: %+v", env)
			case <-time.After(50 * time.Millisecond):
			}
		}
		decide(step.action, now+int64(i)+1)
		if err := hub.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
		env := recvEnv(t, sent)
		if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, 6); err != nil {
			t.Fatal(err)
		}
		f := env.GetDelta().GetPolicyFilterUpdate()
		if len(f.GetOutboundExitRules()) != step.want || len(f.GetOutboundRules()) != 2 {
			t.Fatalf("%s: %+v", step.action, env)
		}
	}
}
