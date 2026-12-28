package sqlite_test

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (p *policyNet) approveRoute(actor store.ID, node store.ID, prefix string) *store.SubnetRoute {
	p.t.Helper()
	r := findRoute(p.t, p.s, p.net, node, prefix)
	got, err := p.s.ApproveSubnetRoute(context.Background(), store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: r.RouteID, ActorID: actor, NowUnix: policyNow + 15,
		Audit: routeAudit(store.AuditActionRouteApprove, &r.RouteID, policyNow+15),
	})
	if err != nil {
		p.t.Fatalf("ApproveSubnetRoute(%s): %v", prefix, err)
	}
	return got
}

func (p *policyNet) revokeRoute(actor store.ID, routeID store.ID, now int64) *store.SubnetRoute {
	p.t.Helper()
	got, err := p.s.RevokeSubnetRoute(context.Background(), store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: routeID, ActorID: actor, NowUnix: now,
		Audit: routeAudit(store.AuditActionRouteRevoke, &routeID, now),
	})
	if err != nil {
		p.t.Fatalf("RevokeSubnetRoute: %v", err)
	}
	return got
}

func snapshotPeers(t *testing.T, p *policyNet, node store.ID) (bool, map[store.ID]store.PeerSnapshot) {
	t.Helper()
	in, err := p.s.ReadNetworkSnapshotForNodeAt(context.Background(), p.net, node, policyNow+30)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNodeAt(%s): %v", node, err)
	}
	peers := make(map[store.ID]store.PeerSnapshot, len(in.Peers))
	for _, peer := range in.Peers {
		peers[peer.Node.NodeID] = peer
	}
	return in.PolicyActive, peers
}

func sortIDs(ids ...store.ID) []store.ID {
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b store.ID) int { return bytes.Compare(a[:], b[:]) })
	return out
}

func TestAB12_SubnetRoutePolicySnapshot(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	admin := addUser(t, p.s, "route-admin")

	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24", "2001:db8::/32"), policyNow+1); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.b, "192.0.2.0/24")
	p.approveRoute(admin, p.b, "2001:db8::/32")

	srcA := "node:" + p.a.String()
	cases := []struct {
		name       string
		rules      string
		wantPerms  []store.RoutePermission
		wantRoutes []netip.Prefix
	}{
		{
			name:  "ipv4 tcp",
			rules: portRule(srcA, "cidr:192.0.2.0/24", "tcp", "443"),
			wantPerms: []store.RoutePermission{
				{Destination: netip.MustParsePrefix("192.0.2.0/24"), Protocol: "tcp", Ports: []store.PortSpan{{From: 443, To: 443}}},
			},
			wantRoutes: mustPrefixes("192.0.2.0/24"),
		},
		{
			name:  "ipv4 narrower cidr keeps approved route prefix",
			rules: portRule(srcA, "cidr:192.0.2.10/32", "udp", "53"),
			wantPerms: []store.RoutePermission{
				{Destination: netip.MustParsePrefix("192.0.2.10/32"), Protocol: "udp", Ports: []store.PortSpan{{From: 53, To: 53}}},
			},
			wantRoutes: mustPrefixes("192.0.2.0/24"),
		},
		{
			name:  "ipv6 echo",
			rules: echoRule(srcA, "cidr:2001:db8::/32"),
			wantPerms: []store.RoutePermission{
				{Destination: netip.MustParsePrefix("2001:db8::/32"), Protocol: "echo"},
			},
			wantRoutes: mustPrefixes("2001:db8::/32"),
		},
		{
			name: "ipv4 and ipv6 together",
			rules: portRule(srcA, "cidr:192.0.2.0/24", "tcp", `{"from":8000,"to":8002}`) + "," +
				echoRule(srcA, "cidr:2001:db8::/32"),
			wantPerms: []store.RoutePermission{
				{Destination: netip.MustParsePrefix("192.0.2.0/24"), Protocol: "tcp", Ports: []store.PortSpan{{From: 8000, To: 8002}}},
				{Destination: netip.MustParsePrefix("2001:db8::/32"), Protocol: "echo"},
			},
			wantRoutes: mustPrefixes("192.0.2.0/24", "2001:db8::/32"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p.mustPublish(policyText(tc.rules, ""))

			activeA, peersA := snapshotPeers(t, p, p.a)
			if !activeA || len(peersA) != 1 {
				t.Fatalf("client a: active=%t peers=%d, want true, 1", activeA, len(peersA))
			}
			gotB, ok := peersA[p.b]
			if !ok {
				t.Fatalf("client a missing router b")
			}
			if len(gotB.RoutesIn) != 0 || fmt.Sprint(gotB.RoutesOut) != fmt.Sprint(tc.wantPerms) || !slices.Equal(gotB.Routes, tc.wantRoutes) {
				t.Errorf("client a view of b: in=%v out=%v routes=%v, want in=[] out=%v routes=%v",
					gotB.RoutesIn, gotB.RoutesOut, gotB.Routes, tc.wantPerms, tc.wantRoutes)
			}

			activeB, peersB := snapshotPeers(t, p, p.b)
			if !activeB || len(peersB) != 1 {
				t.Fatalf("router b: active=%t peers=%d, want true, 1", activeB, len(peersB))
			}
			gotA, ok := peersB[p.a]
			if !ok {
				t.Fatalf("router b missing client a")
			}
			if len(gotA.RoutesOut) != 0 || len(gotA.Routes) != 0 || fmt.Sprint(gotA.RoutesIn) != fmt.Sprint(tc.wantPerms) {
				t.Errorf("router b view of a: in=%v out=%v routes=%v, want in=%v out=[] routes=[]",
					gotA.RoutesIn, gotA.RoutesOut, gotA.Routes, tc.wantPerms)
			}

			// AB-12: third node learns neither the router nor the advertised prefixes.
			activeC, peersC := snapshotPeers(t, p, p.c)
			if !activeC || len(peersC) != 0 {
				t.Errorf("third node c: active=%t peers=%v, want empty", activeC, peersC)
			}
		})
	}
}

func TestAB18_SubnetRouteRequiresApprovalAndRule(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	admin := addUser(t, p.s, "route-admin")

	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24"), policyNow+1); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.b, "192.0.2.0/24")

	// Approval without a matching rule grants nothing (default deny).
	p.mustPublish(policyText("", ""))
	for name, id := range map[string]store.ID{"a": p.a, "b": p.b, "c": p.c} {
		if _, peers := snapshotPeers(t, p, id); len(peers) != 0 {
			t.Errorf("empty policy: node %s sees %d peers, want 0", name, len(peers))
		}
	}

	// Advertised but unapproved prefixes must be refused as emptyMatch (AB-18).
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.c, mustPrefixes("198.51.100.0/24", "2001:db8::/32"), policyNow+2); err != nil {
		t.Fatal(err)
	}
	srcA := "node:" + p.a.String()
	before := p.dump()
	for _, tc := range []struct {
		name string
		dest string
	}{
		{"exact unapproved ipv4", "cidr:198.51.100.0/24"},
		{"inside unapproved ipv4", "cidr:198.51.100.10/32"},
		{"exact unapproved ipv6", "cidr:2001:db8::/32"},
		{"inside unapproved ipv6", "cidr:2001:db8:1::/48"},
	} {
		doc := policyText(portRule(srcA, tc.dest, "tcp", "443"), "")
		_, err := p.publish(doc)
		wantRejected(t, "publish "+tc.name, err, "emptyMatch", "/allow/0/destinations/0")
		_, err = p.s.CheckPolicy(ctx, p.net, doc, policyNow+10)
		wantRejected(t, "check "+tc.name, err, "emptyMatch", "/allow/0/destinations/0")
	}
	if p.dump() != before {
		t.Fatal("refused route policies changed the database")
	}
}

func TestAB13_SubnetRouteLifecycleAndRevision(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	admin := addUser(t, p.s, "route-admin")

	netRev := func() uint64 {
		t.Helper()
		n, err := p.s.GetNetwork(ctx, p.net)
		if err != nil {
			t.Fatal(err)
		}
		return n.PolicyRevision
	}
	outboxPos := func() int64 {
		t.Helper()
		pos, err := p.s.LatestOutboxCommitPos(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return pos
	}
	hasRoute := func(client, router store.ID, prefix string) bool {
		t.Helper()
		_, peers := snapshotPeers(t, p, client)
		peer, ok := peers[router]
		if !ok {
			return false
		}
		want := netip.MustParsePrefix(prefix)
		return slices.Contains(peer.Routes, want)
	}
	wantStep := func(what string, revBefore uint64, wantClientHas bool, router store.ID, prefix string) uint64 {
		t.Helper()
		rev := netRev()
		if rev != revBefore+1 {
			t.Errorf("%s: policy_revision = %d, want %d", what, rev, revBefore+1)
		}
		if got := hasRoute(p.a, router, prefix); got != wantClientHas {
			t.Errorf("%s: client sees route %s = %t, want %t", what, prefix, got, wantClientHas)
		}
		return rev
	}

	// Unapproved advertisement changes neither policy_revision nor netmap_outbox.
	rev, pos := netRev(), outboxPos()
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24"), policyNow+1); err != nil {
		t.Fatal(err)
	}
	if netRev() != rev || outboxPos() != pos {
		t.Fatalf("advertisement moved revision %d->%d or outbox %d->%d", rev, netRev(), pos, outboxPos())
	}

	// Approve -> revision +1; publish route rule so snapshot shows the route.
	r := p.approveRoute(admin, p.b, "192.0.2.0/24")
	if got := netRev(); got != rev+1 {
		t.Fatalf("approve revision = %d, want %d", got, rev+1)
	}
	srcA := "node:" + p.a.String()
	p.mustPublish(policyText(portRule(srcA, "cidr:192.0.2.0/24", "tcp", "443"), ""))
	if !hasRoute(p.a, p.b, "192.0.2.0/24") {
		t.Fatal("expected client a to see approved route on b")
	}

	// Revoke -> revision +1, route disappears; published policy still loads cleanly.
	rev = netRev()
	p.revokeRoute(admin, r.RouteID, policyNow+16)
	rev = wantStep("revoke", rev, false, p.b, "192.0.2.0/24")

	st, err := p.s.ReadPolicy(ctx, p.net, policyNow+30)
	if err != nil {
		t.Fatalf("ReadPolicy after revoke: %v", err)
	}
	if !st.Active || st.WarningCount == 0 {
		t.Errorf("policy status after revoke = %+v, want active with warning", st)
	}
	for _, id := range []store.ID{p.a, p.b, p.c} {
		if _, peers := snapshotPeers(t, p, id); len(peers) != 0 {
			t.Errorf("after revoke node %s still sees %d peers", id, len(peers))
		}
	}

	// Re-advertise alone changes neither revision nor outbox and grants no route.
	pos = outboxPos()
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24"), policyNow+17); err != nil {
		t.Fatal(err)
	}
	if netRev() != rev || outboxPos() != pos || hasRoute(p.a, p.b, "192.0.2.0/24") {
		t.Fatalf("re-advertise changed rev/outbox/snapshot: rev=%d/%d pos=%d/%d", rev, netRev(), pos, outboxPos())
	}

	// Approve again -> revision +1, route returns.
	p.approveRoute(admin, p.b, "192.0.2.0/24")
	rev = wantStep("re-approve", rev, true, p.b, "192.0.2.0/24")

	// Withdraw -> revision +1, route disappears.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, nil, policyNow+18); err != nil {
		t.Fatal(err)
	}
	rev = wantStep("withdraw", rev, false, p.b, "192.0.2.0/24")

	// Re-advertise + approve -> revision +1, route returns.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24"), policyNow+19); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.b, "192.0.2.0/24")
	rev = wantStep("approve before disable", rev, true, p.b, "192.0.2.0/24")

	// Disable -> revision +1, route disappears; re-enable restores it (ADR-214 point 5).
	if err := p.move(p.b, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	rev = wantStep("disable router", rev, false, p.b, "192.0.2.0/24")
	if err := p.move(p.b, store.NodeStateActive); err != nil {
		t.Fatal(err)
	}
	rev = wantStep("re-enable router", rev, true, p.b, "192.0.2.0/24")

	// Expire -> revision +1, route disappears.
	if err := p.move(p.b, store.NodeStateExpired); err != nil {
		t.Fatal(err)
	}
	_ = wantStep("expire router", rev, false, p.b, "192.0.2.0/24")

	// Remove an active router with an approved route -> revision +1, route disappears.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.c, mustPrefixes("198.51.100.0/24"), policyNow+21); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.c, "198.51.100.0/24")
	p.mustPublish(policyText(portRule(srcA, "cidr:198.51.100.0/24", "tcp", "443"), ""))
	if !hasRoute(p.a, p.c, "198.51.100.0/24") {
		t.Fatal("expected client a to see approved route on c")
	}
	rev = netRev()
	if err := p.move(p.c, store.NodeStateRemoved); err != nil {
		t.Fatal(err)
	}
	_ = wantStep("remove router", rev, false, p.c, "198.51.100.0/24")
}

func TestAB10_NodeNetmapRoutesAndUnroutedNodes(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	admin := addUser(t, p.s, "route-admin")

	state := func(node store.ID) (uint64, int64, store.NetmapContents) {
		t.Helper()
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, node, policyNow+30)
		if err != nil {
			t.Fatal(err)
		}
		return in.PolicyRevision, in.HighWaterCommitPos, in.Sent
	}
	set := func(node store.ID, c store.NetmapContents) {
		t.Helper()
		if err := p.s.SetNodeNetmapContents(ctx, p.net, node, c, policyNow+20); err != nil {
			t.Fatal(err)
		}
	}

	// Start with Filter=true so only Routes changes below.
	for _, id := range []store.ID{p.a, p.b, p.c} {
		set(id, store.NetmapContents{Filter: true})
	}
	rev, pos, _ := state(p.a)
	set(p.a, store.NetmapContents{Filter: true, Routes: true})
	if r, h, s := state(p.a); r != rev || h != pos || !s.Routes {
		t.Fatalf("without policy: rev %d->%d pos %d->%d sent=%+v", rev, r, pos, h, s)
	}

	// Policy published, no approved routes -> Routes change moves no revision.
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	rev, pos, _ = state(p.a)
	set(p.a, store.NetmapContents{Filter: true, Routes: false})
	if r, h, s := state(p.a); r != rev || h != pos || s.Routes {
		t.Fatalf("policy without routes: rev %d->%d pos %d->%d sent=%+v", rev, r, pos, h, s)
	}

	// Approve a route: Routes change now moves revision once; repeat is a no-op.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24"), policyNow+1); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.b, "192.0.2.0/24")
	rev, pos, _ = state(p.a)
	set(p.a, store.NetmapContents{Filter: true, Routes: true})
	if r, h, s := state(p.a); r != rev+1 || h != pos+1 || !s.Routes {
		t.Fatalf("with approved route: rev %d->%d pos %d->%d sent=%+v", rev, r, pos, h, s)
	}
	rev, pos, _ = state(p.a)
	set(p.a, store.NetmapContents{Filter: true, Routes: true})
	if r, h, _ := state(p.a); r != rev || h != pos {
		t.Fatalf("same contents moved rev %d->%d pos %d->%d", rev, r, pos, h)
	}

	// Reset all active nodes to Routes=false and verify UnroutedNodes on ReadPolicy and CheckPolicy.
	set(p.a, store.NetmapContents{Filter: true, Routes: false})
	srcA := "node:" + p.a.String()
	echoDoc := policyText(nodeRule(p.a, p.b), "")
	routeDoc := policyText(portRule(srcA, "cidr:192.0.2.0/24", "tcp", "443"), "")

	wantUnrouted := func(what string, got, want []store.ID) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}

	// CheckPolicy uses submitted document, not published one.
	chk, err := p.s.CheckPolicy(ctx, p.net, echoDoc, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	wantUnrouted("check echo", chk.UnroutedNodes, nil)

	chk, err = p.s.CheckPolicy(ctx, p.net, routeDoc, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	wantAB := sortIDs(p.a, p.b)
	wantUnrouted("check route", chk.UnroutedNodes, wantAB)

	st := p.mustPublish(routeDoc)
	wantUnrouted("publish route", st.UnroutedNodes, wantAB)
	st, err = p.s.ReadPolicy(ctx, p.net, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	wantUnrouted("read route", st.UnroutedNodes, wantAB)

	chk, err = p.s.CheckPolicy(ctx, p.net, echoDoc, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	wantUnrouted("check echo over route", chk.UnroutedNodes, nil)

	// Upgrading node a leaves only router b.
	set(p.a, store.NetmapContents{Filter: true, Routes: true})
	st, err = p.s.ReadPolicy(ctx, p.net, policyNow+30)
	if err != nil {
		t.Fatal(err)
	}
	wantUnrouted("after a upgraded", st.UnroutedNodes, []store.ID{p.b})

	// Disabled node is excluded and SetNodeNetmapContents on it moves no revision.
	if err := p.move(p.c, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	rev, pos, _ = state(p.a)
	set(p.c, store.NetmapContents{Filter: true, Routes: true})
	if r, h, _ := state(p.a); r != rev || h != pos {
		t.Fatalf("disabled node moved rev %d->%d pos %d->%d", rev, r, pos, h)
	}
	if err := p.s.SetNodeNetmapContents(ctx, p.net, p.a, store.NetmapContents{Filter: true, Routes: true}, policyNow+25); err != nil {
		t.Fatal(err)
	}
}

func TestAB18_EchoGrantsCarryNoRoutes(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	admin := addUser(t, p.s, "route-admin")

	p.allow(p.a, p.b)
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24", "2001:db8::/32"), policyNow+1); err != nil {
		t.Fatal(err)
	}
	p.approveRoute(admin, p.b, "192.0.2.0/24")
	p.approveRoute(admin, p.b, "2001:db8::/32")

	for _, id := range []store.ID{p.a, p.b, p.c} {
		active, peers := snapshotPeers(t, p, id)
		if active {
			t.Fatalf("node %s: PolicyActive = true without published policy", id)
		}
		for peerID, peer := range peers {
			if len(peer.Routes) != 0 || len(peer.RoutesIn) != 0 || len(peer.RoutesOut) != 0 {
				t.Errorf("echo grants leaked route to %s for peer %s: routes=%v in=%v out=%v",
					id, peerID, peer.Routes, peer.RoutesIn, peer.RoutesOut)
			}
		}
	}
}
