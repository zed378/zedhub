package httpapi_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func routeIDByPrefix(t *testing.T, owner *browser, netID, nodeID, prefix string) string {
	t.Helper()
	r := owner.want(200, "GET", v1+"/networks/"+netID+"/routes?nodeId="+nodeID, "")
	items, _ := r.body["items"].([]any)
	for _, raw := range items {
		item, _ := raw.(map[string]any)
		if item["prefix"] == prefix {
			id, _ := item["routeId"].(string)
			return id
		}
	}
	t.Fatalf("route %s for node %s not found in %v", prefix, nodeID, items)
	return ""
}

func wantNodeList(t *testing.T, what string, r reply, field string, wantIDs ...string) {
	t.Helper()
	got, ok := r.body[field].(map[string]any)
	if !ok {
		t.Fatalf("%s: %s = %T (%v), want object", what, field, r.body[field], r.body[field])
	}
	if len(got) != 2 {
		t.Fatalf("%s: %s = %v, want count and nodeIds only", what, field, got)
	}
	if c, ok := got["count"].(float64); !ok || int(c) != len(wantIDs) {
		t.Fatalf("%s: %s.count = %v, want %d", what, field, got["count"], len(wantIDs))
	}
	rawIDs, ok := got["nodeIds"].([]any)
	if !ok {
		t.Fatalf("%s: %s.nodeIds = %T (%v), want array", what, field, got["nodeIds"], got["nodeIds"])
	}
	gotIDs := make([]string, 0, len(rawIDs))
	for _, v := range rawIDs {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("%s: %s.nodeIds entry = %T, want string", what, field, v)
		}
		gotIDs = append(gotIDs, s)
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("%s: %s.nodeIds = %v, want %v", what, field, gotIDs, wantIDs)
	}
}

func TestPolicyRoutes_NodesWithoutSubnetRoutes(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	n3 := f.node(owner, netA, "n3", 3)
	_ = f.node(owner, netB, "n4", 4)
	n5 := f.node(owner, netA, "n5", 5)

	netAID, _ := store.ParseID(netA)
	n1ID, _ := store.ParseID(n1)
	n2ID, _ := store.ParseID(n2)
	n3ID, _ := store.ParseID(n3)
	n5ID, _ := store.ParseID(n5)

	// Mark Filter=true on all nodes so only Routes=false is reported.
	for _, id := range []store.ID{n1ID, n2ID, n3ID, n5ID} {
		if err := f.db.SetNodeNetmapContents(ctx, netAID, id, store.NetmapContents{Filter: true}, f.now.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.db.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netAID, NodeID: n5ID, ToState: store.NodeStateDisabled, NowUnix: f.now.Unix(),
		Audit: store.AuditInput{Actor: "test", Action: "node.disable", TargetType: "node", TargetID: &n5ID, Outcome: "success", OccurredAt: f.now.Unix()},
	}); err != nil {
		t.Fatal(err)
	}

	// Advertise and approve 192.0.2.0/24 on router n2.
	if _, err := f.db.SetAdvertisedRoutes(ctx, netAID, n2ID, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	routeID := routeIDByPrefix(t, owner, netA, n2, "192.0.2.0/24")
	owner.want(200, "POST", v1+"/networks/"+netA+"/routes/"+routeID+"/approve", "")

	affected := []string{n1, n2}
	slices.Sort(affected)

	path := v1 + "/networks/" + netA + "/policy"
	echoDoc := echoPolicy(n1, n3)
	routeDoc := fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["cidr:192.0.2.0/24"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`,
		n1,
	)

	get := owner.want(200, "GET", path, "")
	wantNodeList(t, "get legacy", get, "nodesWithoutSubnetRoutes")
	tag := get.header.Get("ETag")

	wantNodeList(t, "validate echo", owner.want(200, "POST", path+"/validate", echoDoc), "nodesWithoutSubnetRoutes")
	wantNodeList(t, "validate route", owner.want(200, "POST", path+"/validate", routeDoc), "nodesWithoutSubnetRoutes", affected...)

	putEcho := owner.copy("If-Match", tag).want(200, "PUT", path, echoDoc)
	wantNodeList(t, "put echo", putEcho, "nodesWithoutSubnetRoutes")
	wantNodeList(t, "get echo", owner.want(200, "GET", path, ""), "nodesWithoutSubnetRoutes")
	tag = putEcho.header.Get("ETag")

	putRoute := owner.copy("If-Match", tag).want(200, "PUT", path, routeDoc)
	wantNodeList(t, "put route", putRoute, "nodesWithoutSubnetRoutes", affected...)
	wantNodeList(t, "get route", owner.want(200, "GET", path, ""), "nodesWithoutSubnetRoutes", affected...)
	wantNodeList(t, "validate echo over route", owner.want(200, "POST", path+"/validate", echoDoc), "nodesWithoutSubnetRoutes")

	// Upgrading n1 leaves only router n2; upgrading n2 clears the list.
	if err := f.db.SetNodeNetmapContents(ctx, netAID, n1ID, store.NetmapContents{Filter: true, Routes: true}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	wantNodeList(t, "get after n1 upgraded", owner.want(200, "GET", path, ""), "nodesWithoutSubnetRoutes", n2)
	if err := f.db.SetNodeNetmapContents(ctx, netAID, n2ID, store.NetmapContents{Filter: true, Routes: true}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	wantNodeList(t, "get after n2 upgraded", owner.want(200, "GET", path, ""), "nodesWithoutSubnetRoutes")
}

func TestSubnetRouteApproveConflictAndPolicyGet(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	n3 := f.node(owner, netA, "n3", 3)

	netAID, _ := store.ParseID(netA)
	n1ID, _ := store.ParseID(n1)
	n2ID, _ := store.ParseID(n2)

	// Approve IPv4 and IPv6 routes on n1.
	if _, err := f.db.SetAdvertisedRoutes(ctx, netAID, n1ID, []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	for _, pref := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		rid := routeIDByPrefix(t, owner, netA, n1, pref)
		owner.want(200, "POST", v1+"/networks/"+netA+"/routes/"+rid+"/approve", "")
	}

	// Publish policy referencing the approved route.
	policyPath := v1 + "/networks/" + netA + "/policy"
	tag := owner.want(200, "GET", policyPath, "").header.Get("ETag")
	routeDoc := fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["cidr:192.0.2.0/24","cidr:2001:db8::/32"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`,
		n3,
	)
	owner.copy("If-Match", tag).want(200, "PUT", policyPath, routeDoc)

	// Second node advertising equal or overlapping prefixes gets 409 route-conflict (ADR-214, AB-18).
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{"equal ipv4", "192.0.2.0/24"},
		{"narrower ipv4", "192.0.2.0/25"},
		{"equal ipv6", "2001:db8::/32"},
		{"narrower ipv6", "2001:db8:1::/48"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.db.SetAdvertisedRoutes(ctx, netAID, n2ID, []netip.Prefix{netip.MustParsePrefix(tc.prefix)}, f.now.Unix()); err != nil {
				t.Fatal(err)
			}
			rid := routeIDByPrefix(t, owner, netA, n2, tc.prefix)
			r := owner.want(409, "POST", v1+"/networks/"+netA+"/routes/"+rid+"/approve", "")
			if r.str("type") != "urn:zedhub:problem:route-conflict" {
				t.Fatalf("conflict problem type = %q, want urn:zedhub:problem:route-conflict", r.str("type"))
			}
		})
	}

	// GET policy still works after approvals and rejected conflicts.
	get := owner.want(200, "GET", policyPath, "")
	if get.str("mode") != "active" {
		t.Fatalf("policy mode = %q, want active", get.str("mode"))
	}
	wantNodeList(t, "get policy after approval", get, "nodesWithoutSubnetRoutes", func() []string {
		ids := []string{n1, n3}
		slices.Sort(ids)
		return ids
	}()...)
}
