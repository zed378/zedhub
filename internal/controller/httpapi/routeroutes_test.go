package httpapi_test

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/subnet"
)

func (f *fixture) advertiseRoutes(networkID, nodeID string, prefixes ...string) {
	f.t.Helper()
	netID, _ := store.ParseID(networkID)
	nID, _ := store.ParseID(nodeID)
	var list []netip.Prefix
	for _, s := range prefixes {
		list = append(list, netip.MustParsePrefix(s))
	}
	if _, err := f.db.SetAdvertisedRoutes(context.Background(), netID, nID, list, f.now.Unix()); err != nil {
		f.t.Fatalf("SetAdvertisedRoutes: %v", err)
	}
}

func (f *fixture) routeID(b *browser, networkID, nodeID, prefix string) string {
	f.t.Helper()
	r := b.want(200, "GET", v1+"/networks/"+networkID+"/routes?nodeId="+nodeID, "")
	for _, item := range items(r) {
		if item["prefix"] == prefix {
			return item["routeId"].(string)
		}
	}
	f.t.Fatalf("route %s not found for node %s", prefix, nodeID)
	return ""
}

func TestSubnetRoutes_HTTPViewFiltersAndIdempotency(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	node1 := f.node(owner, netA, "r1", 1)
	node2 := f.node(owner, netA, "r2", 2)
	f.advertiseRoutes(netA, node1, "192.0.2.0/24", "2001:db8:1::/48")
	f.advertiseRoutes(netA, node2, "192.0.2.0/25")

	base := v1 + "/networks/" + netA + "/routes"
	page := owner.want(200, "GET", base+"?limit=2", "")
	if len(items(page)) != 2 || page.str("nextCursor") == "" {
		t.Fatalf("page 1 = %v", page.body)
	}
	page2 := owner.want(200, "GET", base+"?limit=2&cursor="+url.QueryEscape(page.str("nextCursor")), "")
	if len(items(page2)) != 1 || page2.str("nextCursor") != "" {
		t.Fatalf("page 2 = %v", page2.body)
	}
	// Bad query params.
	for _, q := range []string{"?state=bogus", "?nodeId=bad", "?unknown=1"} {
		if r := owner.want(400, "GET", base+q, ""); r.str("type") != "urn:zedhub:problem:invalid-query" {
			t.Errorf("GET %s = %s", q, r.str("type"))
		}
	}

	r4 := f.routeID(owner, netA, node1, "192.0.2.0/24")
	r6 := f.routeID(owner, netA, node1, "2001:db8:1::/48")
	rConflict := f.routeID(owner, netA, node2, "192.0.2.0/25")

	// Non-empty body refused.
	owner.want(400, "POST", base+"/"+r4+"/approve", `{"extra":1}`)

	// Initial GET view.
	view := owner.want(200, "GET", base+"/"+r4, "")
	if view.str("routeId") != r4 || view.str("networkId") != netA || view.str("nodeId") != node1 ||
		view.str("prefix") != "192.0.2.0/24" || view.str("family") != "ipv4" || view.str("state") != "advertised" ||
		view.str("advertisedAt") == "" || view.str("updatedAt") == "" ||
		view.body["approvedAt"] != nil || view.body["approvedBy"] != nil ||
		view.body["revokedAt"] != nil || view.body["revokedBy"] != nil {
		t.Fatalf("initial view = %v", view.body)
	}
	if v6 := owner.want(200, "GET", base+"/"+r6, ""); v6.str("family") != "ipv6" {
		t.Fatalf("IPv6 family = %q", v6.str("family"))
	}

	// Approve with Idempotency-Key and repeat (both with and without key).
	once := owner.copy("Idempotency-Key", "app-1")
	events := f.auditCount()
	app := once.want(200, "POST", base+"/"+r4+"/approve", "")
	if app.str("state") != "approved" || app.str("approvedAt") == "" || app.str("approvedBy") == "" {
		t.Fatalf("approve = %v", app.body)
	}
	if f.auditCount() != events+1 {
		t.Fatalf("approve audit count delta = %d, want 1", f.auditCount()-events)
	}
	if again := once.want(200, "POST", base+"/"+r4+"/approve", ""); again.str("state") != "approved" || f.auditCount() != events+1 {
		t.Fatalf("idempotent approve = %v, audits = %d", again.body, f.auditCount()-events)
	}
	if again := owner.want(200, "POST", base+"/"+r4+"/approve", ""); again.str("state") != "approved" || f.auditCount() != events+1 {
		t.Fatalf("repeat approve = %v, audits = %d", again.body, f.auditCount()-events)
	}

	// Conflict problem type.
	conf := owner.want(409, "POST", base+"/"+rConflict+"/approve", "")
	if conf.str("type") != "urn:zedhub:problem:route-conflict" {
		t.Fatalf("conflict type = %s", conf.str("type"))
	}

	// Filter by state=approved.
	approvedList := items(owner.want(200, "GET", base+"?state=approved", ""))
	if len(approvedList) != 1 || approvedList[0]["routeId"] != r4 {
		t.Fatalf("state=approved = %v", approvedList)
	}

	// Revoke with Idempotency-Key and repeat.
	revOnce := owner.copy("Idempotency-Key", "rev-1")
	events = f.auditCount()
	rev := revOnce.want(200, "POST", base+"/"+r4+"/revoke", "")
	if rev.str("state") != "revoked" || rev.str("revokedAt") == "" || rev.str("revokedBy") == "" || rev.body["approvedAt"] != nil || rev.body["approvedBy"] != nil {
		t.Fatalf("revoke = %v", rev.body)
	}
	if f.auditCount() != events+1 {
		t.Fatalf("revoke audit delta = %d, want 1", f.auditCount()-events)
	}
	if again := revOnce.want(200, "POST", base+"/"+r4+"/revoke", ""); again.str("state") != "revoked" || f.auditCount() != events+1 {
		t.Fatalf("idempotent revoke = %v", again.body)
	}
	if again := owner.want(200, "POST", base+"/"+r4+"/revoke", ""); again.str("state") != "revoked" || f.auditCount() != events+1 {
		t.Fatalf("repeat revoke = %v", again.body)
	}

	// Approving a revoked route returns 409 conflict.
	owner.want(409, "POST", base+"/"+r4+"/approve", "")
}

func TestSubnetRoutes_HTTPLimitProblem(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	base := v1 + "/networks/" + netA + "/routes"

	var all []string
	for ni := range 5 {
		nodeID := f.node(owner, netA, fmt.Sprintf("r%d", ni), byte(10+ni))
		var prefs []string
		for i := range 13 {
			prefs = append(prefs, fmt.Sprintf("10.%d.%d.0/24", ni, i))
		}
		f.advertiseRoutes(netA, nodeID, prefs...)
		for _, pref := range prefs {
			all = append(all, f.routeID(owner, netA, nodeID, pref))
		}
	}
	for i := range subnet.MaxPerNetwork {
		owner.want(200, "POST", base+"/"+all[i]+"/approve", "")
	}
	lim := owner.want(409, "POST", base+"/"+all[subnet.MaxPerNetwork]+"/approve", "")
	if lim.str("type") != "urn:zedhub:problem:route-limit" {
		t.Fatalf("limit problem type = %s", lim.str("type"))
	}
}

func TestAB15_SubnetRoutesCrossNetworkAndTokens(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	nodeA := f.node(owner, netA, "ra", 1)
	nodeB := f.node(owner, netB, "rb", 2)
	f.advertiseRoutes(netA, nodeA, "192.0.2.0/24")
	f.advertiseRoutes(netB, nodeB, "198.51.100.0/24")
	rA := f.routeID(owner, netA, nodeA, "192.0.2.0/24")
	rB := f.routeID(owner, netB, nodeB, "198.51.100.0/24")

	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	adminA, _, _ := f.enroll("admin-a")
	missing := mustID(t).String()

	// Hidden and missing look equal.
	for _, tc := range []struct{ method, hidden, missing string }{
		{"GET", "/networks/" + netB + "/routes", "/networks/" + missing + "/routes"},
		{"GET", "/networks/" + netA + "/routes/" + rB, "/networks/" + netA + "/routes/" + missing},
		{"POST", "/networks/" + netA + "/routes/" + rB + "/approve", "/networks/" + netA + "/routes/" + missing + "/approve"},
		{"POST", "/networks/" + netA + "/routes/" + rB + "/revoke", "/networks/" + netA + "/routes/" + missing + "/revoke"},
	} {
		a := adminA.want(404, tc.method, v1+tc.hidden, "")
		b := adminA.want(404, tc.method, v1+tc.missing, "")
		if fmt.Sprint(a.body) != fmt.Sprint(b.body) {
			t.Errorf("%s %s differs from missing: %v vs %v", tc.method, tc.hidden, a.body, b.body)
		}
	}

	// Token scoped to netA with route:read and route:approve.
	tok := f.token(owner, totp, netA, "route:read", "route:approve")
	script := f.bearer(tok)
	script.want(200, "GET", v1+"/networks/"+netA+"/routes", "")
	script.want(404, "GET", v1+"/networks/"+netB+"/routes", "")
	script.want(200, "POST", v1+"/networks/"+netA+"/routes/"+rA+"/approve", "")
	script.want(404, "POST", v1+"/networks/"+netB+"/routes/"+rB+"/approve", "")

	// Audit event carries nodeId, prefix, and apiTokenId only.
	evs := items(owner.want(200, "GET", v1+"/audit-events?action=route.approve", ""))
	if len(evs) != 1 {
		t.Fatalf("route.approve events = %v", evs)
	}
	meta := evs[0]["metadata"].(map[string]any)
	if len(meta) != 3 || meta["nodeId"] != nodeA || meta["prefix"] != "192.0.2.0/24" || meta["apiTokenId"] != tok.str("tokenId") {
		t.Fatalf("route.approve metadata = %v", meta)
	}
}
