package httpapi_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (f *fixture) offerExit(b *browser, networkID, nodeID string) string {
	f.t.Helper()
	netID, _ := store.ParseID(networkID)
	nID, _ := store.ParseID(nodeID)
	if err := f.db.SetExitOffer(context.Background(), netID, nID, true, false, f.now.Unix()); err != nil {
		f.t.Fatal(err)
	}
	list := items(b.want(200, "GET", v1+"/networks/"+networkID+"/exits?nodeId="+nodeID, ""))
	if len(list) != 1 {
		f.t.Fatalf("exits of %s: %v", nodeID, list)
	}
	return list[0]["exitId"].(string)
}

func TestExits_HTTPDecisions(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	node := f.node(owner, netA, "gate", 1)
	client := f.node(owner, netA, "laptop", 2)
	exit := f.offerExit(owner, netA, node)
	path := v1 + "/networks/" + netA + "/exits/" + exit

	view := owner.want(200, "GET", path, "")
	if view.str("exitId") != exit || view.str("nodeId") != node || view.str("prefix") != "0.0.0.0/0" || view.str("family") != "ipv4" ||
		view.str("state") != "advertised" || view.body["approvedAt"] != nil {
		t.Fatalf("view = %v", view.body)
	}
	if _, ok := view.body["routeId"]; ok {
		t.Fatal("an exit has a routeId")
	}
	if list := items(owner.want(200, "GET", v1+"/networks/"+netA+"/routes", "")); len(list) != 0 {
		t.Fatalf("the exit is in the subnet routes: %v", list)
	}
	owner.want(400, "GET", v1+"/networks/"+netA+"/exits?state=bogus", "")
	owner.want(400, "POST", path+"/approve", `{"extra":1}`)

	once := owner.copy("Idempotency-Key", "exit-1")
	events := f.auditCount()
	for range 2 {
		if r := once.want(200, "POST", path+"/approve", ""); r.str("state") != "approved" || r.str("approvedBy") == "" || f.auditCount() != events+1 {
			t.Fatalf("approve = %v", r.body)
		}
	}

	// Both nodes had no session on 1.6 yet.
	doc := fmt.Sprintf(`{"version":2,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["exit:%s"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`, client, node)
	r := owner.want(200, "POST", v1+"/networks/"+netA+"/policy/validate", doc)
	if got := r.body["nodesWithoutExitNodes"].(map[string]any); got["count"].(float64) != 2 {
		t.Fatalf("nodesWithoutExitNodes = %v", got)
	}

	if r := owner.want(200, "POST", path+"/revoke", ""); r.str("state") != "revoked" || r.body["approvedAt"] != nil {
		t.Fatalf("revoke = %v", r.body)
	}
	owner.want(409, "POST", path+"/approve", "")
	r = owner.want(422, "POST", v1+"/networks/"+netA+"/policy/validate", doc)
	if r.str("type") != "urn:zedhub:problem:invalid-policy" {
		t.Fatalf("rule for a revoked exit: %v", r.body)
	}
}

func TestAB15_ExitsCrossNetworkAndTokens(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	nodeA := f.node(owner, netA, "ga", 1)
	exitA := f.offerExit(owner, netA, nodeA)
	exitB := f.offerExit(owner, netB, f.node(owner, netB, "gb", 2))
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	adminA, _, _ := f.enroll("admin-a")
	missing := mustID(t).String()
	for _, tc := range []struct{ method, hidden, missing string }{
		{"GET", netB + "/exits", missing + "/exits"},
		{"GET", netA + "/exits/" + exitB, netA + "/exits/" + missing},
		{"POST", netA + "/exits/" + exitB + "/approve", netA + "/exits/" + missing + "/approve"},
		{"POST", netA + "/exits/" + exitB + "/revoke", netA + "/exits/" + missing + "/revoke"},
		{"POST", netA + "/routes/" + exitA + "/approve", netA + "/routes/" + missing + "/approve"},
	} {
		a := adminA.want(404, tc.method, v1+"/networks/"+tc.hidden, "")
		b := adminA.want(404, tc.method, v1+"/networks/"+tc.missing, "")
		if fmt.Sprint(a.body) != fmt.Sprint(b.body) {
			t.Errorf("%s %s differs from missing: %v vs %v", tc.method, tc.hidden, a.body, b.body)
		}
	}

	reader := f.bearer(f.token(owner, totp, netA, "route:read"))
	reader.want(200, "GET", v1+"/networks/"+netA+"/exits", "")
	reader.want(403, "POST", v1+"/networks/"+netA+"/exits/"+exitA+"/approve", "")
	tok := f.token(owner, totp, netA, "route:read", "route:approve")
	script := f.bearer(tok)
	script.want(200, "POST", v1+"/networks/"+netA+"/exits/"+exitA+"/approve", "")
	script.want(404, "POST", v1+"/networks/"+netB+"/exits/"+exitB+"/approve", "")
	evs := items(owner.want(200, "GET", v1+"/audit-events?action=exit.approve", ""))
	if len(evs) != 1 {
		t.Fatalf("exit.approve events = %v", evs)
	}
	meta := evs[0]["metadata"].(map[string]any)
	if len(meta) != 3 || meta["nodeId"] != nodeA || meta["prefix"] != "0.0.0.0/0" || meta["apiTokenId"] != tok.str("tokenId") {
		t.Fatalf("exit.approve metadata = %v", meta)
	}
}
