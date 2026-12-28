package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func exitAudit(action string, exitID *store.ID, now int64) store.AuditInput {
	a := routeAudit(action, exitID, now)
	a.TargetType = "exit_route"
	return a
}

func (p *policyNet) offerExit(node store.ID, ipv4, ipv6 bool, now int64) {
	p.t.Helper()
	if err := p.s.SetExitOffer(context.Background(), p.net, node, ipv4, ipv6, now); err != nil {
		p.t.Fatalf("SetExitOffer: %v", err)
	}
}

// exit returns the row of one family, or nil.
func (p *policyNet) exit(node store.ID, family int) *store.ExitRoute {
	p.t.Helper()
	page, err := p.s.ListExits(context.Background(), p.net, store.SubnetRouteFilter{NodeID: &node}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		p.t.Fatal(err)
	}
	for i := range page.Items {
		if page.Items[i].Family() == family {
			return &page.Items[i]
		}
	}
	return nil
}

func (p *policyNet) approveExit(node store.ID, family int, now int64) error {
	p.t.Helper()
	e := p.exit(node, family)
	_, err := p.s.ApproveExit(context.Background(), store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: e.RouteID, ActorID: mustID(p.t), NowUnix: now,
		Audit: exitAudit(store.AuditActionExitApprove, &e.RouteID, now),
	})
	return err
}

func (p *policyNet) revokeExit(node store.ID, family int, now int64) error {
	p.t.Helper()
	e := p.exit(node, family)
	_, err := p.s.RevokeExit(context.Background(), store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: e.RouteID, ActorID: mustID(p.t), NowUnix: now,
		Audit: exitAudit(store.AuditActionExitRevoke, &e.RouteID, now),
	})
	return err
}

func exitDBState(t *testing.T, p *policyNet) string {
	t.Helper()
	rows, err := p.s.RawDBForTesting().Query(`SELECT exit_id, state, updated_at, approved_at, revoked_at FROM exit_routes WHERE network_id = ? ORDER BY exit_id`, p.net[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := routeDBState(t, p.s, p.net)
	for rows.Next() {
		v := make([]any, 5)
		if err := rows.Scan(&v[0], &v[1], &v[2], &v[3], &v[4]); err != nil {
			t.Fatal(err)
		}
		out += fmt.Sprintf("%x\n", v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func exitText2(rules, tests string) []byte {
	return []byte(strings.Replace(string(policyText(rules, tests)), `"version":1`, `"version":2`, 1))
}

func TestAB19_ExitNeedsApprovalAndRule(t *testing.T) {
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	p.offerExit(p.b, true, false, now)
	if e := p.exit(p.b, 4); e == nil || e.State != store.SubnetRouteAdvertised || e.Prefix.String() != "0.0.0.0/0" || p.exit(p.b, 6) != nil {
		t.Fatalf("offer = %+v", e)
	}
	rule := portRule("node:"+p.a.String(), "exit:"+p.b.String(), "tcp", "443")
	if _, err := p.publish(exitText2(rule, "")); err == nil {
		t.Fatal("a rule for an exit without approval was published")
	}
	if err := p.approveExit(p.b, 4, now+1); err != nil {
		t.Fatal(err)
	}
	// Approval without a rule shows the exit to nobody.
	p.mustPublish(policyText("", ""))
	if _, peers := snapshotPeers(t, p, p.a); len(peers) != 0 {
		t.Fatalf("peers without a rule: %+v", peers)
	}
	p.mustPublish(exitText2(rule, ""))
	_, peers := snapshotPeers(t, p, p.a)
	got := peers[p.b]
	if len(got.ExitsOut) != 1 || got.ExitsOut[0].Protocol != "tcp" || len(got.ExitsIn)+len(got.Outbound)+len(got.Inbound)+len(got.Routes) != 0 {
		t.Fatalf("client view = %+v", got)
	}
	if _, peers = snapshotPeers(t, p, p.b); len(peers[p.a].ExitsIn) != 1 || len(peers[p.a].ExitsOut) != 0 {
		t.Fatalf("exit view = %+v", peers[p.a])
	}
	if _, peers = snapshotPeers(t, p, p.c); len(peers) != 0 {
		t.Fatalf("AB-12: third node sees %+v", peers)
	}
	// Revocation takes the exit away and leaves the policy document in force.
	if err := p.revokeExit(p.b, 4, now+2); err != nil {
		t.Fatal(err)
	}
	if active, peers := snapshotPeers(t, p, p.a); !active || len(peers) != 0 {
		t.Fatalf("after the revocation: %t %+v", active, peers)
	}
}

func TestAB19_ExitOfferLifecycle(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	revision := func() uint64 {
		n, err := p.s.GetNetwork(ctx, p.net)
		if err != nil {
			t.Fatal(err)
		}
		return n.PolicyRevision
	}
	start := revision()
	p.offerExit(p.b, true, true, now)
	before := exitDBState(t, p)
	p.offerExit(p.b, true, true, now+1)
	if exitDBState(t, p) != before || revision() != start {
		t.Fatal("an offer without approval changed the netmap, or a repeated one the database")
	}
	if err := p.approveExit(p.b, 4, now+2); err != nil {
		t.Fatal(err)
	}
	if revision() != start+1 {
		t.Fatalf("approval: revision %d, want %d", revision(), start+1)
	}
	before = exitDBState(t, p)
	if err := p.approveExit(p.b, 4, now+3); err != nil || exitDBState(t, p) != before {
		t.Fatalf("repeated approval: %v", err)
	}
	// The approval survives a new session with the same offer.
	p.offerExit(p.b, true, true, now+4)
	if p.exit(p.b, 4).State != store.SubnetRouteApproved {
		t.Fatal("the same offer ended the approval")
	}
	// The node takes the family back and offers it again: a new decision is needed.
	p.offerExit(p.b, false, true, now+5)
	if e := p.exit(p.b, 4); e.State != store.SubnetRouteWithdrawn || e.ApprovedBy != nil || revision() != start+2 {
		t.Fatalf("withdrawn: %+v at %d", e, revision())
	}
	if err := p.approveExit(p.b, 4, now+6); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approval of a withdrawn offer: %v", err)
	}
	if err := p.revokeExit(p.b, 4, now+6); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("revocation of a withdrawn offer: %v", err)
	}
	p.offerExit(p.b, true, true, now+7)
	if e := p.exit(p.b, 4); e.State != store.SubnetRouteAdvertised || revision() != start+2 {
		t.Fatalf("offered again: %+v", e)
	}
	// A refused offer never was in a netmap.
	if err := p.revokeExit(p.b, 6, now+8); err != nil || revision() != start+2 {
		t.Fatalf("refusal: %v at %d", err, revision())
	}
	if e := p.exit(p.b, 6); e.State != store.SubnetRouteRevoked || e.RevokedBy == nil {
		t.Fatalf("refused: %+v", e)
	}
	var actions []string
	rows, err := p.s.RawDBForTesting().Query(`SELECT action FROM audit_events WHERE target_type = 'exit_route' ORDER BY event_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, a)
	}
	slices.Sort(actions)
	if err := rows.Err(); err != nil || !slices.Equal(actions, []string{"exit.approve", "exit.revoke", "exit.withdraw"}) {
		t.Fatalf("audit: %v, %v", actions, err)
	}
}

func TestAB13_ExitEndsWithItsNode(t *testing.T) {
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	p.offerExit(p.b, true, true, now)
	if err := p.approveExit(p.b, 4, now+1); err != nil {
		t.Fatal(err)
	}
	if err := p.move(p.b, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	if p.exit(p.b, 4).State != store.SubnetRouteApproved {
		t.Fatal("disabling changed the approval")
	}
	if err := p.s.SetExitOffer(context.Background(), p.net, p.b, true, true, now+2); err == nil {
		t.Fatal("a disabled node offered an exit")
	}
	if err := p.approveExit(p.b, 6, now+2); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("approval for a disabled node: %v", err)
	}
	p.s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if err := p.move(p.b, store.NodeStateRemoved); err == nil {
		t.Fatal("expected the injected fault")
	}
	p.s.SetFaultHookForTesting("")
	if p.exit(p.b, 4).State != store.SubnetRouteApproved {
		t.Fatal("a failed removal withdrew the exit")
	}
	if err := p.move(p.b, store.NodeStateRemoved); err != nil {
		t.Fatal(err)
	}
	for _, family := range []int{4, 6} {
		if e := p.exit(p.b, family); e.State != store.SubnetRouteWithdrawn || e.ApprovedBy != nil {
			t.Fatalf("after the removal: %+v", e)
		}
	}
}

// Hard rule 8: without its audit event no decision counts.
func TestExitDecisionsAreAtomic(t *testing.T) {
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	p.offerExit(p.b, true, false, now)
	try := func(name string, run func() error) {
		t.Helper()
		before := exitDBState(t, p)
		p.s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
		if err := run(); err == nil {
			t.Errorf("%s: no error", name)
		}
		p.s.SetFaultHookForTesting("")
		if exitDBState(t, p) != before {
			t.Errorf("%s left a change", name)
		}
		if err := run(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	try("approve", func() error { return p.approveExit(p.b, 4, now+1) })
	try("withdraw", func() error {
		return p.s.SetExitOffer(context.Background(), p.net, p.b, false, false, now+2)
	})
	p.offerExit(p.b, true, false, now+3)
	try("revoke", func() error { return p.revokeExit(p.b, 4, now+4) })
}

func TestAB15_ExitsStayInTheirNetwork(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	p.offerExit(p.b, true, false, now)
	e := p.exit(p.b, 4)
	other := addNetwork(t, p.s, "other-net", "100.64.90.0/24", "fd12:3456:90::/48")
	if err := p.s.SetExitOffer(ctx, other, p.b, true, true, now); err == nil {
		t.Error("offer in a foreign network")
	}
	if _, err := p.s.GetExit(ctx, other, e.RouteID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if page, err := p.s.ListExits(ctx, other, store.SubnetRouteFilter{}, store.PageRequest{}); err != nil || len(page.Items) != 0 {
		t.Errorf("list: %+v, %v", page, err)
	}
	if _, err := p.s.ApproveExit(ctx, store.SubnetRouteActionParams{NetworkID: other, RouteID: e.RouteID, ActorID: mustID(t), NowUnix: now,
		Audit: exitAudit(store.AuditActionExitApprove, &e.RouteID, now)}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("approve: %v", err)
	}
	// A subnet route decision does not reach an exit.
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: e.RouteID, ActorID: mustID(t), NowUnix: now,
		Audit: routeAudit(store.AuditActionRouteApprove, &e.RouteID, now)}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("approve as a route: %v", err)
	}
}

func TestAB19_ExitLimit(t *testing.T) {
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	p.offerExit(p.b, true, true, now)
	// The limit counts nodes, so both families of one node are one.
	db := p.s.RawDBForTesting()
	fill := func(n int) {
		t.Helper()
		for i := range n {
			node, err := p.tryEnroll(byte(100+i), fmt.Sprintf("exit-%d", i)) // #nosec G115 -- at most MaxExitsPerNetwork.
			if err != nil {
				t.Fatal(err)
			}
			exitID := mustID(t)
			if _, err := db.Exec(`INSERT INTO exit_routes (exit_id, network_id, node_id, prefix, state, advertised_at, updated_at, approved_at, approved_by)
				VALUES (?, ?, ?, '0.0.0.0/0', 'approved', 1, 1, 1, ?)`, exitID[:], p.net[:], node[:], exitID[:]); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill(store.MaxExitsPerNetwork - 1)
	if err := p.approveExit(p.b, 4, now+1); err != nil {
		t.Fatalf("last free place: %v", err)
	}
	if err := p.approveExit(p.b, 6, now+1); err != nil {
		t.Fatalf("second family of an exit: %v", err)
	}
	p.offerExit(p.c, true, false, now+1)
	if err := p.approveExit(p.c, 4, now+2); !errors.Is(err, store.ErrExitLimit) {
		t.Fatalf("one too many: %v", err)
	}
}

// ADR-216: a node on an older protocol lacks only its exits, and a change of its
// protocol needs a new revision only when exits exist.
func TestAB10_NodeNetmapExitsAndExitlessNodes(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	now := int64(policyNow + 1)
	set := func(node store.ID, c store.NetmapContents) uint64 {
		t.Helper()
		if err := p.s.SetNodeNetmapContents(ctx, p.net, node, c, policyNow+20); err != nil {
			t.Fatal(err)
		}
		in, err := p.s.ReadNetworkSnapshotForNodeAt(ctx, p.net, node, policyNow+30)
		if err != nil || in.Sent != c {
			t.Fatalf("sent %+v, want %+v: %v", in.Sent, c, err)
		}
		return in.PolicyRevision
	}
	old := store.NetmapContents{Filter: true, Routes: true}
	full := store.NetmapContents{Filter: true, Routes: true, Exits: true}
	p.mustPublish(policyText(nodeRule(p.a, p.b), ""))
	for _, n := range []store.ID{p.a, p.b, p.c} {
		set(n, old)
	}
	base := set(p.a, old)
	if set(p.a, full) != base || set(p.a, old) != base {
		t.Fatal("a protocol change without exits moved the revision")
	}
	p.offerExit(p.b, true, false, now)
	if err := p.approveExit(p.b, 4, now+1); err != nil {
		t.Fatal(err)
	}
	base = set(p.a, old)
	st := p.mustPublish(exitText2(portRule("node:"+p.a.String(), "exit:"+p.b.String(), "tcp", "443"), ""))
	if !slices.Equal(st.ExitlessNodes, sortIDs(p.a, p.b)) || len(st.UnfilteredNodes)+len(st.UnroutedNodes) != 0 {
		t.Fatalf("status %+v", st)
	}
	if got := set(p.a, full); got != base+2 {
		t.Fatalf("revision %d, want %d", got, base+2)
	}
	if st, err := p.s.ReadPolicy(ctx, p.net, policyNow+30); err != nil || !slices.Equal(st.ExitlessNodes, []store.ID{p.b}) {
		t.Fatalf("after the update: %+v, %v", st, err)
	}
}
