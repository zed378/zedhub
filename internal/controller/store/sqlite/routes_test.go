package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/subnet"
)

func routeAudit(action string, routeID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "user:00000000-0000-0000-0000-000000000001",
		Action:       action,
		TargetType:   "subnet_route",
		TargetID:     routeID,
		Outcome:      "success",
		MetadataJSON: `{}`,
		OccurredAt:   now,
	}
}

func mustPrefixes(strs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(strs))
	for _, s := range strs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func findRoute(t *testing.T, s store.Repository, netID, nodeID store.ID, prefix string) *store.SubnetRoute {
	t.Helper()
	page, err := s.ListSubnetRoutes(context.Background(), netID, store.SubnetRouteFilter{NodeID: &nodeID}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatalf("ListSubnetRoutes: %v", err)
	}
	for i := range page.Items {
		if page.Items[i].Prefix.String() == prefix {
			return &page.Items[i]
		}
	}
	t.Fatalf("route %s for node %s not found", prefix, nodeID)
	return nil
}

func routeDBState(t *testing.T, s *sqlite.Store, netID store.ID) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT policy_revision FROM networks WHERE network_id = ?`,
		`SELECT route_id, node_id, prefix, family, state, advertised_at, updated_at, approved_at, approved_by, revoked_at, revoked_by FROM subnet_routes WHERE network_id = ? ORDER BY route_id`,
		`SELECT event_id, actor, action, target_type, target_id, metadata_json, occurred_at FROM audit_events WHERE network_id = ? ORDER BY event_id`,
		`SELECT commit_pos, policy_revision, change_kind, committed_at FROM netmap_outbox WHERE network_id = ? ORDER BY commit_pos`,
	} {
		rows, err := s.RawDBForTesting().Query(q, netID[:])
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals, ptrs := make([]any, len(cols)), make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			fmt.Fprintf(&b, "%x\n", vals)
		}
		_ = rows.Close()
	}
	return b.String()
}

func TestSQLite_SubnetRoutes_SchemaConstraints(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	db := p.s.RawDBForTesting()
	rid := mustID(t)

	// Invalid family.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 5, 'advertised', 1, 1)`, rid[:], p.net[:], p.a[:]); err == nil {
		t.Fatal("expected invalid family to fail CHECK")
	}
	// Approved without approved_at/approved_by.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 4, 'approved', 1, 1)`, rid[:], p.net[:], p.a[:]); err == nil {
		t.Fatal("expected approved without metadata to fail CHECK")
	}
	// Revoked without revoked_at/revoked_by.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 4, 'revoked', 1, 1)`, rid[:], p.net[:], p.a[:]); err == nil {
		t.Fatal("expected revoked without metadata to fail CHECK")
	}
	// Prefix too short.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '1/1', 4, 'advertised', 1, 1)`, rid[:], p.net[:], p.a[:]); err == nil {
		t.Fatal("expected short prefix to fail CHECK")
	}
	// Composite FK: node from another network.
	otherNet := addNetwork(t, p.s, "other-net", "100.64.90.0/24", "fd12:3456:90::/48")
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 4, 'advertised', 1, 1)`, rid[:], otherNet[:], p.a[:]); err == nil {
		t.Fatal("expected cross-network node FK violation")
	}
	// Valid insert and duplicate UNIQUE (network_id, node_id, prefix).
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 4, 'advertised', 1, 1)`, rid[:], p.net[:], p.a[:]); err != nil {
		t.Fatalf("valid insert failed: %v", err)
	}
	rid2 := mustID(t)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '192.0.2.0/24', 4, 'advertised', 1, 1)`, rid2[:], p.net[:], p.a[:]); err == nil {
		t.Fatal("expected duplicate (network_id, node_id, prefix) to fail UNIQUE")
	}
}

func TestSQLite_SubnetRoutes_TransitionsAndReplacement(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)
	netBefore, err := p.s.GetNetwork(ctx, p.net)
	if err != nil {
		t.Fatal(err)
	}
	posBefore, err := p.s.LatestOutboxCommitPos(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Advertise two prefixes: no revision bump, no outbox, no audit.
	accepted, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "2001:db8:1::/48"), t0+1)
	if err != nil || accepted != 2 {
		t.Fatalf("SetAdvertisedRoutes = %d, %v", accepted, err)
	}
	netAfter, _ := p.s.GetNetwork(ctx, p.net)
	if netAfter.PolicyRevision != netBefore.PolicyRevision {
		t.Fatalf("advertisement bumped policy_revision: %d -> %d", netBefore.PolicyRevision, netAfter.PolicyRevision)
	}
	if evs, _ := p.s.ListOutboxAfter(ctx, p.net, posBefore, 10); len(evs) != 0 {
		t.Fatalf("advertisement wrote outbox events: %+v", evs)
	}
	r4 := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24")
	r6 := findRoute(t, p.s, p.net, p.a, "2001:db8:1::/48")
	if r4.State != store.SubnetRouteAdvertised || r6.State != store.SubnetRouteAdvertised {
		t.Fatalf("unexpected initial states: %s, %s", r4.State, r6.State)
	}

	// Same list again changes nothing.
	snap := routeDBState(t, p.s, p.net)
	if accepted, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "2001:db8:1::/48"), t0+2); err != nil || accepted != 2 {
		t.Fatalf("repeat SetAdvertisedRoutes = %d, %v", accepted, err)
	}
	if routeDBState(t, p.s, p.net) != snap {
		t.Fatal("repeating identical advertised list mutated database")
	}

	// Approve IPv4 route -> bumps revision, writes outbox and audit.
	app, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: r4.RouteID, ActorID: actor, NowUnix: t0 + 3,
		Audit: routeAudit(store.AuditActionRouteApprove, &r4.RouteID, t0+3),
	})
	if err != nil {
		t.Fatalf("ApproveSubnetRoute: %v", err)
	}
	if app.State != store.SubnetRouteApproved || app.ApprovedAt == nil || *app.ApprovedAt != t0+3 || app.ApprovedBy == nil || *app.ApprovedBy != actor || app.RevokedAt != nil || app.RevokedBy != nil {
		t.Fatalf("approved route = %+v", app)
	}
	netAfter, _ = p.s.GetNetwork(ctx, p.net)
	if netAfter.PolicyRevision != netBefore.PolicyRevision+1 {
		t.Fatalf("approve policy_revision = %d, want %d", netAfter.PolicyRevision, netBefore.PolicyRevision+1)
	}

	// Repeat approve -> no change, success.
	snap = routeDBState(t, p.s, p.net)
	again, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: r4.RouteID, ActorID: mustID(t), NowUnix: t0 + 4,
		Audit: routeAudit(store.AuditActionRouteApprove, &r4.RouteID, t0+4),
	})
	if err != nil || again.State != store.SubnetRouteApproved || routeDBState(t, p.s, p.net) != snap {
		t.Fatalf("repeat approve mutated state or failed: %+v, %v", again, err)
	}

	// Keeping approved prefix while replacing IPv6 prefix: IPv4 stays approved, old IPv6 withdrawn (no rev bump), new IPv6 advertised.
	revBefore := netAfter.PolicyRevision
	if accepted, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "2001:db8:2::/48"), t0+5); err != nil || accepted != 2 {
		t.Fatalf("replace list = %d, %v", accepted, err)
	}
	if got := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24"); got.State != store.SubnetRouteApproved || *got.ApprovedBy != actor {
		t.Fatalf("kept approved route changed: %+v", got)
	}
	if got := findRoute(t, p.s, p.net, p.a, "2001:db8:1::/48"); got.State != store.SubnetRouteWithdrawn {
		t.Fatalf("removed advertised route state = %s, want withdrawn", got.State)
	}
	if got := findRoute(t, p.s, p.net, p.a, "2001:db8:2::/48"); got.State != store.SubnetRouteAdvertised {
		t.Fatalf("new prefix state = %s, want advertised", got.State)
	}
	if n, _ := p.s.GetNetwork(ctx, p.net); n.PolicyRevision != revBefore {
		t.Fatalf("withdrawing unapproved prefix bumped revision: %d -> %d", revBefore, n.PolicyRevision)
	}

	// Revoke advertised route -> revoked, audit route.revoke, NO rev bump, NO outbox.
	r6New := findRoute(t, p.s, p.net, p.a, "2001:db8:2::/48")
	revokedAdv, err := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: r6New.RouteID, ActorID: actor, NowUnix: t0 + 6,
		Audit: routeAudit(store.AuditActionRouteRevoke, &r6New.RouteID, t0+6),
	})
	if err != nil || revokedAdv.State != store.SubnetRouteRevoked || revokedAdv.RevokedAt == nil || *revokedAdv.RevokedBy != actor {
		t.Fatalf("revoke advertised = %+v, %v", revokedAdv, err)
	}
	if n, _ := p.s.GetNetwork(ctx, p.net); n.PolicyRevision != revBefore {
		t.Fatalf("revoking advertised prefix bumped revision: %d -> %d", revBefore, n.PolicyRevision)
	}

	// Repeat revoke -> no change, success.
	snap = routeDBState(t, p.s, p.net)
	if again, err := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: p.net, RouteID: r6New.RouteID, ActorID: mustID(t), NowUnix: t0 + 7,
		Audit: routeAudit(store.AuditActionRouteRevoke, &r6New.RouteID, t0+7),
	}); err != nil || again.State != store.SubnetRouteRevoked || routeDBState(t, p.s, p.net) != snap {
		t.Fatalf("repeat revoke mutated state or failed: %+v, %v", again, err)
	}

	// Approving withdrawn or revoked -> ErrConflict. Revoking withdrawn -> ErrConflict.
	for name, fn := range map[string]func() error{
		"approve withdrawn": func() error {
			_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r6.RouteID, ActorID: actor, NowUnix: t0 + 8, Audit: routeAudit(store.AuditActionRouteApprove, &r6.RouteID, t0+8)})
			return e
		},
		"approve revoked": func() error {
			_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r6New.RouteID, ActorID: actor, NowUnix: t0 + 8, Audit: routeAudit(store.AuditActionRouteApprove, &r6New.RouteID, t0+8)})
			return e
		},
		"revoke withdrawn": func() error {
			_, e := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r6.RouteID, ActorID: actor, NowUnix: t0 + 8, Audit: routeAudit(store.AuditActionRouteRevoke, &r6.RouteID, t0+8)})
			return e
		},
	} {
		wantErr(t, name, fn(), store.ErrConflict)
	}

	// Re-advertising withdrawn and revoked prefixes moves them back to advertised (needs new approval).
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "2001:db8:1::/48", "2001:db8:2::/48"), t0+9); err != nil {
		t.Fatal(err)
	}
	if got := findRoute(t, p.s, p.net, p.a, "2001:db8:1::/48"); got.State != store.SubnetRouteAdvertised || got.ApprovedAt != nil || got.RevokedAt != nil {
		t.Fatalf("re-advertised withdrawn = %+v", got)
	}
	if got := findRoute(t, p.s, p.net, p.a, "2001:db8:2::/48"); got.State != store.SubnetRouteAdvertised || got.RevokedAt != nil || got.RevokedBy != nil {
		t.Fatalf("re-advertised revoked = %+v", got)
	}

	// Withdrawing an approved route bumps revision, writes outbox and audit route.withdraw with actor node:<uuid>.
	posWithdraw, _ := p.s.LatestOutboxCommitPos(ctx)
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, nil, t0+10); err != nil {
		t.Fatal(err)
	}
	if got := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24"); got.State != store.SubnetRouteWithdrawn || got.ApprovedAt != nil || got.ApprovedBy != nil {
		t.Fatalf("withdrawn approved route = %+v", got)
	}
	if n, _ := p.s.GetNetwork(ctx, p.net); n.PolicyRevision != revBefore+1 {
		t.Fatalf("withdrawing approved route revision = %d, want %d", n.PolicyRevision, revBefore+1)
	}
	if evs, _ := p.s.ListOutboxAfter(ctx, p.net, posWithdraw, 10); len(evs) != 1 || evs[0].ChangeKind != store.RouteUpdatedChangeKind {
		t.Fatalf("withdraw outbox = %+v", evs)
	}
	audits, err := p.s.QueryAuditEvents(ctx, store.AuditQuery{NetworkID: &p.net, Action: store.AuditActionRouteWithdraw})
	if err != nil || len(audits.Items) != 1 {
		t.Fatalf("withdraw audits = %+v, %v", audits, err)
	}
	ev := audits.Items[0]
	if ev.Actor != "node:"+p.a.String() || store.ID(ev.TargetID) != r4.RouteID {
		t.Fatalf("withdraw audit actor/target = %q / %x", ev.Actor, ev.TargetID)
	}
	var meta map[string]any
	_ = json.Unmarshal([]byte(ev.MetadataJSON), &meta)
	if len(meta) != 2 || meta["nodeId"] != p.a.String() || meta["prefix"] != "192.0.2.0/24" {
		t.Fatalf("withdraw audit metadata = %v", meta)
	}

	// Revoke from approved bumps revision and writes outbox + audit.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24"), t0+11); err != nil {
		t.Fatal(err)
	}
	rRe := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: rRe.RouteID, ActorID: actor, NowUnix: t0 + 12, Audit: routeAudit(store.AuditActionRouteApprove, &rRe.RouteID, t0+12)}); err != nil {
		t.Fatal(err)
	}
	posRevoke, _ := p.s.LatestOutboxCommitPos(ctx)
	revBeforeRevoke := revBefore + 2
	if _, err := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: rRe.RouteID, ActorID: actor, NowUnix: t0 + 13, Audit: routeAudit(store.AuditActionRouteRevoke, &rRe.RouteID, t0+13)}); err != nil {
		t.Fatal(err)
	}
	if n, _ := p.s.GetNetwork(ctx, p.net); n.PolicyRevision != revBeforeRevoke+1 {
		t.Fatalf("revoking approved route revision = %d, want %d", n.PolicyRevision, revBeforeRevoke+1)
	}
	if evs, _ := p.s.ListOutboxAfter(ctx, p.net, posRevoke, 10); len(evs) != 1 || evs[0].ChangeKind != store.RouteUpdatedChangeKind {
		t.Fatalf("revoke approved outbox = %+v", evs)
	}
}

func TestAB18_SubnetRoutesValidationAndConflicts(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)

	// Invalid / forbidden / overlay-overlapping lists are rejected with nothing stored.
	snap := routeDBState(t, p.s, p.net)
	badLists := []struct {
		name string
		list []netip.Prefix
	}{
		{"duplicate", mustPrefixes("192.0.2.0/24", "192.0.2.0/24")},
		{"unsorted", mustPrefixes("198.51.100.0/24", "192.0.2.0/24")},
		{"overlap", mustPrefixes("192.0.2.0/24", "192.0.2.0/25")},
		{"non-canonical host bits", mustPrefixes("192.0.2.1/24")},
		{"default IPv4", mustPrefixes("0.0.0.0/0")},
		{"default IPv6", mustPrefixes("::/0")},
		{"loopback", mustPrefixes("127.0.0.0/8")},
		{"link-local", mustPrefixes("169.254.0.0/16")},
		{"multicast", mustPrefixes("224.0.0.0/4")},
		{"IPv6 link-local", mustPrefixes("fe80::/10")},
		{"IPv6 multicast", mustPrefixes("ff00::/8")},
		{"exact overlay IPv4", mustPrefixes("100.64.88.0/24")},
		{"narrower overlay IPv4", mustPrefixes("100.64.88.128/25")},
		{"wider overlay IPv4", mustPrefixes("100.64.0.0/16")},
		{"exact overlay IPv6", mustPrefixes("fd12:3456:88::/48")},
		{"narrower overlay IPv6", mustPrefixes("fd12:3456:88:1::/64")},
		{"wider overlay IPv6", mustPrefixes("fd12:3456::/32")},
		{"valid plus overlay overlap", mustPrefixes("192.0.2.0/24", "100.64.88.0/24")},
		{"zero invalid prefix", []netip.Prefix{{}}},
		{"17 > MaxPerNode", mustPrefixes("192.0.2.0/32", "192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.4/32", "192.0.2.5/32", "192.0.2.6/32", "192.0.2.7/32", "192.0.2.8/32", "192.0.2.9/32", "192.0.2.10/32", "192.0.2.11/32", "192.0.2.12/32", "192.0.2.13/32", "192.0.2.14/32", "192.0.2.15/32", "192.0.2.16/32")},
	}
	for _, tc := range badLists {
		if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, tc.list, t0+1); !errors.Is(err, store.ErrInvalidInput) {
			t.Errorf("%s (%v): err = %v, want ErrInvalidInput", tc.name, tc.list, err)
		}
	}
	if routeDBState(t, p.s, p.net) != snap {
		t.Fatal("invalid advertisement modified database")
	}

	// Non-active node / missing / cross-network node refused.
	otherNet := addNetwork(t, p.s, "foreign-net", "100.64.91.0/24", "fd12:3456:91::/48")
	wantErr(t, "missing node", func() error {
		_, e := p.s.SetAdvertisedRoutes(ctx, p.net, mustID(t), mustPrefixes("192.0.2.0/24"), t0+1)
		return e
	}(), store.ErrNotFound)
	wantErr(t, "foreign network node", func() error {
		_, e := p.s.SetAdvertisedRoutes(ctx, otherNet, p.a, mustPrefixes("192.0.2.0/24"), t0+1)
		return e
	}(), store.ErrNotFound)

	// Node A gets 192.0.2.0/24 approved, and 2001:db8:a::/48 approved.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "2001:db8:a::/48"), t0+1); err != nil {
		t.Fatal(err)
	}
	a4 := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24")
	a6 := findRoute(t, p.s, p.net, p.a, "2001:db8:a::/48")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: a4.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &a4.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: a6.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &a6.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}

	// Node B can advertise equal, wider, narrower, and other-family prefixes.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/24", "2001:db8:b::/48"), t0+3); err != nil {
		t.Fatal(err)
	}
	bEqual := findRoute(t, p.s, p.net, p.b, "192.0.2.0/24")
	bOtherFam := findRoute(t, p.s, p.net, p.b, "2001:db8:b::/48")
	wantErr(t, "equal conflict", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bEqual.RouteID, ActorID: actor, NowUnix: t0 + 4, Audit: routeAudit(store.AuditActionRouteApprove, &bEqual.RouteID, t0+4)})
		return e
	}(), store.ErrSubnetRouteConflict)

	// Other family succeeds.
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bOtherFam.RouteID, ActorID: actor, NowUnix: t0 + 4, Audit: routeAudit(store.AuditActionRouteApprove, &bOtherFam.RouteID, t0+4)}); err != nil {
		t.Fatalf("other family approve failed: %v", err)
	}

	// Wider prefix conflict.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.0.0/16"), t0+5); err != nil {
		t.Fatal(err)
	}
	bWider := findRoute(t, p.s, p.net, p.b, "192.0.0.0/16")
	wantErr(t, "wider conflict", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bWider.RouteID, ActorID: actor, NowUnix: t0 + 6, Audit: routeAudit(store.AuditActionRouteApprove, &bWider.RouteID, t0+6)})
		return e
	}(), store.ErrSubnetRouteConflict)

	// Narrower prefix conflict.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("192.0.2.0/25"), t0+7); err != nil {
		t.Fatal(err)
	}
	bNarrower := findRoute(t, p.s, p.net, p.b, "192.0.2.0/25")
	wantErr(t, "narrower conflict", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bNarrower.RouteID, ActorID: actor, NowUnix: t0 + 8, Audit: routeAudit(store.AuditActionRouteApprove, &bNarrower.RouteID, t0+8)})
		return e
	}(), store.ErrSubnetRouteConflict)

	// Conflict still holds when node A is disabled or expired.
	if err := p.move(p.a, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "conflict with disabled node", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bNarrower.RouteID, ActorID: actor, NowUnix: t0 + 21, Audit: routeAudit(store.AuditActionRouteApprove, &bNarrower.RouteID, t0+21)})
		return e
	}(), store.ErrSubnetRouteConflict)
	if err := p.move(p.a, store.NodeStateExpired); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "conflict with expired node", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bNarrower.RouteID, ActorID: actor, NowUnix: t0 + 22, Audit: routeAudit(store.AuditActionRouteApprove, &bNarrower.RouteID, t0+22)})
		return e
	}(), store.ErrSubnetRouteConflict)

	// Approving a route on an inactive node is refused with ErrConflict.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.c, mustPrefixes("198.51.100.0/24"), t0+23); err != nil {
		t.Fatal(err)
	}
	cRoute := findRoute(t, p.s, p.net, p.c, "198.51.100.0/24")
	if err := p.move(p.c, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "approve on disabled node", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: cRoute.RouteID, ActorID: actor, NowUnix: t0 + 24, Audit: routeAudit(store.AuditActionRouteApprove, &cRoute.RouteID, t0+24)})
		return e
	}(), store.ErrConflict)
	wantErr(t, "SetAdvertisedRoutes on disabled node", func() error {
		_, e := p.s.SetAdvertisedRoutes(ctx, p.net, p.c, mustPrefixes("198.51.100.0/24"), t0+25)
		return e
	}(), store.ErrInvalidTransition)

	// Own-node overlapping row in DB does not conflict with approving another route of the same node.
	ownOverlapID := mustID(t)
	if _, err := p.s.RawDBForTesting().ExecContext(ctx,
		`INSERT INTO subnet_routes (route_id, network_id, node_id, prefix, family, state, advertised_at, updated_at)
		 VALUES (?, ?, ?, '2001:db8:b:1::/64', 6, 'advertised', ?, ?)`,
		ownOverlapID[:], p.net[:], p.b[:], t0+26, t0+26); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: ownOverlapID, ActorID: actor, NowUnix: t0 + 27, Audit: routeAudit(store.AuditActionRouteApprove, &ownOverlapID, t0+27)}); err != nil {
		t.Fatalf("own-node overlapping route should not conflict: %v", err)
	}
}

func TestAB18_SubnetRouteLimit(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)

	// Create 5 routers total (a, b, c + 2 more), each advertising 13..16 prefixes = 65 total.
	nodes := []store.ID{p.a, p.b, p.c, p.enroll(4, "d"), p.enroll(5, "e")}
	var routeIDs []store.ID
	for ni, nid := range nodes {
		var list []netip.Prefix
		count := 13
		if ni == 4 {
			count = 13
		}
		for i := range count {
			list = append(list, netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.0/24", ni, i)))
		}
		if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, nid, list, t0+1); err != nil {
			t.Fatalf("node %d advertise: %v", ni, err)
		}
		page, err := p.s.ListSubnetRoutes(ctx, p.net, store.SubnetRouteFilter{NodeID: &nid}, store.PageRequest{Limit: store.MaxPageLimit})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			routeIDs = append(routeIDs, r.RouteID)
		}
	}
	if len(routeIDs) != subnet.MaxPerNetwork+1 {
		t.Fatalf("got %d routes, want %d", len(routeIDs), subnet.MaxPerNetwork+1)
	}
	for i := range subnet.MaxPerNetwork {
		rid := routeIDs[i]
		if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: rid, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &rid, t0+2)}); err != nil {
			t.Fatalf("approve %d: %v", i, err)
		}
	}
	extra := routeIDs[subnet.MaxPerNetwork]
	wantErr(t, "65th approved route", func() error {
		_, e := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: extra, ActorID: actor, NowUnix: t0 + 3, Audit: routeAudit(store.AuditActionRouteApprove, &extra, t0+3)})
		return e
	}(), store.ErrSubnetRouteLimit)

	// Revoking one frees a slot.
	first := routeIDs[0]
	if _, err := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: first, ActorID: actor, NowUnix: t0 + 4, Audit: routeAudit(store.AuditActionRouteRevoke, &first, t0+4)}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: extra, ActorID: actor, NowUnix: t0 + 5, Audit: routeAudit(store.AuditActionRouteApprove, &extra, t0+5)}); err != nil {
		t.Fatalf("approve after revoke failed: %v", err)
	}
}

func TestSQLite_SubnetRoutes_EndedRowBound(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)

	// Generate 70 ended rows via advertise + withdraw with advancing timestamps.
	const total = store.MaxEndedSubnetRoutesPerNode + 6
	for i := range total {
		prefix := fmt.Sprintf("198.18.%d.0/24", i)
		ts := t0 + int64(2*i)
		if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes(prefix), ts); err != nil {
			t.Fatal(err)
		}
		if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, nil, ts+1); err != nil {
			t.Fatal(err)
		}
	}
	page, err := p.s.ListSubnetRoutes(ctx, p.net, store.SubnetRouteFilter{NodeID: &p.a}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != store.MaxEndedSubnetRoutesPerNode {
		t.Fatalf("ended rows = %d, want %d", len(page.Items), store.MaxEndedSubnetRoutesPerNode)
	}
	seen := map[string]bool{}
	for _, r := range page.Items {
		seen[r.Prefix.String()] = true
	}
	for i := range 6 {
		old := fmt.Sprintf("198.18.%d.0/24", i)
		if seen[old] {
			t.Errorf("oldest ended row %s was not trimmed", old)
		}
	}
	newest := fmt.Sprintf("198.18.%d.0/24", total-1)
	if !seen[newest] {
		t.Errorf("newest ended row %s was wrongly trimmed", newest)
	}

	// Revoking in the exact same second when already at the cap must keep and return the revoked row.
	sameTS := t0 + int64(2*total)
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("203.0.113.0/24"), sameTS); err != nil {
		t.Fatal(err)
	}
	r := findRoute(t, p.s, p.net, p.a, "203.0.113.0/24")
	got, err := p.s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r.RouteID, ActorID: actor, NowUnix: sameTS, Audit: routeAudit(store.AuditActionRouteRevoke, &r.RouteID, sameTS)})
	if err != nil || got.RouteID != r.RouteID || got.State != store.SubnetRouteRevoked {
		t.Fatalf("revoke at cap = %+v, %v", got, err)
	}
	if n := countRows(t, p.s, `SELECT COUNT(*) FROM subnet_routes WHERE network_id = ? AND node_id = ? AND state IN ('withdrawn', 'revoked')`, p.net[:], p.a[:]); n != store.MaxEndedSubnetRoutesPerNode {
		t.Fatalf("ended rows after revoke = %d, want %d", n, store.MaxEndedSubnetRoutesPerNode)
	}
}

func TestAB13_RemovedNodeWithdrawsRoutes(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)

	// Node A: one advertised, one approved.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.a, mustPrefixes("192.0.2.0/24", "198.51.100.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	aApp := findRoute(t, p.s, p.net, p.a, "192.0.2.0/24")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: aApp.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &aApp.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}

	// Node B: one approved (will be removed from expired state).
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.b, mustPrefixes("203.0.113.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	bApp := findRoute(t, p.s, p.net, p.b, "203.0.113.0/24")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: bApp.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &bApp.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}

	// Disabled and expired leave route states unchanged.
	if err := p.move(p.a, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}
	if findRoute(t, p.s, p.net, p.a, "192.0.2.0/24").State != store.SubnetRouteApproved || findRoute(t, p.s, p.net, p.a, "198.51.100.0/24").State != store.SubnetRouteAdvertised {
		t.Fatal("disabled changed route states")
	}
	if err := p.move(p.b, store.NodeStateExpired); err != nil {
		t.Fatal(err)
	}
	if findRoute(t, p.s, p.net, p.b, "203.0.113.0/24").State != store.SubnetRouteApproved {
		t.Fatal("expired changed route state")
	}

	// Fault on removal rolls back route withdrawal too.
	p.s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if err := p.move(p.a, store.NodeStateRemoved); err == nil {
		t.Fatal("expected injected fault on removal")
	}
	p.s.SetFaultHookForTesting("")
	if findRoute(t, p.s, p.net, p.a, "192.0.2.0/24").State != store.SubnetRouteApproved {
		t.Fatal("failed removal withdrew approved route")
	}

	// Clean removal withdraws both advertised and approved routes.
	if err := p.move(p.a, store.NodeStateRemoved); err != nil {
		t.Fatal(err)
	}
	if findRoute(t, p.s, p.net, p.a, "192.0.2.0/24").State != store.SubnetRouteWithdrawn || findRoute(t, p.s, p.net, p.a, "198.51.100.0/24").State != store.SubnetRouteWithdrawn {
		t.Fatal("removal of disabled node did not withdraw its routes")
	}
	if err := p.move(p.b, store.NodeStateRemoved); err != nil {
		t.Fatal(err)
	}
	if findRoute(t, p.s, p.net, p.b, "203.0.113.0/24").State != store.SubnetRouteWithdrawn {
		t.Fatal("removal of expired node did not withdraw its route")
	}
}

func TestSQLite_SubnetRoutes_ApprovedRoutesTxOrderAndFiltering(t *testing.T) {
	ctx := context.Background()
	p := newPolicyNet(t)
	actor := mustID(t)

	// Sort node IDs so we know which comes first.
	pair := []store.ID{p.a, p.b}
	slices.SortFunc(pair, func(x, y store.ID) int { return strings.Compare(x.String(), y.String()) })
	first, second := pair[0], pair[1]

	// First node: 10.0.0.0/8, 2.0.0.0/8, 2001:db8::/48 approved, plus 192.0.2.0/24 advertised.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, first, mustPrefixes("2.0.0.0/8", "10.0.0.0/8", "192.0.2.0/24", "2001:db8::/48"), t0+1); err != nil {
		t.Fatal(err)
	}
	for _, pref := range []string{"2.0.0.0/8", "10.0.0.0/8", "2001:db8::/48"} {
		r := findRoute(t, p.s, p.net, first, pref)
		if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r.RouteID, t0+2)}); err != nil {
			t.Fatal(err)
		}
	}
	// Second node: 198.51.100.0/24 approved.
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, second, mustPrefixes("198.51.100.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	r2 := findRoute(t, p.s, p.net, second, "198.51.100.0/24")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r2.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r2.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}
	// Third node: approved then disabled (must be excluded).
	if _, err := p.s.SetAdvertisedRoutes(ctx, p.net, p.c, mustPrefixes("203.0.113.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	r3 := findRoute(t, p.s, p.net, p.c, "203.0.113.0/24")
	if _, err := p.s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: p.net, RouteID: r3.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r3.RouteID, t0+2)}); err != nil {
		t.Fatal(err)
	}
	if err := p.move(p.c, store.NodeStateDisabled); err != nil {
		t.Fatal(err)
	}

	got, err := p.s.ApprovedRoutesForTesting(ctx, p.net)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		first.String() + ":2.0.0.0/8",
		first.String() + ":10.0.0.0/8",
		first.String() + ":2001:db8::/48",
		second.String() + ":198.51.100.0/24",
	}
	var gotKeys []string
	for _, r := range got {
		gotKeys = append(gotKeys, r.NodeID.String()+":"+r.Prefix.String())
	}
	if !slices.Equal(gotKeys, want) {
		t.Fatalf("approvedRoutesTx = %v, want %v", gotKeys, want)
	}
}

func TestSQLite_SubnetRoutes_FaultRollbackWithReopen(t *testing.T) {
	ctx := t.Context()
	actor := mustID(t)
	run := func(name string, steps []sqlite.FaultStep, prepare func(*sqlite.Store, store.ID, store.ID) func(*sqlite.Store) error) {
		t.Run(name, func(t *testing.T) {
			cfg := sqlite.Config{Path: filepath.Join(t.TempDir(), "route-fault.db")}
			open := func() *sqlite.Store {
				t.Helper()
				s, err := sqlite.Open(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open()
			defer func() { _ = s.Close() }()
			netID := addNetwork(t, s, "rf", "100.64.92.0/24", "fd12:3456:92::/48")
			params := makeNodeNameEnrollmentParams(t, netID, createNodeNameTestCredential(t, s, netID, t0), "r1", 1, t0)
			params.AllocateIPs = nil
			params.StaticIPv4 = &[4]byte{100, 64, 92, 1}
			params.StaticIPv6 = &[16]byte{0xfd, 0x12, 0x34, 0x56, 0, 0x92, 15: 1}
			res, err := s.EnrollNode(ctx, params)
			if err != nil {
				t.Fatal(err)
			}
			apply := prepare(s, netID, res.Node.Node.NodeID)
			before := routeDBState(t, s, netID)
			for _, step := range steps {
				s.SetFaultHookForTesting(step)
				if err := apply(s); !errors.Is(err, store.ErrStorage) {
					t.Fatalf("step %s err = %v, want ErrStorage", step, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				s = open()
				if routeDBState(t, s, netID) != before {
					t.Fatalf("step %s leaked changes across reopen", step)
				}
			}
			if err := apply(s); err != nil {
				t.Fatalf("clean run after faults: %v", err)
			}
		})
	}

	all := []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}
	run("Approve", all, func(s *sqlite.Store, netID, nodeID store.ID) func(*sqlite.Store) error {
		if _, err := s.SetAdvertisedRoutes(ctx, netID, nodeID, mustPrefixes("192.0.2.0/24"), t0+1); err != nil {
			t.Fatal(err)
		}
		r := findRoute(t, s, netID, nodeID, "192.0.2.0/24")
		return func(st *sqlite.Store) error {
			_, err := st.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r.RouteID, t0+2)})
			return err
		}
	})
	run("RevokeApproved", all, func(s *sqlite.Store, netID, nodeID store.ID) func(*sqlite.Store) error {
		if _, err := s.SetAdvertisedRoutes(ctx, netID, nodeID, mustPrefixes("192.0.2.0/24"), t0+1); err != nil {
			t.Fatal(err)
		}
		r := findRoute(t, s, netID, nodeID, "192.0.2.0/24")
		if _, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r.RouteID, t0+2)}); err != nil {
			t.Fatal(err)
		}
		return func(st *sqlite.Store) error {
			_, err := st.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 3, Audit: routeAudit(store.AuditActionRouteRevoke, &r.RouteID, t0+3)})
			return err
		}
	})
	run("RevokeAdvertised", []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit}, func(s *sqlite.Store, netID, nodeID store.ID) func(*sqlite.Store) error {
		if _, err := s.SetAdvertisedRoutes(ctx, netID, nodeID, mustPrefixes("192.0.2.0/24"), t0+1); err != nil {
			t.Fatal(err)
		}
		r := findRoute(t, s, netID, nodeID, "192.0.2.0/24")
		return func(st *sqlite.Store) error {
			_, err := st.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteRevoke, &r.RouteID, t0+2)})
			return err
		}
	})
	run("WithdrawApproved", all, func(s *sqlite.Store, netID, nodeID store.ID) func(*sqlite.Store) error {
		if _, err := s.SetAdvertisedRoutes(ctx, netID, nodeID, mustPrefixes("192.0.2.0/24"), t0+1); err != nil {
			t.Fatal(err)
		}
		r := findRoute(t, s, netID, nodeID, "192.0.2.0/24")
		if _, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netID, RouteID: r.RouteID, ActorID: actor, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &r.RouteID, t0+2)}); err != nil {
			t.Fatal(err)
		}
		return func(st *sqlite.Store) error {
			_, err := st.SetAdvertisedRoutes(ctx, netID, nodeID, nil, t0+3)
			return err
		}
	})
}

func TestAB15_SubnetRoutesStoreIsolationAndFilters(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	signIn(t, s, "boss", 1, owner)
	adminA := signIn(t, s, "admin-a", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	auditorA := signIn(t, s, "auditor-a", 3, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA})
	memberA := signIn(t, s, "member-a", 4, store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})

	enroll := func(net store.ID, name string, seed byte) store.ID {
		p := makeNodeNameEnrollmentParams(t, net, createNodeNameTestCredential(t, s, net, t0), name, seed, t0)
		p.AllocateIPs = nil
		p.StaticIPv4 = &[4]byte{100, 64, seed, 2}
		p.StaticIPv6 = &[16]byte{0xfd, 0x00, 0x00, 0x0a, 15: seed}
		if net == netB {
			p.StaticIPv4 = &[4]byte{100, 65, seed, 2}
			p.StaticIPv6 = &[16]byte{0xfd, 0x00, 0x00, 0x0b, 15: seed}
		}
		res, err := s.EnrollNode(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return res.Node.Node.NodeID
	}
	nA := enroll(netA, "na", 1)
	nB := enroll(netB, "nb", 2)
	if _, err := s.SetAdvertisedRoutes(ctx, netA, nA, mustPrefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetAdvertisedRoutes(ctx, netB, nB, mustPrefixes("192.0.2.0/24"), t0+1); err != nil {
		t.Fatal(err)
	}
	rA := findRoute(t, s, netA, nA, "192.0.2.0/24")
	rB := findRoute(t, s, netB, nB, "192.0.2.0/24")

	// Cross-network access and RBAC checks.
	read := func(who person, perm store.Permission, net, rid store.ID) error {
		_, err := who.as(s, perm, store.Access{NetworkID: &net}).GetSubnetRoute(ctx, net, rid)
		return err
	}
	approve := func(who person, net, rid store.ID) error {
		_, err := who.as(s, store.PermRouteApprove, store.Access{NetworkID: &net}).ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: net, RouteID: rid, ActorID: who.id, NowUnix: t0 + 2, Audit: routeAudit(store.AuditActionRouteApprove, &rid, t0+2)})
		return err
	}
	wantErr(t, "member reads", read(memberA, store.PermRouteRead, netA, rA.RouteID), store.ErrForbidden)
	wantErr(t, "auditor reads own", read(auditorA, store.PermRouteRead, netA, rA.RouteID), nil)
	wantErr(t, "auditor approves", approve(auditorA, netA, rA.RouteID), store.ErrForbidden)
	wantErr(t, "adminA reads B net", read(adminA, store.PermRouteRead, netB, rB.RouteID), store.ErrNotFound)
	wantErr(t, "adminA reads B route under A", read(adminA, store.PermRouteRead, netA, rB.RouteID), store.ErrNotFound)
	wantErr(t, "adminA approves B route under A", approve(adminA, netA, rB.RouteID), store.ErrNotFound)
	wantErr(t, "adminA approves A", approve(adminA, netA, rA.RouteID), nil)

	// Pagination + state filter.
	adv := store.SubnetRouteAdvertised
	seen, cursor := 0, ""
	for range 5 {
		page, err := auditorA.as(s, store.PermRouteRead, store.Access{NetworkID: &netA}).ListSubnetRoutes(ctx, netA, store.SubnetRouteFilter{State: &adv, NodeID: &nA}, store.PageRequest{Limit: 1, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		seen += len(page.Items)
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	if seen != 2 {
		t.Fatalf("filtered paginated count = %d, want 2", seen)
	}

	// API token scoping.
	tokUser := addUser(t, s, "tok-user", store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	nonce := enableTOTP(t, s, tokUser, 9, 100)
	tp := tokenParams(t, tokUser, 11, &netA, "route:read")
	tp.Factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 101}
	if _, err := s.CreateAPIToken(ctx, tp); err != nil {
		t.Fatal(err)
	}
	readRepo := byToken(s, 11, tp.TokenID, store.PermRouteRead, store.Access{NetworkID: &netA})
	if _, err := readRepo.GetSubnetRoute(ctx, netA, rA.RouteID); err != nil {
		t.Fatalf("token route:read failed: %v", err)
	}
	approveRepo := byToken(s, 11, tp.TokenID, store.PermRouteApprove, store.Access{NetworkID: &netA})
	_, err := approveRepo.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: netA, RouteID: rA.RouteID, ActorID: tokUser, NowUnix: t0 + 3, Audit: routeAudit(store.AuditActionRouteApprove, &rA.RouteID, t0+3)})
	wantErr(t, "read-only token approves", err, store.ErrForbidden)
}
