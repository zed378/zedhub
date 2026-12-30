package sqlite_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func addApprovalNetwork(t *testing.T, s *sqlite.Store, name, v4, v6 string, requireApproval bool) store.ID {
	t.Helper()
	id := mustID(t)
	if _, err := s.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID:        id,
		Name:             name,
		IPv4Prefix:       v4,
		IPv6ULAPrefix:    v6,
		RequireApproval:  requireApproval,
		NodeKeyLifetimeS: 3600,
		NowUnix:          t0,
		Audit:            testAudit(store.AuditActionNetworkCreate, "network", &id, t0),
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func makeJoinParams(t *testing.T, netID store.ID, opID string, machine, nodePub [32]byte, codeHMAC [32]byte, now int64) store.CreateJoinRequestParams {
	t.Helper()
	reqID := mustID(t)
	return store.CreateJoinRequestParams{
		RequestID:     reqID,
		NetworkID:     netID,
		MachinePubKey: machine,
		NodePubKey:    nodePub,
		ClientOpID:    []byte(opID),
		SuggestedName: "laptop",
		CodeHMAC:      &codeHMAC,
		NowUnix:       now,
		Audit:         testAudit(store.AuditActionJoinCreate, "join_request", &reqID, now),
	}
}

func createJoin(ctx context.Context, s *sqlite.Store, params store.CreateJoinRequestParams) (*store.JoinRequest, error) {
	res, err := s.CreateJoinRequest(ctx, params)
	if err != nil {
		return nil, err
	}
	return res.Request, nil
}

func dumpJoinState(t *testing.T, s *sqlite.Store) string {
	t.Helper()
	var out strings.Builder
	for _, table := range []string{
		"networks", "nodes", "node_public_keys", "address_allocations",
		"node_tags", "preauth_credentials", "enrollment_retry_bindings",
		"join_requests", "relay_revocations", "audit_events", "netmap_outbox",
	} {
		rows, err := s.RawDBForTesting().Query("SELECT * FROM " + table + " ORDER BY 1") // #nosec G202 -- fixed names.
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
			fmt.Fprintf(&out, "%s %x\n", table, vals)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}

func TestSQLite_JoinRequests_SchemaConstraintsAndTriggers(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "schema-net", "100.64.10.0/24", "fd00:10::/48", false)
	db := s.RawDBForTesting()
	reqID := mustID(t)
	mKey := randBytes32(t)
	nKey := randBytes32(t)
	code := randBytes32(t)

	// awaiting_user with NULL code_hmac must fail CHECK.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO join_requests (request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, client_op_id, suggested_name, state, code_hmac, created_at, updated_at, expires_at)
		 VALUES (?, ?, 'enroll', NULL, ?, ?, X'01', 'a', 'awaiting_user', NULL, ?, ?, ?)`,
		reqID[:], netID[:], mKey[:], nKey[:], t0, t0, t0+600); err == nil {
		t.Fatal("expected awaiting_user with NULL code_hmac to fail CHECK")
	}

	// awaiting_approval with non-NULL code_hmac must fail CHECK.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO join_requests (request_id, network_id, purpose, node_id, machine_pubkey, node_pubkey, client_op_id, suggested_name, state, code_hmac, created_at, updated_at, expires_at)
		 VALUES (?, ?, 'enroll', NULL, ?, ?, X'01', 'a', 'awaiting_approval', ?, ?, ?, ?)`,
		reqID[:], netID[:], mKey[:], nKey[:], code[:], t0, t0, t0+600); err == nil {
		t.Fatal("expected awaiting_approval with code_hmac to fail CHECK")
	}

	// Valid enroll awaiting_user row.
	if _, err := createJoin(ctx, s, makeJoinParams(t, netID, "op-1", mKey, nKey, code, t0)); err != nil {
		t.Fatal(err)
	}

	// Cross-table trigger refuses inserting a node whose machine key has an open enroll request.
	nodeID := mustID(t)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, created_at, updated_at)
		 VALUES (?, ?, ?, 'active', 'sneaky', ?, ?)`,
		nodeID[:], netID[:], mKey[:], t0, t0); err == nil {
		t.Fatal("expected nodes_no_open_enroll_machine trigger to abort insert")
	}

	// Partial unique index refuses a second open request with the same code_hmac.
	reqID2 := mustID(t)
	mKey2, nKey2 := randBytes32(t), randBytes32(t)
	_, err := createJoin(ctx, s, store.CreateJoinRequestParams{
		RequestID: reqID2, NetworkID: netID, MachinePubKey: mKey2, NodePubKey: nKey2,
		ClientOpID: []byte("op-2"), SuggestedName: "b", CodeHMAC: &code, NowUnix: t0,
		Audit: testAudit(store.AuditActionJoinCreate, "join_request", &reqID2, t0),
	})
	wantErr(t, "duplicate code_hmac", err, store.ErrConflict)

	// Confirm row is STRICT and does not leak code_hmac in audit metadata.
	audits, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range audits.Items {
		if strings.Contains(a.MetadataJSON, fmt.Sprintf("%x", code)) {
			t.Fatal("audit metadata leaked code_hmac")
		}
	}
}

func TestSQLite_JoinRequests_InteractiveEnrollAndApproval(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netNoApp := addApprovalNetwork(t, s, "open-net", "100.64.20.0/24", "fd00:20::/48", false)
	netApp := addApprovalNetwork(t, s, "gated-net", "100.64.21.0/24", "fd00:21::/48", true)
	alice := addUser(t, s, "alice", memberOf(netNoApp), memberOf(netApp))
	admin := addUser(t, s, "admin", store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netApp})
	boss := addUser(t, s, "boss", owner)

	// 1. Network without approval: member confirmation creates active node immediately with NodeID = RequestID.
	m1, n1, c1 := randBytes32(t), randBytes32(t), randBytes32(t)
	p1 := makeJoinParams(t, netNoApp, "op-1", m1, n1, c1, t0)
	jr1, err := createJoin(ctx, s, p1)
	if err != nil {
		t.Fatal(err)
	}
	if jr1.State != store.JoinStateAwaitingUser || jr1.Purpose != store.JoinPurposeEnroll || jr1.NodeID != nil || jr1.ExpiresAt != t0+store.JoinCodeLifetimeSeconds {
		t.Fatalf("unexpected join request: %+v", jr1)
	}
	found, err := s.FindJoinRequestByCode(ctx, c1, alice, t0+1)
	if err != nil || found.RequestID != jr1.RequestID {
		t.Fatalf("FindJoinRequestByCode = %+v, %v", found, err)
	}
	_, err = s.FindJoinRequestByCode(ctx, c1, alice, t0+store.JoinCodeLifetimeSeconds)
	wantErr(t, "expired code lookup", err, store.ErrNotFound)

	// Wrong machine key returns ErrPrecondition without closing the request.
	_, err = s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c1, MachinePubKey: randBytes32(t), UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr1.RequestID, t0+1),
	})
	wantErr(t, "wrong machine key", err, store.ErrPrecondition)

	res1, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c1, MachinePubKey: m1, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 2, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr1.RequestID, t0+2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res1.Request.State != store.JoinStateClosed || *res1.Request.Outcome != store.JoinOutcomeApproved ||
		res1.Node == nil || res1.Node.Node.NodeID != jr1.RequestID ||
		res1.Node.Node.OwnerUserID == nil || *res1.Node.Node.OwnerUserID != alice {
		t.Fatalf("unexpected direct approval result: %+v", res1)
	}

	// 2. Network with approval: member confirmation waits 24h; admin/owner approve immediately.
	m2, n2, c2 := randBytes32(t), randBytes32(t), randBytes32(t)
	jr2, err := createJoin(ctx, s, makeJoinParams(t, netApp, "op-2", m2, n2, c2, t0))
	if err != nil {
		t.Fatal(err)
	}
	res2, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c2, MachinePubKey: m2, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 5, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr2.RequestID, t0+5),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Node != nil || res2.Request.State != store.JoinStateAwaitingApproval ||
		res2.Request.ExpiresAt != t0+5+store.JoinApprovalWaitSeconds ||
		res2.Request.ConfirmedByUserID == nil || *res2.Request.ConfirmedByUserID != alice {
		t.Fatalf("unexpected awaiting_approval result: %+v", res2)
	}
	// Code is cleared once confirmed.
	_, err = s.FindJoinRequestByCode(ctx, c2, alice, t0+6)
	wantErr(t, "code after confirm", err, store.ErrNotFound)

	// No node exists yet.
	_, err = s.GetNode(ctx, netApp, jr2.RequestID)
	wantErr(t, "node before approval", err, store.ErrNotFound)

	// Approve without tags keeps alice as owner.
	app2, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netApp, RequestID: jr2.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 10, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr2.RequestID, t0+10),
	})
	if err != nil {
		t.Fatal(err)
	}
	if app2.Node == nil || app2.Node.Node.NodeID != jr2.RequestID ||
		app2.Node.Node.OwnerUserID == nil || *app2.Node.Node.OwnerUserID != alice {
		t.Fatalf("unexpected approval result: %+v", app2)
	}

	// Admin confirmation approves immediately even on gated network.
	m3, n3, c3 := randBytes32(t), randBytes32(t), randBytes32(t)
	jr3, err := createJoin(ctx, s, makeJoinParams(t, netApp, "op-3", m3, n3, c3, t0))
	if err != nil {
		t.Fatal(err)
	}
	res3, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c3, MachinePubKey: m3, UserID: admin, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 12, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr3.RequestID, t0+12),
	})
	if err != nil || res3.Node == nil || *res3.Node.Node.OwnerUserID != admin {
		t.Fatalf("admin confirm = %+v, %v", res3, err)
	}

	// Global owner confirmation approves immediately and owns the node (ADR-206).
	m4, n4, c4 := randBytes32(t), randBytes32(t), randBytes32(t)
	jr4, err := createJoin(ctx, s, makeJoinParams(t, netApp, "op-4", m4, n4, c4, t0))
	if err != nil {
		t.Fatal(err)
	}
	res4, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c4, MachinePubKey: m4, UserID: boss, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 13, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr4.RequestID, t0+13),
	})
	if err != nil || res4.Node == nil || *res4.Node.Node.OwnerUserID != boss {
		t.Fatalf("owner confirm = %+v, %v", res4, err)
	}

	// Tags at approval clear the owner.
	tagID := mustID(t)
	if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: netApp, Name: "srv", NowUnix: t0, Audit: testAudit("tag.create", "tag", &tagID, t0)}); err != nil {
		t.Fatal(err)
	}
	m5, n5, c5 := randBytes32(t), randBytes32(t), randBytes32(t)
	jr5, err := createJoin(ctx, s, makeJoinParams(t, netApp, "op-5", m5, n5, c5, t0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c5, MachinePubKey: m5, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 14, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr5.RequestID, t0+14),
	}); err != nil {
		t.Fatal(err)
	}
	app5, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netApp, RequestID: jr5.RequestID, TagIDs: []store.ID{tagID}, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 15, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr5.RequestID, t0+15),
	})
	if err != nil {
		t.Fatal(err)
	}
	if app5.Node.Node.OwnerUserID != nil || !slices.Equal(app5.Node.TagIDs, []store.ID{tagID}) {
		t.Fatalf("tags at approval did not clear owner: %+v", app5.Node)
	}
}

func TestSQLite_JoinRequests_RetryAndKeyUniqueness(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "retry-net", "100.64.22.0/24", "fd00:22::/48", true)
	otherNet := addApprovalNetwork(t, s, "other-net", "100.64.23.0/24", "fd00:23::/48", true)
	alice := addUser(t, s, "alice", memberOf(netID))

	mKey, nKey, c1, c2, c3 := randBytes32(t), randBytes32(t), randBytes32(t), randBytes32(t), randBytes32(t)
	first, err := createJoin(ctx, s, makeJoinParams(t, netID, "op-a", mKey, nKey, c1, t0))
	if err != nil {
		t.Fatal(err)
	}

	// Without a new code a repeated request only reads.
	before := dumpJoinState(t, s)
	params := makeJoinParams(t, netID, "op-a", mKey, nKey, c1, t0+5)
	params.CodeHMAC = nil
	if asked, err := createJoin(ctx, s, params); err != nil || asked.RequestID != first.RequestID || asked.State != store.JoinStateAwaitingUser {
		t.Fatalf("asked again = %+v, %v", asked, err)
	}
	_, err = createJoin(ctx, s, makeJoinParams(t, netID, "op-a", mKey, nKey, c2, t0+store.JoinReplaceIntervalSeconds-1))
	wantErr(t, "another code too soon", err, store.ErrJoinRequestLimit)
	if after := dumpJoinState(t, s); after != before {
		t.Fatal("reading a request or a refused code changed the state")
	}

	t1 := t0 + store.JoinReplaceIntervalSeconds
	sameOp, err := createJoin(ctx, s, makeJoinParams(t, netID, "op-a", mKey, nKey, c2, t1))
	if err != nil || sameOp.RequestID != first.RequestID || sameOp.ExpiresAt != t1+store.JoinCodeLifetimeSeconds {
		t.Fatalf("same op retry = %+v, %v", sameOp, err)
	}
	_, err = s.FindJoinRequestByCode(ctx, c1, alice, t1)
	wantErr(t, "replaced old code", err, store.ErrNotFound)
	if got, err := s.FindJoinRequestByCode(ctx, c2, alice, t1); err != nil || got.RequestID != first.RequestID {
		t.Fatalf("new code lookup = %+v, %v", got, err)
	}
	_, err = createJoin(ctx, s, makeJoinParams(t, netID, "op-a", mKey, randBytes32(t), c3, t1+60))
	wantErr(t, "same op with another node key", err, store.ErrConflict)

	// Another operation of the same device replaces the open request.
	t2 := t1 + store.JoinReplaceIntervalSeconds
	second, err := createJoin(ctx, s, makeJoinParams(t, netID, "op-b", mKey, nKey, c3, t2))
	if err != nil || second.RequestID == first.RequestID {
		t.Fatalf("new op retry = %+v, %v", second, err)
	}
	old, err := s.GetJoinRequest(ctx, netID, first.RequestID)
	if err != nil || old.State != store.JoinStateClosed || *old.Outcome != store.JoinOutcomeVoided {
		t.Fatalf("old request not voided: %+v, %v", old, err)
	}

	_, err = createJoin(ctx, s, makeJoinParams(t, netID, "op-c", randBytes32(t), nKey, randBytes32(t), t2+1))
	wantErr(t, "node_pubkey used by open request", err, store.ErrConflict)
	_, err = createJoin(ctx, s, makeJoinParams(t, otherNet, "op-b", mKey, randBytes32(t), randBytes32(t), t2+1))
	wantErr(t, "open request in other network", err, store.ErrMachineKeyUsed)

	// A request that waits for approval keeps its state, also if a code is asked.
	if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c3, MachinePubKey: mKey, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t2 + 2, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &second.RequestID, t2+2),
	}); err != nil {
		t.Fatal(err)
	}
	kept, err := createJoin(ctx, s, makeJoinParams(t, netID, "op-b", mKey, nKey, randBytes32(t), t2+60))
	if err != nil || kept.RequestID != second.RequestID || kept.State != store.JoinStateAwaitingApproval {
		t.Fatalf("awaiting_approval returned = %+v, %v", kept, err)
	}

	if _, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netID, RequestID: second.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t2 + 61, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &second.RequestID, t2+61),
	}); err != nil {
		t.Fatal(err)
	}
	params = makeJoinParams(t, netID, "op-b", mKey, nKey, c3, t2+62)
	params.CodeHMAC = nil
	if res, err := s.CreateJoinRequest(ctx, params); err != nil || res.Request != nil || res.Node == nil || res.Node.Node.NodeID != second.RequestID {
		t.Fatalf("asked after the approval = %+v, %v", res, err)
	}
	_, err = createJoin(ctx, s, makeJoinParams(t, netID, "op-reuse-nodepub", randBytes32(t), nKey, randBytes32(t), t2+63))
	wantErr(t, "node_pubkey used by node", err, store.ErrConflict)
}

// A device learns that its request ended, and starts again only after it ran out.
func TestSQLite_JoinRequests_ClosedOutcomes(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "closed-net", "100.64.24.0/24", "fd00:24::/48", true)
	ask := func(op string, machine, node [32]byte, code *[32]byte, now int64) (*store.JoinRequest, error) {
		p := makeJoinParams(t, netID, op, machine, node, [32]byte{1}, now)
		p.CodeHMAC = code
		return createJoin(ctx, s, p)
	}
	mKey, nKey, c1, c2 := randBytes32(t), randBytes32(t), randBytes32(t), randBytes32(t)
	_, err := ask("op", mKey, nKey, nil, t0)
	wantErr(t, "asked for an unknown request", err, store.ErrNotFound)

	first, err := ask("op", mKey, nKey, &c1, t0)
	if err != nil {
		t.Fatal(err)
	}
	end := t0 + store.JoinCodeLifetimeSeconds
	if n, err := s.MaintainJoinRequests(ctx, end, 10); err != nil || n != 1 {
		t.Fatalf("expire = %d, %v", n, err)
	}
	if jr, err := ask("op", mKey, nKey, nil, end); err != nil || *jr.Outcome != store.JoinOutcomeExpired {
		t.Fatalf("expired request = %+v, %v", jr, err)
	}
	again, err := ask("op", mKey, nKey, &c2, end)
	if err != nil || again.RequestID == first.RequestID || again.State != store.JoinStateAwaitingUser {
		t.Fatalf("login after expiry = %+v, %v", again, err)
	}
	if _, err := s.RejectJoinRequest(ctx, store.RejectJoinRequestParams{
		NetworkID: netID, RequestID: again.RequestID, NowUnix: end + 1,
		Audit: testAudit(store.AuditActionJoinReject, "join_request", &again.RequestID, end+1),
	}); err != nil {
		t.Fatal(err)
	}
	for _, code := range []*[32]byte{nil, &c1} {
		if jr, err := ask("op", mKey, nKey, code, end+60); err != nil || jr.RequestID != again.RequestID || *jr.Outcome != store.JoinOutcomeRejected {
			t.Fatalf("rejected request = %+v, %v", jr, err)
		}
	}
}

// ADR-206 points 4 and 5: a key with the same tags renews a node at once.
func TestAB13_JoinRequests_PreAuthRenewsNode(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	for i, approval := range []bool{false, true} {
		netID := addApprovalNetwork(t, s, fmt.Sprintf("renew-%d", i), fmt.Sprintf("100.64.%d.0/24", 25+i), fmt.Sprintf("fd00:%d::/48", 25+i), false)
		tag := mustID(t)
		if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tag, NetworkID: netID, Name: "db", NowUnix: t0, Audit: testAudit("tag.create", "tag", &tag, t0)}); err != nil {
			t.Fatal(err)
		}
		key := func(tags ...store.ID) []byte {
			_, tok, err := createTaggedCredential(t, s, netID, t0, tags...)
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}
		seed := byte(40 + 10*i)
		first := makeNodeNameEnrollmentParams(t, netID, key(tag), "db-1", seed, t0)
		made, err := s.EnrollNode(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		if approval {
			if _, err := s.RawDBForTesting().ExecContext(ctx, `UPDATE networks SET require_approval = 1 WHERE network_id = ?`, netID[:]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{NetworkID: netID, NodeID: made.Node.Node.NodeID, ToState: store.NodeStateExpired, NowUnix: t0 + 5, Audit: testAudit("node.expire", "node", &made.Node.Node.NodeID, t0+5)}); err != nil {
			t.Fatal(err)
		}
		renew := makeNodeNameEnrollmentParams(t, netID, key(), "db-1", seed+1, t0+10)
		renew.MachinePubKey, renew.AllowPending = first.MachinePubKey, true
		_, err = s.EnrollNode(ctx, renew)
		wantErr(t, "key without the tag", err, store.ErrConflict)
		renew.PresentedToken = key(tag)
		old := renew
		old.AllowPending = false
		if res, err := s.EnrollNode(ctx, old); err == nil {
			t.Fatalf("an agent before 1.3 renewed a node: %+v", res)
		}
		got, err := s.EnrollNode(ctx, renew)
		if err != nil || got.Pending != nil || got.Node.Node.NodeID != made.Node.Node.NodeID || got.Node.Node.State != store.NodeStateActive ||
			got.Node.ActiveKey.NodePubKey != renew.NodePubKey || got.Node.Allocation != made.Node.Allocation || !slices.Equal(got.Node.TagIDs, []store.ID{tag}) {
			t.Fatalf("renewed node = %+v, %v", got, err)
		}
		if again, err := s.EnrollNode(ctx, renew); err != nil || !again.Replayed || again.Node.Node.NodeID != made.Node.Node.NodeID {
			t.Fatalf("retry of the renewal = %+v, %v", again, err)
		}
	}
}

func TestSQLite_JoinRequests_Limits(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	net1 := addApprovalNetwork(t, s, "lim-1", "100.64.30.0/24", "fd00:30::/48", true)
	for i := range store.MaxAwaitingUserPerNetwork {
		if _, err := createJoin(ctx, s, makeJoinParams(t, net1, fmt.Sprintf("u-%d", i), randBytes32(t), randBytes32(t), randBytes32(t), t0)); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	_, err := createJoin(ctx, s, makeJoinParams(t, net1, "u-over", randBytes32(t), randBytes32(t), randBytes32(t), t0))
	wantErr(t, "awaiting_user per network limit", err, store.ErrJoinRequestLimit)

	// Fill global awaiting_user limit across additional networks.
	total := store.MaxAwaitingUserPerNetwork
	for nIdx := 2; total < store.MaxAwaitingUserTotal; nIdx++ {
		netID := addApprovalNetwork(t, s, fmt.Sprintf("lim-%d", nIdx), fmt.Sprintf("100.64.%d.0/24", 30+nIdx), fmt.Sprintf("fd00:%x::/48", 30+nIdx), true)
		for i := 0; i < store.MaxAwaitingUserPerNetwork && total < store.MaxAwaitingUserTotal; i++ {
			if _, err := createJoin(ctx, s, makeJoinParams(t, netID, fmt.Sprintf("g-%d-%d", nIdx, i), randBytes32(t), randBytes32(t), randBytes32(t), t0)); err != nil {
				t.Fatalf("global create %d: %v", total, err)
			}
			total++
		}
	}
	extraNet := addApprovalNetwork(t, s, "lim-extra", "100.64.200.0/24", "fd00:c8::/48", true)
	_, err = createJoin(ctx, s, makeJoinParams(t, extraNet, "g-over", randBytes32(t), randBytes32(t), randBytes32(t), t0))
	wantErr(t, "awaiting_user total limit", err, store.ErrJoinRequestLimit)

	// awaiting_approval per network limit via pre-auth keys.
	appNet := addApprovalNetwork(t, s, "app-lim", "100.64.201.0/24", "fd00:c9::/48", true)
	for i := range store.MaxAwaitingApprovalPerNetwork {
		tok := createNodeNameTestCredential(t, s, appNet, t0)
		params := makeNodeNameEnrollmentParams(t, appNet, tok, fmt.Sprintf("p-%d", i), byte(i), t0+1)
		params.AllowPending = true
		res, err := s.EnrollNode(ctx, params)
		if err != nil || res.Pending == nil {
			t.Fatalf("enroll pending %d: %+v, %v", i, res, err)
		}
	}
	tok := createNodeNameTestCredential(t, s, appNet, t0)
	over := makeNodeNameEnrollmentParams(t, appNet, tok, "p-over", 255, t0+1)
	over.AllowPending = true
	_, err = s.EnrollNode(ctx, over)
	wantErr(t, "awaiting_approval per network limit", err, store.ErrJoinRequestLimit)
}

func TestSQLite_JoinRequests_PreAuthApprovalTagsAndRejection(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "pa-net", "100.64.40.0/24", "fd00:40::/48", true)
	tagID := mustID(t)
	if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: netID, Name: "db", NowUnix: t0, Audit: testAudit("tag.create", "tag", &tagID, t0)}); err != nil {
		t.Fatal(err)
	}
	credID, tok, err := createTaggedCredential(t, s, netID, t0, tagID)
	if err != nil {
		t.Fatal(err)
	}
	params := makeNodeNameEnrollmentParams(t, netID, tok, "db-1", 1, t0+1)
	params.AllowPending = true
	res, err := s.EnrollNode(ctx, params)
	if err != nil || res.Pending == nil || res.Replayed || res.Pending.State != store.JoinStateAwaitingApproval ||
		res.Pending.CredentialID == nil || *res.Pending.CredentialID != credID {
		t.Fatalf("EnrollNode pending = %+v, %v", res, err)
	}
	// Single-use key is already consumed.
	cred, err := s.GetPreAuthCredential(ctx, netID, credID)
	if err != nil || cred.ConsumedAt == nil {
		t.Fatalf("expected consumed key: %+v, %v", cred, err)
	}
	// Retry finds the same awaiting_approval request.
	retry, err := s.EnrollNode(ctx, params)
	if err != nil || retry.Pending == nil || !retry.Replayed || retry.Pending.RequestID != res.Pending.RequestID {
		t.Fatalf("EnrollNode pending retry = %+v, %v", retry, err)
	}
	// Approve applies the key's tags and leaves owner nil.
	app, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netID, RequestID: res.Pending.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 5, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &res.Pending.RequestID, t0+5),
	})
	if err != nil || app.Node == nil || app.Node.Node.NodeID != res.Pending.RequestID ||
		app.Node.Node.OwnerUserID != nil || !slices.Equal(app.Node.TagIDs, []store.ID{tagID}) {
		t.Fatalf("approve pre-auth = %+v, %v", app, err)
	}
	// Retry after approval returns the committed node.
	afterApp, err := s.EnrollNode(ctx, params)
	if err != nil || afterApp.Pending != nil || !afterApp.Replayed || afterApp.Node.Node.NodeID != app.Node.Node.NodeID {
		t.Fatalf("EnrollNode retry after approval = %+v, %v", afterApp, err)
	}

	// Single-use key stays consumed after rejection.
	_, tok2, err := createTaggedCredential(t, s, netID, t0)
	if err != nil {
		t.Fatal(err)
	}
	rejected := makeNodeNameEnrollmentParams(t, netID, tok2, "rej-1", 2, t0+10)
	rejected.AllowPending = true
	res2, err := s.EnrollNode(ctx, rejected)
	if err != nil || res2.Pending == nil {
		t.Fatalf("enroll pending 2: %+v, %v", res2, err)
	}
	rej, err := s.RejectJoinRequest(ctx, store.RejectJoinRequestParams{
		NetworkID: netID, RequestID: res2.Pending.RequestID, NowUnix: t0 + 11,
		Audit: testAudit(store.AuditActionJoinReject, "join_request", &res2.Pending.RequestID, t0+11),
	})
	if err != nil || rej.State != store.JoinStateClosed || *rej.Outcome != store.JoinOutcomeRejected {
		t.Fatalf("reject = %+v, %v", rej, err)
	}
	if told, err := s.EnrollNode(ctx, rejected); err != nil || told.Pending == nil || *told.Pending.Outcome != store.JoinOutcomeRejected {
		t.Fatalf("retry after rejection = %+v, %v", told, err)
	}
	// The same operation goes on as a login, and back to another key.
	login := makeJoinParams(t, netID, string(rejected.ClientOpID), rejected.MachinePubKey, rejected.NodePubKey, randBytes32(t), t0+12)
	if jr, err := createJoin(ctx, s, login); err != nil || jr.State != store.JoinStateAwaitingUser {
		t.Fatalf("login after a rejected key = %+v, %v", jr, err)
	}
	_, tok3, err := createTaggedCredential(t, s, netID, t0)
	if err != nil {
		t.Fatal(err)
	}
	back := rejected
	back.PresentedToken, back.NowUnix = tok3, t0+12+store.JoinReplaceIntervalSeconds
	if res, err := s.EnrollNode(ctx, back); err != nil || res.Replayed || res.Pending == nil || res.Pending.State != store.JoinStateAwaitingApproval {
		t.Fatalf("key after a login = %+v, %v", res, err)
	}
	other := makeNodeNameEnrollmentParams(t, netID, tok2, "rej-2", 3, t0+12)
	other.AllowPending = true
	_, err = s.EnrollNode(ctx, other)
	wantErr(t, "single-use key after rejection", err, store.ErrCredentialConsumed)
}

func TestSQLite_JoinRequests_ReauthAndRefusals(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netA := addApprovalNetwork(t, s, "reauth-a", "100.64.50.0/24", "fd00:50::/48", true)
	netB := addApprovalNetwork(t, s, "reauth-b", "100.64.51.0/24", "fd00:51::/48", true)
	alice := addUser(t, s, "alice", memberOf(netA))
	bob := addUser(t, s, "bob", memberOf(netA))
	admin := addUser(t, s, "admin", store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})

	// Enroll a node owned by alice.
	mKey, oldNodePub, c0 := randBytes32(t), randBytes32(t), randBytes32(t)
	jr0, err := createJoin(ctx, s, makeJoinParams(t, netA, "orig", mKey, oldNodePub, c0, t0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c0, MachinePubKey: mKey, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr0.RequestID, t0+1),
	}); err != nil {
		t.Fatal(err)
	}
	created, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netA, RequestID: jr0.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 2, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr0.RequestID, t0+2),
	})
	if err != nil {
		t.Fatal(err)
	}
	origNode := created.Node

	// Expire the node.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netA, NodeID: origNode.Node.NodeID, ToState: store.NodeStateExpired, NowUnix: t0 + 10,
		Audit: testAudit(store.AuditActionNodeExpire, "node", &origNode.Node.NodeID, t0+10),
	}); err != nil {
		t.Fatal(err)
	}

	// Same machine key in another network is refused with ErrMachineKeyUsed.
	_, err = createJoin(ctx, s, makeJoinParams(t, netB, "cross", mKey, randBytes32(t), randBytes32(t), t0+11))
	wantErr(t, "machine key in other network", err, store.ErrMachineKeyUsed)

	// Reauth request on the same network succeeds and sets purpose=reauth.
	newNodePub, cRe := randBytes32(t), randBytes32(t)
	reJR, err := createJoin(ctx, s, makeJoinParams(t, netA, "reauth-1", mKey, newNodePub, cRe, t0+12))
	if err != nil || reJR.Purpose != store.JoinPurposeReauth || reJR.NodeID == nil || *reJR.NodeID != origNode.Node.NodeID {
		t.Fatalf("reauth join request = %+v, %v", reJR, err)
	}

	// Another member (bob) cannot confirm alice's node reauth -> ErrNotFound.
	_, err = s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: cRe, MachinePubKey: mKey, UserID: bob, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 13, Audit: testAudit(store.AuditActionNodeReauth, "join_request", &reJR.RequestID, t0+13),
	})
	wantErr(t, "member against foreign node", err, store.ErrNotFound)

	// Owner alice confirms reauth: approved immediately even with require_approval=true!
	reRes, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: cRe, MachinePubKey: mKey, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 14, Audit: testAudit(store.AuditActionNodeReauth, "join_request", &reJR.RequestID, t0+14),
	})
	if err != nil {
		t.Fatal(err)
	}
	if reRes.Node == nil || reRes.Request.State != store.JoinStateClosed || *reRes.Request.Outcome != store.JoinOutcomeApproved {
		t.Fatalf("reauth confirm = %+v", reRes)
	}
	if reRes.Node.Node.NodeID != origNode.Node.NodeID ||
		reRes.Node.Allocation.IPv4 != origNode.Allocation.IPv4 ||
		reRes.Node.Allocation.IPv6 != origNode.Allocation.IPv6 ||
		reRes.Node.Node.Name != origNode.Node.Name ||
		reRes.Node.Node.OwnerUserID == nil || *reRes.Node.Node.OwnerUserID != alice ||
		reRes.Node.Node.State != store.NodeStateActive ||
		reRes.Node.ActiveKey.NodePubKey != newNodePub ||
		reRes.Node.ActiveKey.ExpiresAt != t0+14+3600 {
		t.Fatalf("reauth node mismatch: got %+v, orig %+v", reRes.Node, origNode)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ? AND reason = 'key_rotated'`, origNode.Node.NodeID[:]); n != 1 {
		t.Fatalf("expected 1 key_rotated revocation, got %d", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ? AND change_kind = 'node.reauth'`, netA[:]); n != 1 {
		t.Fatalf("expected 1 node.reauth outbox event, got %d", n)
	}

	// Disabled and removed nodes are refused with ErrMachineKeyUsed.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netA, NodeID: origNode.Node.NodeID, ToState: store.NodeStateDisabled, NowUnix: t0 + 20,
		Audit: testAudit("node.disable", "node", &origNode.Node.NodeID, t0+20),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = createJoin(ctx, s, makeJoinParams(t, netA, "reauth-dis", mKey, randBytes32(t), randBytes32(t), t0+21))
	wantErr(t, "disabled node refused", err, store.ErrMachineKeyUsed)

	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netA, NodeID: origNode.Node.NodeID, ToState: store.NodeStateRemoved, NowUnix: t0 + 22,
		Audit: testAudit("node.remove", "node", &origNode.Node.NodeID, t0+22),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = createJoin(ctx, s, makeJoinParams(t, netA, "reauth-rem", mKey, randBytes32(t), randBytes32(t), t0+23))
	wantErr(t, "removed node refused", err, store.ErrMachineKeyUsed)

	// Confirming account loses role before approval -> ErrInvalidTransition.
	mLost, nLost, cLost := randBytes32(t), randBytes32(t), randBytes32(t)
	jrLost, err := createJoin(ctx, s, makeJoinParams(t, netA, "lost-role", mLost, nLost, cLost, t0+30))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: cLost, MachinePubKey: mLost, UserID: bob, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 31, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jrLost.RequestID, t0+31),
	}); err != nil {
		t.Fatal(err)
	}
	pBob, err := s.GetPrincipal(ctx, bob)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeRole(ctx, store.RevokeRoleParams{
		BindingID: pBob.Roles[0].BindingID, NowUnix: t0 + 32, Audit: testAudit(store.AuditActionRoleRevoke, "role_binding", &pBob.Roles[0].BindingID, t0+32),
	}); err != nil {
		t.Fatal(err)
	}
	_, err = s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: netA, RequestID: jrLost.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 33, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jrLost.RequestID, t0+33),
	})
	wantErr(t, "removed role before approval", err, store.ErrInvalidTransition)
	_ = admin
}

func TestSQLite_JoinRequests_ListGuardAndMaintenance(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "list-net", "100.64.60.0/24", "fd00:60::/48", true)
	alice := signIn(t, s, "alice", 1, memberOf(netID))
	bob := signIn(t, s, "bob", 2, memberOf(netID))
	admin := signIn(t, s, "admin", 3, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netID})
	auditor := signIn(t, s, "auditor", 4, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netID})

	confirmOne := func(op string, user store.ID) store.ID {
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, netID, op, m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC: c, MachinePubKey: m, UserID: user, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
		}); err != nil {
			t.Fatal(err)
		}
		return jr.RequestID
	}
	idAlice := confirmOne("a", alice.id)
	idBob := confirmOne("b", bob.id)
	idUnconfirmed, code := mustID(t), randBytes32(t)
	if _, err := createJoin(ctx, s, store.CreateJoinRequestParams{
		RequestID: idUnconfirmed, NetworkID: netID, MachinePubKey: randBytes32(t), NodePubKey: randBytes32(t),
		ClientOpID: []byte("u"), SuggestedName: "wait", CodeHMAC: &code, NowUnix: t0,
		Audit: testAudit(store.AuditActionJoinCreate, "join_request", &idUnconfirmed, t0),
	}); err != nil {
		t.Fatal(err)
	}

	// ListJoinRequests returns only awaiting_approval; members see only their own.
	for _, tc := range []struct {
		name string
		who  person
		want []store.ID
	}{
		{"alice", alice, []store.ID{idAlice}},
		{"bob", bob, []store.ID{idBob}},
		{"admin", admin, []store.ID{idAlice, idBob}},
		{"auditor", auditor, []store.ID{idAlice, idBob}},
	} {
		page, err := tc.who.as(s, store.PermNodeRead, store.Access{NetworkID: &netID}).ListJoinRequests(ctx, netID, store.PageRequest{})
		if err != nil {
			t.Fatalf("%s list: %v", tc.name, err)
		}
		var got []store.ID
		for _, jr := range page.Items {
			got = append(got, jr.RequestID)
		}
		slices.SortFunc(got, func(a, b store.ID) int { return strings.Compare(a.String(), b.String()) })
		want := slices.Clone(tc.want)
		slices.SortFunc(want, func(a, b store.ID) int { return strings.Compare(a.String(), b.String()) })
		if !slices.Equal(got, want) {
			t.Errorf("%s saw %v, want %v", tc.name, got, want)
		}
	}

	// Member cannot GetJoinRequest for another member's request.
	_, err := alice.as(s, store.PermNodeRead, store.Access{NetworkID: &netID}).GetJoinRequest(ctx, netID, idBob)
	wantErr(t, "alice gets bob request", err, store.ErrNotFound)

	// MaintainJoinRequests expires overdue awaiting_user first, then awaiting_approval.
	if n, err := s.MaintainJoinRequests(ctx, t0+store.JoinCodeLifetimeSeconds, 10); err != nil || n != 1 {
		t.Fatalf("expire awaiting_user: %d, %v", n, err)
	}
	if jr, err := s.GetJoinRequest(ctx, netID, idUnconfirmed); err != nil || jr.State != store.JoinStateClosed || *jr.Outcome != store.JoinOutcomeExpired {
		t.Fatalf("expired unconfirmed = %+v, %v", jr, err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE actor = ? AND action = ?`, store.AuditActorJoinExpiry, store.AuditActionJoinExpire); n != 1 {
		t.Fatalf("expected 1 system:join-expiry audit, got %d", n)
	}

	// Closed row stays until 24h after closing.
	early := t0 + store.JoinCodeLifetimeSeconds + store.ClosedJoinRetentionSeconds - 1
	if n, err := s.MaintainJoinRequests(ctx, early, 10); err != nil || n != 2 {
		t.Fatalf("expire the requests that waited for approval: %d, %v", n, err)
	}
	if n, err := s.MaintainJoinRequests(ctx, early, 10); err != nil || n != 0 {
		t.Fatalf("before retention: %d, %v", n, err)
	}
	if n, err := s.MaintainJoinRequests(ctx, t0+store.JoinCodeLifetimeSeconds+store.ClosedJoinRetentionSeconds, 10); err != nil || n != 1 {
		t.Fatalf("at retention: %d, %v", n, err)
	}
	_, err = s.GetJoinRequest(ctx, netID, idUnconfirmed)
	wantErr(t, "pruned closed row", err, store.ErrNotFound)
}

func TestSQLite_JoinRequests_AccountAndNetworkDeletion(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addApprovalNetwork(t, s, "del-net", "100.64.70.0/24", "fd00:70::/48", true)
	alice := addUser(t, s, "alice", memberOf(netID))

	m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
	jr, err := createJoin(ctx, s, makeJoinParams(t, netID, "del-acc", m, n, c, t0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
		CodeHMAC: c, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetUserState(ctx, store.SetUserStateParams{
		UserID: alice, State: store.UserStateDeleted, NowUnix: t0 + 2, Audit: testAudit(store.AuditActionUserDelete, "user", &alice, t0+2),
	}); err != nil {
		t.Fatal(err)
	}
	afterDel, err := s.GetJoinRequest(ctx, netID, jr.RequestID)
	if err != nil || afterDel.State != store.JoinStateClosed || *afterDel.Outcome != store.JoinOutcomeVoided {
		t.Fatalf("request after account deletion = %+v, %v", afterDel, err)
	}

	// DeleteNetwork closes and deletes all requests of an empty network.
	emptyNet := addApprovalNetwork(t, s, "empty-join-net", "100.64.71.0/24", "fd00:71::/48", false)
	jrNet, err := createJoin(ctx, s, makeJoinParams(t, emptyNet, "del-net-op", randBytes32(t), randBytes32(t), randBytes32(t), t0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNetwork(ctx, store.DeleteNetworkParams{
		NetworkID: emptyNet, Audit: testAudit(store.AuditActionNetworkDelete, "network", &emptyNet, t0+5),
	}); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM join_requests WHERE network_id = ?`, emptyNet[:]); n != 0 {
		t.Fatalf("%d join_requests survived network deletion", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE target_id = ? AND action = ?`, jrNet.RequestID[:], store.AuditActionJoinVoid); n != 1 {
		t.Fatalf("expected 1 join_request.void audit after network deletion, got %d", n)
	}
}

func TestSQLite_JoinRequests_FaultMatrixAfterReopen(t *testing.T) {
	ctx := t.Context()
	type mutation func(*sqlite.Store) error
	basic := []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit}
	approval := []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultNodeTags, sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}

	run := func(name string, steps []sqlite.FaultStep, prepare func(*testing.T, *sqlite.Store, store.ID) mutation) {
		t.Run(name, func(t *testing.T) {
			cfg := sqlite.Config{Path: filepath.Join(t.TempDir(), "join-fault.db")}
			open := func(t *testing.T) *sqlite.Store {
				t.Helper()
				s, err := sqlite.Open(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := open(t)
			defer func() { _ = s.Close() }()
			netID := addApprovalNetwork(t, s, "fault-net", "100.64.80.0/24", "fd00:80::/48", true)
			apply := prepare(t, s, netID)
			before := allRows(t, s)
			for _, step := range steps {
				if !t.Run(string(step), func(t *testing.T) {
					s.SetFaultHookForTesting(step)
					if err := apply(s); !errors.Is(err, store.ErrStorage) {
						t.Errorf("expected injected storage failure at %s, got %v", step, err)
					}
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					s = open(t)
					if !reflect.DeepEqual(allRows(t, s), before) {
						t.Errorf("state changed after rollback and reopen at %s", step)
					}
				}) {
					return
				}
			}
			if err := apply(s); err != nil {
				t.Fatalf("without injection: %v", err)
			}
			if reflect.DeepEqual(allRows(t, s)["audit_events"], before["audit_events"]) {
				t.Error("no audit event written without injection")
			}
		})
	}

	run("CreateJoinRequest", basic, func(t *testing.T, _ *sqlite.Store, netID store.ID) mutation {
		p := makeJoinParams(t, netID, "f-create", randBytes32(t), randBytes32(t), randBytes32(t), t0)
		return func(s *sqlite.Store) error {
			_, err := createJoin(ctx, s, p)
			return err
		}
	})
	run("ConfirmToApproval", basic, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		alice := addUser(t, s, "alice", memberOf(netID))
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-conf", m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
				CodeHMAC: c, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
				NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
			})
			return err
		}
	})
	run("ApproveEnroll", approval, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		alice := addUser(t, s, "alice", memberOf(netID))
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-app", m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC: c, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
		}); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
				NetworkID: netID, RequestID: jr.RequestID, AllocateIPs: ipam.AllocateLowestFree,
				NowUnix: t0 + 2, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr.RequestID, t0+2),
			})
			return err
		}
	})
	run("RejectJoinRequest", []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultAuditInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-rej", m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.RejectJoinRequest(ctx, store.RejectJoinRequestParams{
				NetworkID: netID, RequestID: jr.RequestID, NowUnix: t0 + 1,
				Audit: testAudit(store.AuditActionJoinReject, "join_request", &jr.RequestID, t0+1),
			})
			return err
		}
	})
	run("MaintainJoinRequests", basic, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		if _, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-exp", randBytes32(t), randBytes32(t), randBytes32(t), t0)); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.MaintainJoinRequests(ctx, t0+store.JoinCodeLifetimeSeconds, 10)
			return err
		}
	})
	run("ReplaceJoinCode", basic, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		m, n := randBytes32(t), randBytes32(t)
		if _, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-rep", m, n, randBytes32(t), t0)); err != nil {
			t.Fatal(err)
		}
		p := makeJoinParams(t, netID, "f-rep", m, n, randBytes32(t), t0+store.JoinReplaceIntervalSeconds)
		return func(s *sqlite.Store) error {
			_, err := createJoin(ctx, s, p)
			return err
		}
	})
	run("SupersedeJoinRequest", []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultAuditInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		m, n := randBytes32(t), randBytes32(t)
		if _, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-sup-1", m, n, randBytes32(t), t0)); err != nil {
			t.Fatal(err)
		}
		p := makeJoinParams(t, netID, "f-sup-2", m, n, randBytes32(t), t0+store.JoinReplaceIntervalSeconds)
		return func(s *sqlite.Store) error {
			_, err := createJoin(ctx, s, p)
			return err
		}
	})
	run("ConfirmToEnroll", approval, func(t *testing.T, s *sqlite.Store, _ store.ID) mutation {
		openNet := addApprovalNetwork(t, s, "open-fault", "100.64.81.0/24", "fd00:81::/48", false)
		alice := addUser(t, s, "alice", memberOf(openNet))
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, openNet, "f-enroll", m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
				CodeHMAC: c, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
				NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
			})
			return err
		}
	})
	run("ConfirmReauth", []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		alice := addUser(t, s, "alice", memberOf(netID))
		m, n, c0 := randBytes32(t), randBytes32(t), randBytes32(t)
		jr0, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-re-orig", m, n, c0, t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC: c0, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr0.RequestID, t0+1),
		}); err != nil {
			t.Fatal(err)
		}
		created, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
			NetworkID: netID, RequestID: jr0.RequestID, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 2, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr0.RequestID, t0+2),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
			NetworkID: netID, NodeID: created.Node.Node.NodeID, ToState: store.NodeStateExpired, NowUnix: t0 + 3,
			Audit: testAudit(store.AuditActionNodeExpire, "node", &created.Node.Node.NodeID, t0+3),
		}); err != nil {
			t.Fatal(err)
		}
		cRe := randBytes32(t)
		reJR, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-re-1", m, randBytes32(t), cRe, t0+4))
		if err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
				CodeHMAC: cRe, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
				NowUnix: t0 + 5, Audit: testAudit(store.AuditActionNodeReauth, "join_request", &reJR.RequestID, t0+5),
			})
			return err
		}
	})
	run("ApproveEnrollPreAuth", approval, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		tagID := mustID(t)
		if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: netID, Name: "srv", NowUnix: t0, Audit: testAudit(store.AuditActionTagCreate, "tag", &tagID, t0)}); err != nil {
			t.Fatal(err)
		}
		_, tok, err := createTaggedCredential(t, s, netID, t0, tagID)
		if err != nil {
			t.Fatal(err)
		}
		params := makeNodeNameEnrollmentParams(t, netID, tok, "pa-app", 1, t0+1)
		params.AllowPending = true
		res, err := s.EnrollNode(ctx, params)
		if err != nil || res.Pending == nil {
			t.Fatalf("enroll pending: %+v, %v", res, err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
				NetworkID: netID, RequestID: res.Pending.RequestID, AllocateIPs: ipam.AllocateLowestFree,
				NowUnix: t0 + 2, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &res.Pending.RequestID, t0+2),
			})
			return err
		}
	})
	run("EnrollPending", basic, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		tagID := mustID(t)
		if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: netID, Name: "pend", NowUnix: t0, Audit: testAudit(store.AuditActionTagCreate, "tag", &tagID, t0)}); err != nil {
			t.Fatal(err)
		}
		_, tok, err := createTaggedCredential(t, s, netID, t0, tagID)
		if err != nil {
			t.Fatal(err)
		}
		params := makeNodeNameEnrollmentParams(t, netID, tok, "pend-1", 1, t0+1)
		params.AllowPending = true
		return func(s *sqlite.Store) error {
			_, err := s.EnrollNode(ctx, params)
			return err
		}
	})
	run("EnrollReauth", []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, _ store.ID) mutation {
		openNet := addApprovalNetwork(t, s, "reauth-fault", "100.64.82.0/24", "fd00:82::/48", false)
		tagID := mustID(t)
		if _, err := s.CreateTag(ctx, store.CreateTagParams{TagID: tagID, NetworkID: openNet, Name: "db", NowUnix: t0, Audit: testAudit(store.AuditActionTagCreate, "tag", &tagID, t0)}); err != nil {
			t.Fatal(err)
		}
		_, tok1, err := createTaggedCredential(t, s, openNet, t0, tagID)
		if err != nil {
			t.Fatal(err)
		}
		first := makeNodeNameEnrollmentParams(t, openNet, tok1, "db-1", 1, t0+1)
		made, err := s.EnrollNode(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
			NetworkID: openNet, NodeID: made.Node.Node.NodeID, ToState: store.NodeStateExpired, NowUnix: t0 + 2,
			Audit: testAudit(store.AuditActionNodeExpire, "node", &made.Node.Node.NodeID, t0+2),
		}); err != nil {
			t.Fatal(err)
		}
		_, tok2, err := createTaggedCredential(t, s, openNet, t0, tagID)
		if err != nil {
			t.Fatal(err)
		}
		renew := makeNodeNameEnrollmentParams(t, openNet, tok2, "db-1", 2, t0+3)
		renew.MachinePubKey, renew.AllowPending = first.MachinePubKey, true
		return func(s *sqlite.Store) error {
			_, err := s.EnrollNode(ctx, renew)
			return err
		}
	})
	run("DeleteNetworkWithOpenJoin", []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultAuditInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, _ store.ID) mutation {
		emptyNet := addApprovalNetwork(t, s, "empty-fault", "100.64.83.0/24", "fd00:83::/48", false)
		if _, err := createJoin(ctx, s, makeJoinParams(t, emptyNet, "f-del-net", randBytes32(t), randBytes32(t), randBytes32(t), t0)); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			return s.DeleteNetwork(ctx, store.DeleteNetworkParams{
				NetworkID: emptyNet, Audit: testAudit(store.AuditActionNetworkDelete, "network", &emptyNet, t0+5),
			})
		}
	})
	run("DeleteUserWithOpenJoin", []sqlite.FaultStep{sqlite.FaultJoinClose, sqlite.FaultAuditInsert, sqlite.FaultCommit}, func(t *testing.T, s *sqlite.Store, netID store.ID) mutation {
		alice := addUser(t, s, "alice", memberOf(netID))
		m, n, c := randBytes32(t), randBytes32(t), randBytes32(t)
		jr, err := createJoin(ctx, s, makeJoinParams(t, netID, "f-del-user", m, n, c, t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC: c, MachinePubKey: m, UserID: alice, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
		}); err != nil {
			t.Fatal(err)
		}
		return func(s *sqlite.Store) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{
				UserID: alice, State: store.UserStateDeleted, NowUnix: t0 + 2,
				Audit: testAudit(store.AuditActionUserDelete, "user", &alice, t0+2),
			})
			return err
		}
	})
}

func TestAB15_JoinRequests_AuditorCannotConfirm(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	net := addApprovalNetwork(t, s, "audited", "100.64.60.0/24", "fd00:60::/48", true)
	other := addApprovalNetwork(t, s, "elsewhere", "100.64.61.0/24", "fd00:61::/48", true)
	auditor := addUser(t, s, "auditor", inNet(store.RoleNetworkAuditor, &net), memberOf(other))
	both := addUser(t, s, "both", inNet(store.RoleNetworkAuditor, &net), memberOf(net))

	machine, code := randBytes32(t), randBytes32(t)
	jr, err := createJoin(ctx, s, makeJoinParams(t, net, "audited", machine, randBytes32(t), code, t0))
	if err != nil {
		t.Fatal(err)
	}
	confirm := func(user store.ID) error {
		_, err := s.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC: code, MachinePubKey: machine, UserID: user, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: t0 + 1, Audit: testAudit(store.AuditActionJoinConfirm, "join_request", &jr.RequestID, t0+1),
		})
		return err
	}
	before := dumpJoinState(t, s)
	_, err = s.FindJoinRequestByCode(ctx, code, auditor, t0+1)
	wantErr(t, "auditor lookup", err, store.ErrNotFound)
	wantErr(t, "auditor confirmation", confirm(auditor), store.ErrNotFound)
	if after := dumpJoinState(t, s); after != before {
		t.Fatalf("a refused confirmation changed state:\n%s\nwant\n%s", after, before)
	}
	if err := confirm(both); err != nil {
		t.Fatalf("auditor with a member role: %v", err)
	}

	// Approval checks the confirming account again.
	bindings, err := s.ListRoleBindings(ctx, &net, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bindings.Items {
		if b.UserID != both || b.Role != store.RoleMember {
			continue
		}
		if err := s.RevokeRole(ctx, store.RevokeRoleParams{BindingID: b.BindingID, NowUnix: t0 + 2, Audit: auditOf(store.AuditActionRoleRevoke)}); err != nil {
			t.Fatal(err)
		}
	}
	_, err = s.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID: net, RequestID: jr.RequestID, AllocateIPs: ipam.AllocateLowestFree,
		NowUnix: t0 + 3, Audit: testAudit(store.AuditActionJoinApprove, "join_request", &jr.RequestID, t0+3),
	})
	wantErr(t, "approval for an account that is only an auditor now", err, store.ErrInvalidTransition)
}
