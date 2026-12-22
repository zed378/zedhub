package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestSQLite_RevokeRelayTokensForNode_AtomicAndNodeStaysActive(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "manual_revoke.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770050000)
	netID, enroll := setupRelayTestNetwork(t, s, now)
	nodeID := enroll(2, "manual-target")
	unknownID := mustID(t)

	// Unknown node fails with ErrNotFound without writing revocations, feed revision, or audits.
	auditsBefore, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  unknownID,
		NowUnix: now + 1,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, now+1),
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown node err = %v, want ErrNotFound", err)
	}
	if state, err := s.ReadRelayState(ctx, now+1); err != nil || state.Revision != 0 || len(state.Revocations) != 0 {
		t.Fatalf("relay state mutated on unknown node: %+v err=%v", state, err)
	}
	auditsAfterUnknown, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil || len(auditsAfterUnknown.Items) != len(auditsBefore.Items) {
		t.Fatalf("audit mutated on unknown node: before=%d after=%d err=%v", len(auditsBefore.Items), len(auditsAfterUnknown.Items), err)
	}

	// Wrong audit action rejected.
	if _, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nodeID,
		NowUnix: now + 2,
		Audit:   testAudit("wrong.action", "relay_revocation", nil, now+2),
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("wrong audit action err = %v, want ErrInvalidInput", err)
	}

	// Invalid timestamp rejected before overflow in retention calculation.
	if _, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nodeID,
		NowUnix: -1,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, now+2),
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("negative timestamp err = %v, want ErrInvalidInput", err)
	}

	// Forced audit failure rolls back revocation row and feed_revision (Hard rule 8).
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	_, faultErr := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nodeID,
		NowUnix: now + 5,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, now+5),
	})
	s.SetFaultHookForTesting("")
	if faultErr == nil {
		t.Fatal("expected injected audit fault")
	}
	if state, err := s.ReadRelayState(ctx, now+5); err != nil || state.Revision != 0 || len(state.Revocations) != 0 {
		t.Fatalf("revocation leaked after audit rollback: %+v err=%v", state, err)
	}
	auditsAfterFault, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil || len(auditsAfterFault.Items) != len(auditsBefore.Items) {
		t.Fatalf("audit leaked after rollback: before=%d after=%d err=%v", len(auditsBefore.Items), len(auditsAfterFault.Items), err)
	}

	// Success inserts manual cutoff, bumps feed revision, writes relay_token.revoke audit, and leaves node active.
	rev, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nodeID,
		NowUnix: now + 10,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, now+10),
	})
	if err != nil {
		t.Fatalf("RevokeRelayTokensForNode: %v", err)
	}
	if rev.RevocationID.IsZero() || rev.NetworkID != netID || rev.NodeID != nodeID {
		t.Fatalf("unexpected revocation IDs: %+v", rev)
	}
	if rev.Reason != store.RelayRevocationManual {
		t.Fatalf("reason = %q, want %q", rev.Reason, store.RelayRevocationManual)
	}
	if rev.RevokedBeforeUnixS != now+10 || rev.CreatedAt != now+10 || rev.ExpiresAt != now+10+store.RelayRevocationRetentionSeconds {
		t.Fatalf("unexpected revocation timestamps: %+v", rev)
	}

	nodeRec, err := s.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if nodeRec.Node.State != store.NodeStateActive {
		t.Fatalf("node state = %q, want active", nodeRec.Node.State)
	}

	state, err := s.ReadRelayState(ctx, now+10)
	if err != nil {
		t.Fatal(err)
	}
	if state.Revision != 1 || len(state.Revocations) != 1 || state.Revocations[0].RevocationID != rev.RevocationID {
		t.Fatalf("unexpected relay state after manual revoke: %+v", state)
	}

	auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, ev := range auditsAfter.Items {
		if ev.Action == store.AuditActionRelayTokenRevoke {
			found = true
			if ev.NetworkID == nil || *ev.NetworkID != netID {
				t.Fatalf("audit network_id = %v, want %s", ev.NetworkID, netID)
			}
			if string(ev.TargetID) != string(rev.RevocationID[:]) {
				t.Fatalf("audit target_id mismatch: got %x want %x", ev.TargetID, rev.RevocationID)
			}
		}
	}
	if !found {
		t.Fatal("missing relay_token.revoke audit event")
	}
}

func TestSQLite_ListRelayRevocations_UnexpiredAndPagination(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "list_revoke.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	base := int64(1770060000)
	_, enroll := setupRelayTestNetwork(t, s, base)
	n1 := enroll(2, "rev-1")
	n2 := enroll(3, "rev-2")
	n3 := enroll(4, "rev-3")
	nExpired := enroll(5, "rev-expired")

	// Insert one revocation that expires at base+retention (boundary).
	expRev, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  nExpired,
		NowUnix: base,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, base),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Insert three newer revocations, two sharing the same timestamp to exercise tie-breaking.
	r1, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  n1,
		NowUnix: base + 10,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, base+10),
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  n2,
		NowUnix: base + 20,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, base+20),
	})
	if err != nil {
		t.Fatal(err)
	}
	r3, err := s.RevokeRelayTokensForNode(ctx, store.RevokeRelayTokensParams{
		NodeID:  n3,
		NowUnix: base + 20,
		Audit:   testAudit(store.AuditActionRelayTokenRevoke, "relay_revocation", nil, base+20),
	})
	if err != nil {
		t.Fatal(err)
	}

	// At queryNow == expRev.ExpiresAt, expRev must be excluded (unexpired means expires_at > nowUnix).
	queryNow := expRev.ExpiresAt
	seen := make(map[store.ID]bool)
	var cursor string
	pages := 0
	for {
		page, err := s.ListRelayRevocations(ctx, queryNow, store.PageRequest{Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("ListRelayRevocations page %d: %v", pages, err)
		}
		pages++
		for _, item := range page.Items {
			if item.RevocationID == expRev.RevocationID {
				t.Fatalf("expired revocation %s returned at boundary now=%d", expRev.RevocationID, queryNow)
			}
			if seen[item.RevocationID] {
				t.Fatalf("duplicate revocation %s across pages", item.RevocationID)
			}
			seen[item.RevocationID] = true
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	if pages != 2 {
		t.Fatalf("pages = %d, want 2", pages)
	}
	for _, want := range []*store.RelayRevocation{r1, r2, r3} {
		if !seen[want.RevocationID] {
			t.Fatalf("missing unexpired revocation %s", want.RevocationID)
		}
	}

	// Invalid cursor fails with ErrInvalidInput.
	if _, err := s.ListRelayRevocations(ctx, queryNow, store.PageRequest{Limit: 10, Cursor: "not-a-valid-cursor"}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("invalid cursor err = %v, want ErrInvalidInput", err)
	}

	// Empty result once all have expired.
	empty, err := s.ListRelayRevocations(ctx, r3.ExpiresAt+1, store.PageRequest{Limit: 10})
	if err != nil || len(empty.Items) != 0 || empty.NextCursor != "" {
		t.Fatalf("expected empty list after expiry, got %+v err=%v", empty, err)
	}
}
