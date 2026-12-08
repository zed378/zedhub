package sqlite_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-046/AB-04, ADR-029: the store returns every granted active peer, even above the
// view bound, so the hub (which also drops expired keys) can reject an oversized view.
func TestSnapshotPeerMaterializationBoundary(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	enroll := func(serial byte) store.ID {
		t.Helper()
		token := createNodeNameTestCredential(t, s, netID, now)
		result, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, token, fmt.Sprintf("bounded-%d", serial), serial, now+1))
		if err != nil {
			t.Fatal("fixture enrollment failed")
		}
		return result.Node.Node.NodeID
	}
	recipient := enroll(0)
	for i := 1; i <= 51; i++ {
		peer := enroll(byte(i))
		grantID := mustID(t)
		source, dest := recipient, peer
		if i%2 == 0 {
			source, dest = peer, recipient
		}
		if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
			GrantID: grantID, NetworkID: netID, SourceNodeID: source, DestNodeID: dest,
			CreatedAt: now + 2, CreatedBy: "test",
			Audit: testAudit("grant.create", "echo_grant", &grantID, now+2),
		}); err != nil {
			t.Fatal("fixture grant failed")
		}
		if i < 49 {
			continue
		}
		snapshot, err := s.ReadNetworkSnapshotForNode(ctx, netID, recipient)
		if i == 49 {
			if err != nil || snapshot == nil || len(snapshot.Peers) != 49 {
				t.Fatal("49 peers must be returned intact")
			}
		} else if err != nil || snapshot == nil || len(snapshot.Peers) != i {
			t.Fatal("store must return every granted active peer")
		}
	}
}

// ADR-045, ADR-046, AB-04: expired keys cannot consume the bounded read's
// slots, and an oversized live view must retain one overflow witness.
func TestSnapshotLivePeerReadBoundary(t *testing.T) {
	for _, tc := range []struct {
		name    string
		total   int
		expired int
		want    int
	}{
		{name: "empty", total: 0, want: 0},
		{name: "all expired", total: 60, expired: 60, want: 0},
		{name: "200 granted 180 expired", total: 200, expired: 180, want: 20},
		{name: "at live limit", total: 49, want: 49},
		{name: "overflow witness", total: 50, want: 50},
		{name: "60 valid", total: 60, want: 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, netID, created := openNodeNameTestStore(t)
			now := created + 1000
			enroll := func(serial byte) store.ID {
				t.Helper()
				token := createNodeNameTestCredential(t, s, netID, created)
				result, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, token, fmt.Sprintf("live-%d", serial), serial, created+int64(serial)+1))
				if err != nil {
					t.Fatalf("fixture enrollment: %v", err)
				}
				return result.Node.Node.NodeID
			}
			recipient := enroll(0)
			live := make(map[store.ID]bool)
			for i := 1; i <= tc.total; i++ {
				peer := enroll(byte(i))
				if i <= tc.expired {
					// The lifecycle sweeper has not transitioned these nodes yet;
					// include equality to catch a non-strict expiry predicate.
					expires := now - int64(i%2)
					if _, err := s.RawDBForTesting().ExecContext(ctx,
						`UPDATE node_public_keys SET expires_at = ? WHERE node_id = ?`, expires, peer[:]); err != nil {
						t.Fatalf("fixture key expiry: %v", err)
					}
				} else {
					live[peer] = true
				}
				grantID := mustID(t)
				source, dest := recipient, peer
				if i%2 == 0 {
					source, dest = peer, recipient
				}
				if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
					GrantID: grantID, NetworkID: netID, SourceNodeID: source, DestNodeID: dest,
					CreatedAt: created + 2, CreatedBy: "test",
					Audit: testAudit("grant.create", "echo_grant", &grantID, created+2),
				}); err != nil {
					t.Fatalf("fixture grant: %v", err)
				}
			}
			snapshot, err := s.ReadNetworkSnapshotForNodeAt(ctx, netID, recipient, now)
			if err != nil {
				t.Fatal(err)
			}
			if len(snapshot.Peers) != tc.want {
				t.Fatalf("materialized peers = %d, want %d", len(snapshot.Peers), tc.want)
			}
			for _, peer := range snapshot.Peers {
				if !live[peer.Node.NodeID] || peer.ActiveKey.ExpiresAt <= now {
					t.Fatal("expired or unexpected peer materialized")
				}
				delete(live, peer.Node.NodeID)
			}
			if tc.total-tc.expired <= 49 && len(live) != 0 {
				t.Fatal("authorized live peers were truncated")
			}
		})
	}
}
