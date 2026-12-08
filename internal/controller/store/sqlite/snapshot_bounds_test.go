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
