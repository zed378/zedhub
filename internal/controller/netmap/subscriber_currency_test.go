package netmap

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB05_AB13_ReplacedSubscriberRejectsStaleRevocation(t *testing.T) {
	for _, kind := range []string{"node.state.disabled", "node.state.removed", "node.state.expired"} {
		t.Run(kind, func(t *testing.T) {
			network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
			node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
			old := &subscriberState{networkID: network, nodeID: node, highWaterCommitPos: 1}
			currentCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			current := &subscriberState{networkID: network, nodeID: node, highWaterCommitPos: 3, cancel: cancel}
			h := &Hub{subs: map[store.ID]*subscriberState{node: current}}
			// ADR-051/067: dispatch may retain old after replacement installs
			// a snapshot covering the revocation and a later reactivation.
			err := h.applyEventToSubscriberLocked(t.Context(), old, store.OutboxEvent{
				NetworkID: network, ScopeNodeID: &node, CommitPos: 2, ChangeKind: kind,
			})
			if status.Code(err) != codes.Canceled {
				t.Fatalf("stale subscriber event = %v, want Canceled", err)
			}
			if old.highWaterCommitPos != 1 || current.highWaterCommitPos != 3 || currentCtx.Err() != nil {
				t.Fatal("stale event processed or replacement subscriber affected")
			}
		})
	}
}
