package netmap

import (
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB10_UnchangedViewRejectsRevisionRegression(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	record := makeHubTestRecord(network, node, 1, store.NodeStateActive, 200000, "")
	input := &store.NetmapSnapshotInput{Recipient: record, PolicyRevision: 2, HighWaterCommitPos: 2}
	view, err := compileSnapshotView(input, 1000)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHub(HubConfig{
		Repo: &staticSnapshotRepo{snap: input}, HistoryEpoch: 7,
		Now: func() time.Time { return time.Unix(1000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	sub := &subscriberState{
		networkID: network, nodeID: node, seq: 1, policyRevision: 3,
		highWaterCommitPos: 1, lastView: view, initialized: true,
	}
	// ADR-051: identical content cannot legitimize a lower durable revision.
	err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: network})
	if status.Code(err) != codes.Internal {
		t.Fatalf("unchanged view revision regression = %v, want Internal", err)
	}
}

func TestAB13_ReadAheadCannotSkipRecipientRevocation(t *testing.T) {
	for _, kind := range []string{"node.state.disabled", "node.state.removed", "node.state.expired"} {
		t.Run(kind, func(t *testing.T) {
			network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
			node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
			record := makeHubTestRecord(network, node, 1, store.NodeStateActive, 200000, "")
			// ADR-051/067: committed state can be ahead of the event being dispatched;
			// a later active state must not preserve a stream across revocation.
			input := &store.NetmapSnapshotInput{Recipient: record, PolicyRevision: 4, HighWaterCommitPos: 4}
			view, err := compileSnapshotView(input, 1000)
			if err != nil {
				t.Fatal(err)
			}
			h, err := NewHub(HubConfig{
				Repo: &staticSnapshotRepo{snap: input}, HistoryEpoch: 7,
				Now: func() time.Time { return time.Unix(1000, 0) },
			})
			if err != nil {
				t.Fatal(err)
			}
			sub := &subscriberState{
				networkID: network, nodeID: node, seq: 1, policyRevision: 1,
				highWaterCommitPos: 1, lastView: view, initialized: true,
			}
			if err := h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: network}); err != nil {
				t.Fatal(err)
			}
			err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{
				CommitPos: 3, NetworkID: network, ScopeNodeID: &node, ChangeKind: kind,
			})
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("read-ahead skipped %s: %v, want PermissionDenied", kind, err)
			}
		})
	}
}
