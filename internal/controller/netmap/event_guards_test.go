package netmap

import (
	"math"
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
	input := &store.NetmapSnapshotInput{Recipient: record, PolicyRevision: 3, HighWaterCommitPos: 2}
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
	// ADR-051: learn the revision through a committed event whose view is unchanged.
	if err := h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: network}); err != nil {
		t.Fatal(err)
	}
	if sub.seq != 1 || sub.highWaterCommitPos != 2 {
		t.Fatalf("unchanged event advanced sequence or lost cursor: seq=%d pos=%d", sub.seq, sub.highWaterCommitPos)
	}
	input.PolicyRevision = 2
	// ADR-051: identical content cannot legitimize a lower durable revision.
	err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 3, NetworkID: network})
	if status.Code(err) != codes.Internal {
		t.Fatalf("unchanged view revision regression = %v, want Internal", err)
	}
}

func TestAB11_AB12_UnchangedViewRetainsRevisionIntegrity(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	input := &store.NetmapSnapshotInput{
		Recipient:      makeHubTestRecord(network, node, 1, store.NodeStateActive, 200000, ""),
		PolicyRevision: 3,
	}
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
	if sub.policyRevision != 3 {
		t.Fatalf("unchanged event retained revision %d, want 3", sub.policyRevision)
	}
	// ADR-051/088: expiry is authority; changing it under the observed revision must abort.
	input.Recipient.ActiveKey.ExpiresAt++
	err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 3, NetworkID: network})
	if status.Code(err) != codes.Aborted {
		t.Fatalf("same-revision authorization change = %v, want Aborted", err)
	}
	if sub.seq != 1 || sub.lastView != view {
		t.Fatal("rejected authorization change advanced the installed view")
	}
}

func TestAB13_EventExpiryMarginDoesNotOverflow(t *testing.T) {
	for _, tc := range []struct {
		name        string
		now, expiry int64
		want        codes.Code
	}{
		{"before cutoff", 1000, 1301, codes.OK},
		{"at cutoff", 1000, 1300, codes.PermissionDenied},
		{"maximum expiry before cutoff", math.MaxInt64 - 301, math.MaxInt64, codes.OK},
		{"maximum expiry at cutoff", math.MaxInt64 - 300, math.MaxInt64, codes.PermissionDenied},
		{"maximum expiry within margin", math.MaxInt64 - 299, math.MaxInt64, codes.PermissionDenied},
		{"expired at maximum clock", math.MaxInt64, math.MaxInt64, codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
			node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
			input := &store.NetmapSnapshotInput{
				Recipient:      makeHubTestRecord(network, node, 1, store.NodeStateActive, tc.expiry, ""),
				PolicyRevision: 1,
			}
			view, err := compileSnapshotView(input, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			h, err := NewHub(HubConfig{
				Repo: &staticSnapshotRepo{snap: input}, HistoryEpoch: 7,
				Now: func() time.Time { return time.Unix(tc.now, 0) },
			})
			if err != nil {
				t.Fatal(err)
			}
			sub := &subscriberState{
				networkID: network, nodeID: node, seq: 1, policyRevision: 1,
				highWaterCommitPos: 1, lastView: view, initialized: true,
			}
			err = h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: network})
			if status.Code(err) != tc.want {
				t.Fatalf("expiry check = %v, want %s", err, tc.want)
			}
		})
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
