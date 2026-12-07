package abuse

import (
	"context"
	"errors"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// P1-08 / ADR-114: a new subscription resets seq, not the durable revision.
// This catches reusing the old epoch when a same-process reconnect starts at 1.
func TestAB10_P108DoD_ResubscribeResetsSequenceInNewEpoch(t *testing.T) {
	repo, networkID, h := openNetmapTestStore(t)
	a := enrollNetmapTestNode(t, repo, h, networkID, "dod-a", 2)
	b := enrollNetmapTestNode(t, repo, h, networkID, "dod-b", 3)
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
		Repo: repo, HistoryEpoch: 225, Now: h.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	firstCtx, cancelFirst := context.WithCancel(ctx)
	defer cancelFirst()
	first := startNetmapStream(t, client, networkID, a, firstCtx)
	initial := receiveDeltaReconnectEnvelope(t, first)
	if initial.GetSnapshot() == nil || initial.GetSeq() != 1 || initial.GetBaseSeq() != 0 {
		t.Fatal("initial subscription did not start with snapshot sequence 1")
	}
	createNetmapTestGrant(t, repo, networkID, a, b, h.clock.Now().Unix()+1)
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	delta := receiveDeltaReconnectEnvelope(t, first)
	if delta.GetDelta() == nil || delta.GetSeq() != 2 || delta.GetBaseSeq() != 1 || delta.GetHistoryEpoch() != initial.GetHistoryEpoch() {
		t.Fatal("grant did not produce consecutive delta in the initial history")
	}
	cancelFirst()
	if _, err := first.Recv(); err == nil {
		t.Fatal("canceled stream remained readable")
	}
	freshStream := startNetmapStream(t, client, networkID, a, ctx)
	fresh := receiveDeltaReconnectEnvelope(t, freshStream)
	if fresh.GetSnapshot() == nil || fresh.GetSeq() != 1 || fresh.GetBaseSeq() != 0 || fresh.GetHistoryEpoch() <= delta.GetHistoryEpoch() {
		t.Fatal("same-controller resubscribe did not reset sequence in a newer history")
	}
	if fresh.GetPolicyRevision() != delta.GetPolicyRevision() {
		t.Fatal("resubscribe changed the committed policy revision")
	}
	peers := fresh.GetSnapshot().GetPeers()
	if len(peers) != 1 || peers[0].GetNodeId() != b.String() || !peers[0].GetMayInitiateEcho() {
		t.Fatal("fresh snapshot did not materialize the committed grant")
	}
}

// AB-10 / ADR-051: restarting sequence or history cannot erase the revision
// floor. A consecutive delta must obey that floor independently of its base.
func TestAB10_P108DoD_RevisionRollbackAcrossHistory(t *testing.T) {
	for _, kind := range []string{"new-history-snapshot", "consecutive-delta"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			applier := &receiverRecordingApplier{}
			receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
			initial := netmapBoundFixture()
			initial.HistoryEpoch, initial.Seq, initial.PolicyRevision = 7, 9, 5
			if err := receiver.HandleNetmap(ctx, initial); err != nil {
				t.Fatal(err)
			}
			before := receiver.Status()
			var rollback *controlv1.NetmapEnvelope
			if kind == "new-history-snapshot" {
				rollback = proto.Clone(initial).(*controlv1.NetmapEnvelope)
				rollback.HistoryEpoch, rollback.Seq, rollback.PolicyRevision = 8, 1, 4
			} else {
				rollback = &controlv1.NetmapEnvelope{
					ProtocolMajor: 1, NetworkId: initial.GetNetworkId(), RecipientNodeId: initial.GetRecipientNodeId(),
					HistoryEpoch: 7, Seq: 10, BaseSeq: 9, PolicyRevision: 4,
					Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}},
				}
			}
			if err := receiver.HandleNetmap(ctx, rollback); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
				t.Fatalf("rollback rejection = %v, want policy revision conflict", err)
			}
			if len(applier.views) != 1 || receiver.Status() != before {
				t.Fatal("revision rollback changed the installed generation")
			}
			if len(applier.errors) != 1 || !errors.Is(applier.errors[0], agentnetmap.ErrPolicyRevisionConflict) {
				t.Fatal("revision rollback did not notify the installation integrity barrier")
			}
			// ADR-030: recover through a fresh complete snapshot at the retained
			// revision; the rejected candidate must not poison the new history.
			fresh := proto.Clone(initial).(*controlv1.NetmapEnvelope)
			fresh.HistoryEpoch, fresh.Seq = 8, 1
			if err := receiver.HandleNetmap(ctx, fresh); err != nil {
				t.Fatalf("fresh snapshot at retained revision: %v", err)
			}
			if got := receiver.Status(); got.HistoryEpoch != 8 || got.Seq != 1 || got.RevisionFloor != 5 || len(applier.views) != 2 {
				t.Fatal("fresh snapshot did not recover without lowering the revision floor")
			}
		})
	}
}
