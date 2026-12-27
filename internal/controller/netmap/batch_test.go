package netmap

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type batchRepo struct {
	store.Repository
	snap    *store.NetmapSnapshotInput
	pending []store.OutboxEvent
	reads   int
}

func (r *batchRepo) LatestOutboxCommitPos(context.Context) (int64, error) { return 1, nil }

func (r *batchRepo) ListOutboxEventsAfter(_ context.Context, after int64, limit int) ([]store.OutboxEvent, error) {
	var out []store.OutboxEvent
	for _, ev := range r.pending {
		if ev.CommitPos > after && len(out) < limit {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (r *batchRepo) ReadNetworkSnapshotForNode(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
	r.reads++
	return r.snap, nil
}

type batchFixture struct {
	hub  *Hub
	repo *batchRepo
	sub  *subscriberState
	ctx  context.Context
	sent []*controlv1.NetmapEnvelope
}

// newBatchFixture subscribes one node at commit 1. The committed state is
// already at lastCommit and has one new peer for that node.
func newBatchFixture(t *testing.T, lastCommit int64) *batchFixture {
	t.Helper()
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	node := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	peer := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	rec := makeHubTestRecord(network, peer, 2, store.NodeStateActive, 200000, "")
	newPeer := store.PeerSnapshot{Node: rec.Node, ActiveKey: rec.ActiveKey, Allocation: rec.Allocation, MayInitiateEcho: true}
	record := makeHubTestRecord(network, node, 1, store.NodeStateActive, 200000, "")

	oldView, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: record, PolicyRevision: 1, HighWaterCommitPos: 1,
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	f := &batchFixture{repo: &batchRepo{snap: &store.NetmapSnapshotInput{
		Recipient:          record,
		Peers:              []store.PeerSnapshot{newPeer},
		PolicyRevision:     uint64(lastCommit), // #nosec G115 -- small test value
		HighWaterCommitPos: lastCommit,
	}}}
	f.hub, err = NewHub(HubConfig{
		Repo: f.repo, HistoryEpoch: 7, Now: func() time.Time { return time.Unix(1000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	f.ctx = ctx
	f.sub = &subscriberState{
		networkID: network, nodeID: node, protocolMajor: 1, seq: 1, policyRevision: 1,
		highWaterCommitPos: 1, lastView: oldView, initialized: true, cancel: cancel,
		sendFn: func(env *controlv1.NetmapEnvelope) error { f.sent = append(f.sent, env); return nil },
	}
	f.hub.subs[node] = f.sub
	for pos := int64(2); pos <= lastCommit; pos++ {
		f.repo.pending = append(f.repo.pending, store.OutboxEvent{
			CommitPos: pos, NetworkID: network, ChangeKind: "grant.created",
		})
	}
	return f
}

// ADR-154: a burst of commits costs one read and one delta for each subscriber,
// so a revocation does not wait behind the burst.
func TestAB05_BurstOfCommitsIsOneReadPerSubscriber(t *testing.T) {
	f := newBatchFixture(t, 101)
	if err := f.hub.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.repo.reads != 1 || len(f.sent) != 1 {
		t.Fatalf("reads = %d, deltas = %d, want 1 and 1", f.repo.reads, len(f.sent))
	}
	if f.sent[0].GetSeq() != 2 || f.sent[0].GetBaseSeq() != 1 || f.sent[0].GetPolicyRevision() != 101 {
		t.Fatalf("delta seq %d base %d revision %d", f.sent[0].GetSeq(), f.sent[0].GetBaseSeq(), f.sent[0].GetPolicyRevision())
	}
	if len(f.sent[0].GetDelta().GetUpsertPeers()) != 1 {
		t.Fatal("combined delta lacks the new peer")
	}
	if f.sub.highWaterCommitPos != 101 || f.hub.lastPolledPos != 101 || f.ctx.Err() != nil {
		t.Fatal("subscriber did not advance to the end of the burst")
	}
}

// ADR-051/067: the state read may show the node active again, but a removal
// inside the burst still ends its stream, and nothing is sent first.
func TestAB13_RevocationInsideBurstEndsStream(t *testing.T) {
	for _, kind := range []string{"node.state.disabled", "node.state.removed", "node.state.expired"} {
		t.Run(kind, func(t *testing.T) {
			f := newBatchFixture(t, 101)
			node := f.sub.nodeID
			f.repo.pending[50].ScopeNodeID = &node
			f.repo.pending[50].ChangeKind = kind
			if err := f.hub.PollOnce(t.Context()); err != nil {
				t.Fatal(err)
			}
			if f.ctx.Err() == nil {
				t.Fatal("stream survived a revocation inside the burst")
			}
			if len(f.sent) != 0 || f.repo.reads != 0 {
				t.Fatalf("revoked node: %d deltas, %d reads, want none", len(f.sent), f.repo.reads)
			}
		})
	}
}

// A revocation that the subscription already covers must not end the new stream.
func TestAB13_CoveredRevocationKeepsNewStream(t *testing.T) {
	f := newBatchFixture(t, 101)
	node := f.sub.nodeID
	f.repo.pending[10].ScopeNodeID = &node
	f.repo.pending[10].ChangeKind = "node.state.disabled"
	f.sub.highWaterCommitPos = 60
	if err := f.hub.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if f.ctx.Err() != nil || f.repo.reads != 1 || f.sub.highWaterCommitPos != 101 {
		t.Fatal("covered revocation ended the stream or was applied again")
	}
}
