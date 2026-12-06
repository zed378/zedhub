package abuse

import (
	"context"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
)

func TestAB12_AB13_BootstrapDeltaKeepsControllerSnapshotLease(t *testing.T) {
	repo, networkID, h := openNetmapTestStore(t)
	a := enrollNetmapTestNode(t, repo, h, networkID, "delta-lease-a", 2)
	b := enrollNetmapTestNode(t, repo, h, networkID, "delta-lease-b", 3)
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 166, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stream := startNetmapStream(t, client, networkID, a, ctx)
	first, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := first.GetNetmap()
	if snapshot.GetSnapshot() == nil {
		t.Fatal("controller did not begin with a full snapshot")
	}
	installed := &receiverRecordingApplier{}
	var selfKey [32]byte
	copy(selfKey[:], snapshot.GetSnapshot().GetSelf().GetNodePublicKey())
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: networkID.String(), NodeID: a.String(), SelfNodePubKey: selfKey,
		Applier: installed, MonoNow: h.clock.Now, WallNow: h.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.HandleNetmap(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	deadline := installed.views[0].MonotonicDeadline
	h.clock.Advance(time.Minute)
	createNetmapTestGrant(t, repo, networkID, a, b, h.clock.Now().Unix())
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	update, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	delta := update.GetNetmap()
	if delta.GetDelta() == nil || delta.GetLeaseIssuedUnixS() != 0 || delta.GetLeaseExpiresUnixS() != 0 {
		t.Fatal("controller delta carried snapshot-only lease metadata")
	}
	if err := r.HandleNetmap(ctx, delta); err != nil {
		t.Fatalf("receive real controller delta: %v", err)
	}
	if len(installed.views) != 2 {
		t.Fatal("delta was not installed")
	}
	got := installed.views[1]
	// ADR-045: these are retained snapshot metadata for local projections,
	// not timestamps to copy into a delta admission.View (P1-10, U166).
	if got.IsSnapshot || got.LeaseIssuedUnixS != snapshot.GetLeaseIssuedUnixS() || got.LeaseExpiresUnixS != snapshot.GetLeaseExpiresUnixS() || !got.MonotonicDeadline.Equal(deadline) {
		t.Fatal("delta changed the installed snapshot lease")
	}
	if len(got.EffectiveView.GetPeers()) != 1 || got.EffectiveView.GetPeers()[0].GetNodeId() != b.String() || !got.EffectiveView.GetPeers()[0].GetMayInitiateEcho() {
		t.Fatal("grant delta did not install exactly the authorized peer")
	}
	if len(installed.errors) != 0 {
		t.Fatal("valid delta caused an integrity error")
	}
	h.clock.Advance(deadline.Sub(h.clock.Now()))
	if r.CheckLease(ctx) || !r.Status().LeaseExpired || len(r.AuthorizedPeers()) != 0 {
		t.Fatal("delta extended authorization past the original snapshot deadline")
	}
}
