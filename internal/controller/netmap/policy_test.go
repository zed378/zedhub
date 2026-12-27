package netmap

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// A publication reaches connected agents as a delta: only the destination gets
// the inbound grant, and an empty policy withdraws both (P3-05).
func TestPolicyOutboxCutover(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, a, b := setupRelayMapDB(t, nowUnix)
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	sentA, sentB := make(chan *controlv1.NetmapEnvelope, 8), make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, ctx, hub, netID, a, 1, sentA)()
	defer startSubDirect(t, ctx, hub, netID, b, 1, sentB)()
	for _, sent := range []chan *controlv1.NetmapEnvelope{sentA, sentB} {
		if n := len(recvEnv(t, sent).GetSnapshot().GetPeers()); n != 0 {
			t.Fatalf("%d peers without a grant", n)
		}
	}
	publish := func(rules string) {
		t.Helper()
		id, err := store.NewID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: netID, DocumentID: id, UserID: store.ID{1}, Actor: "user:test", NowUnix: nowUnix,
			Document: fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[%s],"tests":[]}`, rules)}); err != nil {
			t.Fatal(err)
		}
		if err := hub.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	publish(fmt.Sprintf(`{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}`, a, b))

	da, db := recvEnv(t, sentA).GetDelta(), recvEnv(t, sentB).GetDelta()
	if len(da.GetUpsertPeers()) != 1 || !da.GetUpsertPeers()[0].GetMayInitiateEcho() || len(da.GetFilterUpdate().GetGrants()) != 0 {
		t.Fatalf("a may ping b, but got %+v", da)
	}
	if len(db.GetUpsertPeers()) != 1 || db.GetUpsertPeers()[0].GetMayInitiateEcho() || len(db.GetFilterUpdate().GetGrants()) != 1 ||
		db.GetFilterUpdate().GetGrants()[0].GetSourceNodeId() != a.String() {
		t.Fatalf("b must only accept a, but got %+v", db)
	}
	publish("")
	if d := recvEnv(t, sentA).GetDelta(); len(d.GetRemovePeerIds()) != 1 {
		t.Fatalf("a keeps the peer: %+v", d)
	}
	if d := recvEnv(t, sentB).GetDelta(); len(d.GetRemovePeerIds()) != 1 || !d.GetFilterUpdate().GetReplaceAll() || len(d.GetFilterUpdate().GetGrants()) != 0 {
		t.Fatalf("b keeps the peer or its grant: %+v", d)
	}
}
