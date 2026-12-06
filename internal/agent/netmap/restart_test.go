package netmap

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestAB10_SeedRevisionFloorRequiresDetachedReceiver(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	ctx := context.Background()
	if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
		t.Fatal(err)
	}
	if err := r.SeedRevisionFloor(2); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("seeding installed receiver: %v", err)
	}
	if got := r.Status().RevisionFloor; got != 1 {
		t.Fatalf("installed floor changed: %d", got)
	}
	r.Detach()
	if err := r.SeedRevisionFloor(2); err != nil {
		t.Fatal(err)
	}
	if err := r.SeedRevisionFloor(2); err != nil {
		t.Fatalf("same protected floor on repeated start: %v", err)
	}
	if err := r.SeedRevisionFloor(0); !errors.Is(err, ErrPolicyRevisionConflict) {
		t.Fatalf("floor reset accepted: %v", err)
	}
	st := r.Status()
	if st.HasInstalled || st.HistoryEpoch != 0 || st.Seq != 0 || st.RevisionFloor != 2 || st.LeaseExpiresUnixS != 0 || len(r.AuthorizedPeers()) != 0 {
		t.Fatalf("detach restored authorization: %+v", st)
	}
	req, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1})
	if err != nil || req.GetLastHistoryEpoch() != 0 || req.GetLastSeq() != 0 {
		t.Fatalf("detached subscription retained sequencing: %v, %v", req, err)
	}
	fresh := peerViewSnapshot()
	fresh.PolicyRevision = 2
	if err := r.HandleNetmap(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if len(r.AuthorizedPeers()) != 1 {
		t.Fatal("fresh full snapshot did not reinstall peers")
	}
}
