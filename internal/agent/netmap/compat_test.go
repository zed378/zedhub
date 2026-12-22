package netmap

import (
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

func TestReceiver_RejectsZeroHistoryEpoch(t *testing.T) {
	ctx := context.Background()

	t.Run("initial-snapshot", func(t *testing.T) {
		r, _, _ := peerViewReceiver(t)
		env := peerViewSnapshot()
		env.HistoryEpoch = 0
		err := r.HandleNetmap(ctx, env)
		if !errors.Is(err, controlproto.ErrInvalidField) {
			t.Fatalf("HandleNetmap(epoch=0) = %v, want ErrInvalidField", err)
		}
		if st := r.Status(); st.HasInstalled || st.HistoryEpoch != 0 {
			t.Fatalf("unexpected receiver state after rejected epoch=0: %+v", st)
		}
		if peers := r.AuthorizedPeers(); len(peers) != 0 {
			t.Fatalf("unexpected peers after rejected epoch=0: %+v", peers)
		}
	})

	t.Run("after-valid-snapshot", func(t *testing.T) {
		r, _, _ := peerViewReceiver(t)
		if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
			t.Fatalf("initial snapshot failed: %v", err)
		}
		bad := peerViewSnapshot()
		bad.HistoryEpoch = 0
		bad.Seq = 2
		bad.PolicyRevision = 2
		err := r.HandleNetmap(ctx, bad)
		if !errors.Is(err, controlproto.ErrInvalidField) {
			t.Fatalf("HandleNetmap(epoch=0 after install) = %v, want ErrInvalidField", err)
		}
		if st := r.Status(); st.HistoryEpoch != 1 || st.Seq != 1 {
			t.Fatalf("installed epoch/seq mutated on rejected update: %+v", st)
		}
		if peers := r.AuthorizedPeers(); len(peers) != 0 {
			t.Fatalf("authorized peers not cleared on rejected envelope: %+v", peers)
		}
	})
}

func TestReceiver_BuildSubscribeRequestVersionCompatibility(t *testing.T) {
	r, _, _ := peerViewReceiver(t)
	ctx := context.Background()

	req, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{
		Major: controlproto.SupportedProtocolMajor,
		Minor: controlproto.SupportedProtocolMinor,
	})
	if err != nil {
		t.Fatalf("BuildSubscribeRequest(1.0) failed: %v", err)
	}
	if req.GetProtocolMajor() != 1 || req.GetProtocolMinor() != 0 || req.GetLastHistoryEpoch() != 0 || req.GetLastSeq() != 0 {
		t.Fatalf("unexpected initial subscribe request: %+v", req)
	}

	if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
		t.Fatalf("HandleNetmap failed: %v", err)
	}
	req2, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{
		Major: controlproto.SupportedProtocolMajor,
		Minor: controlproto.SupportedProtocolMinor,
	})
	if err != nil {
		t.Fatalf("BuildSubscribeRequest after install failed: %v", err)
	}
	if req2.GetLastHistoryEpoch() != 1 || req2.GetLastSeq() != 1 {
		t.Fatalf("subscribe request lost epoch/seq diagnostics: %+v", req2)
	}

	// ADR-167: protocol 1.1 is now within the supported minor range; 1.2 and 2.0 remain refused.
	req11, err := r.BuildSubscribeRequest(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 1})
	if err != nil {
		t.Fatalf("BuildSubscribeRequest(1.1) failed: %v", err)
	}
	if req11.GetProtocolMajor() != 1 || req11.GetProtocolMinor() != 1 || req11.GetLastHistoryEpoch() != 1 || req11.GetLastSeq() != 1 {
		t.Fatalf("unexpected 1.1 subscribe request: %+v", req11)
	}

	for _, ver := range []controlproto.ProtocolVersion{
		{Major: 1, Minor: 2},
		{Major: 2, Minor: 0},
	} {
		if _, err := r.BuildSubscribeRequest(ctx, ver); !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Fatalf("BuildSubscribeRequest(%d.%d) = %v, want ErrUnsupportedVersion", ver.Major, ver.Minor, err)
		}
	}
}
