package netmap

import (
	"context"
	"errors"
	"testing"
	"time"
)

// ADR-030/045/051: expiry drops installed authority, retaining only replay fences.
func TestAB13_LeaseExpiryDiscardsInstalledState(t *testing.T) {
	r, _, clock := peerViewReceiver(t)
	ctx := context.Background()
	if err := r.HandleNetmap(ctx, peerViewSnapshot()); err != nil {
		t.Fatal(err)
	}
	clock.Store(1999)
	if !r.CheckLease(ctx) || !r.Status().HasInstalled {
		t.Fatal("lease expired before its boundary")
	}
	clock.Store(2000)
	if r.CheckLease(ctx) {
		t.Fatal("lease survived its boundary")
	}
	st := r.Status()
	if st.HasInstalled || !st.LeaseExpired || st.RevisionFloor != 1 || st.PeerCount != 0 || st.LeaseExpiresUnixS != 0 {
		t.Fatalf("expired receiver retained installed authority: %+v", st)
	}
	if r.installedView != nil || r.sourceSnapshot != nil || r.installedEpoch != 0 || r.installedSeq != 0 || r.installedRevision != 0 ||
		r.installedEnvDigest != [32]byte{} || r.installedAuthDigest != [32]byte{} || !r.monoDeadline.IsZero() || !r.peerDeadline.IsZero() {
		t.Fatal("expired receiver retained volatile view state")
	}
	if peers := r.AuthorizedPeers(); len(peers) != 0 {
		t.Fatal("expired peers remained available")
	}
}

func TestAB13_FreshSnapshotRecoversAfterLeaseExpiry(t *testing.T) {
	r, _, clock := peerViewReceiver(t)
	a := &duplicateLeaseApplier{}
	r.applier = a
	ctx := context.Background()
	env := peerViewSnapshot()
	if err := r.HandleNetmap(ctx, env); err != nil {
		t.Fatal(err)
	}
	clock.Store(2000)
	r.CheckLease(ctx)
	fresh := peerViewSnapshot()
	fresh.Seq, fresh.LeaseIssuedUnixS, fresh.LeaseExpiresUnixS = 2, 2000, 3000
	if err := r.HandleNetmap(ctx, fresh); err != nil {
		t.Fatalf("fresh snapshot rejected: %v", err)
	}
	if a.applies != 2 || !r.Status().HasInstalled || r.Status().LeaseExpired || len(r.AuthorizedPeers()) != 1 {
		t.Fatal("fresh snapshot failed to restore installed authority")
	}
	if r.monoDeadline != time.Unix(3000, 0) {
		t.Fatal("fresh snapshot did not establish a new lease")
	}
}

func TestAB10_LeaseExpiryRetainsReplayFences(t *testing.T) {
	for _, kind := range []string{"exact_after_clock_rewind", "lower_epoch", "lower_sequence", "lower_revision", "same_revision_changed_authority"} {
		t.Run(kind, func(t *testing.T) {
			r, _, clock := peerViewReceiver(t)
			ctx := context.Background()
			env := peerViewSnapshot()
			env.HistoryEpoch, env.Seq, env.PolicyRevision = 2, 3, 2
			if err := r.HandleNetmap(ctx, env); err != nil {
				t.Fatal(err)
			}
			clock.Store(2000)
			r.CheckLease(ctx)
			want := ErrSequenceDivergence
			if kind == "exact_after_clock_rewind" {
				clock.Store(1500)
				want = ErrLeaseExpired
			} else {
				env.Seq, env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 4, 2000, 3000
				switch kind {
				case "lower_epoch":
					env.HistoryEpoch = 1
				case "lower_sequence":
					env.Seq = 2
				case "lower_revision":
					env.PolicyRevision = 1
					want = ErrPolicyRevisionConflict
				case "same_revision_changed_authority":
					env.GetSnapshot().Peers[0].MayInitiateEcho = false
					want = ErrPolicyRevisionConflict
				}
			}
			if err := r.HandleNetmap(ctx, env); !errors.Is(err, want) {
				t.Fatalf("expired replay fence: got %v, want %v", err, want)
			}
			if r.Status().HasInstalled || len(r.AuthorizedPeers()) != 0 {
				t.Fatal("rejected replay restored installed authority")
			}
		})
	}
}
