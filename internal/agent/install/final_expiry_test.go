package install

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/state"
)

type expiryCommitStore struct {
	fakeStore
	clock *fakeClock
	at    time.Time
}

func (s expiryCommitStore) Save(r state.Record) error {
	if err := s.fakeStore.Save(r); err != nil {
		return err
	}
	if !r.Pending {
		s.clock.now = s.at
	}
	return nil
}

type expiryLiveFilter struct {
	fakeFilter
	live bool
}

func (f *expiryLiveFilter) FlushLiveSets(ctx context.Context) error {
	if err := f.fakeFilter.FlushLiveSets(ctx); err != nil {
		return err
	}
	f.live = false
	return nil
}

// ADR-045/055, AB-13: expiry during commit must clear preserved live tuples
// even though an equal-policy snapshot skipped ReplaceSets earlier.
func TestAB13_EqualReapplyExpiryBeforeOpenFlushesLiveState(t *testing.T) {
	for _, cutoff := range []string{"lease", "key"} {
		t.Run(cutoff, func(t *testing.T) {
			h := &harness{}
			i, v := setup(t, h)
			expires := int64(4600)
			if cutoff == "key" {
				v.Self.NodeKeyExpiresUnixS = 2000
				expires = 1700 // ADR-045's five-minute key-expiry margin.
			}
			if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
				t.Fatal(err)
			}
			oldDelta := v
			oldDelta.IsSnapshot = false
			oldDelta.BaseSeq, oldDelta.Seq = v.Seq, v.Seq+1
			oldDelta.LeaseIssuedUnixS, oldDelta.LeaseExpiresUnixS = 0, 0
			oldDelta.EnvelopeDigest = [32]byte{6}
			f := &expiryLiveFilter{fakeFilter: fakeFilter{h}, live: true}
			i.filter = f
			i.store = expiryCommitStore{fakeStore: fakeStore{h}, clock: i.clock.(*fakeClock), at: time.Unix(expires, 0)}
			v.HistoryEpoch++
			v.EnvelopeDigest = [32]byte{5}
			h.events = nil
			if err := i.Apply(context.Background(), v, [32]byte{2}); !errors.Is(err, ErrLeaseExpired) {
				t.Fatalf("late expiry returned %v, want ErrLeaseExpired", err)
			}
			if f.live {
				t.Fatal("late expiry retained live echo state")
			}
			if h.open || i.Status().GateOpen {
				t.Fatal("late expiry opened gate")
			}
			committed := false
			for _, event := range h.events {
				if event == "replace" || event == "open" {
					t.Fatalf("equal expired reapply performed %q", event)
				}
				committed = committed || event == "commit"
			}
			if !committed {
				t.Fatal("test did not reach the final lease check after commit")
			}
			status := i.Status()
			if status.HasActiveSessionSnapshot || status.ActiveEpoch != 0 || status.ActiveSeq != 0 || status.ActivePolicyRevision != 0 || len(status.OwnAddresses) != 0 || status.LeaseExpiresUnixS != 0 {
				t.Errorf("late expiry retained an active snapshot: %+v", status)
			}
			if err := i.Apply(context.Background(), oldDelta, [32]byte{2}); !errors.Is(err, ErrSnapshotRequired) {
				t.Errorf("old-epoch delta after late expiry = %v, want ErrSnapshotRequired", err)
			}
		})
	}
}
