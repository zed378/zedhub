package abuse

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ADR-114, AB-10: actual durable epochs reach the real receiver across two
// simulated controller restarts, without relaxing lower-epoch rejection.
func TestAB10_HistoryEpochRestartReceiver(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "controller.db")
	applier := &receiverRecordingApplier{}
	receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	var firstEpoch, lastEpoch uint64
	var installed int
	for want := uint64(1); want <= 3; want++ {
		s, err := sqlite.Open(ctx, sqlite.Config{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		epoch, nextErr := s.NextHistoryEpoch(ctx)
		closeErr := s.Close()
		if nextErr != nil || epoch != want {
			t.Fatalf("restart epoch = %d, err=%v, want %d", epoch, nextErr, want)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		for subscription := uint64(1); subscription <= 2; subscription++ {
			// ADR-114 refinement: durable base and subscription counter occupy
			// separate halves; seq may restart at 1 without weakening AB-10.
			wireEpoch := epoch<<32 | subscription
			if wireEpoch == 0 || wireEpoch <= lastEpoch {
				t.Fatalf("wire epoch %d did not advance beyond %d", wireEpoch, lastEpoch)
			}
			if firstEpoch == 0 {
				firstEpoch = wireEpoch
			}
			env := netmapBoundFixture()
			env.HistoryEpoch = wireEpoch
			if err := receiver.HandleNetmap(ctx, env); err != nil {
				t.Fatalf("base %d subscription %d snapshot: %v", epoch, subscription, err)
			}
			installed++
			if lastEpoch != 0 {
				stale := netmapBoundFixture()
				stale.HistoryEpoch = lastEpoch
				stale.PolicyRevision = env.GetPolicyRevision() + 1
				before := receiver.Status()
				if err := receiver.HandleNetmap(ctx, stale); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
					t.Fatalf("previous subscription/restart epoch replay = %v", err)
				}
				if receiver.Status() != before || len(applier.views) != installed {
					t.Fatal("lower epoch changed installed state")
				}
			}
			lastEpoch = wireEpoch
		}
	}
	stale := netmapBoundFixture()
	stale.HistoryEpoch = firstEpoch
	stale.PolicyRevision = 2
	if err := receiver.HandleNetmap(ctx, stale); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		t.Fatalf("lower epoch replay = %v", err)
	}
	if len(applier.views) != installed || installed != 6 || receiver.Status().HistoryEpoch != lastEpoch {
		t.Fatal("lower epoch changed installed state")
	}
}
