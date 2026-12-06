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
	var firstEpoch uint64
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
		if want == 1 {
			firstEpoch = epoch
		}
		env := netmapBoundFixture()
		env.HistoryEpoch = epoch
		if err := receiver.HandleNetmap(ctx, env); err != nil {
			t.Fatalf("post-restart snapshot: %v", err)
		}
	}
	stale := netmapBoundFixture()
	stale.HistoryEpoch = firstEpoch
	stale.PolicyRevision = 2
	if err := receiver.HandleNetmap(ctx, stale); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		t.Fatalf("lower epoch replay = %v", err)
	}
	if len(applier.views) != 3 || receiver.Status().HistoryEpoch != 3 {
		t.Fatal("lower epoch changed installed state")
	}
}
