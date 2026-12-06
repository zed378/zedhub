package netmap

import (
	"math"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB10_HistoryEpochClaimsAreUniqueAndBounded(t *testing.T) {
	const base uint64 = 7
	h, err := NewHub(HubConfig{Repo: &staticSnapshotRepo{}, HistoryEpoch: base})
	if err != nil {
		t.Fatal(err)
	}
	const claims = 64
	results := make(chan uint64, claims)
	var workers sync.WaitGroup
	for range claims {
		workers.Go(func() {
			epoch, err := h.claimEpoch()
			if err != nil {
				t.Errorf("claim epoch: %v", err)
				return
			}
			results <- epoch
		})
	}
	workers.Wait()
	close(results)
	seen := make(map[uint64]bool, claims)
	for epoch := range results {
		if seen[epoch] || epoch>>32 != base || uint32(epoch) == 0 || uint32(epoch) > claims {
			t.Errorf("reused or out-of-range epoch: %d", epoch)
		}
		seen[epoch] = true
	}
	if len(seen) != claims {
		t.Fatalf("unique histories = %d, want %d", len(seen), claims)
	}

	// ADR-114 / AB-10: subscription exhaustion must not consume the next
	// serve base, even when the overall uint64 epoch still has room.
	for _, serveBase := range []uint64{base, math.MaxUint32} {
		h, err := NewHub(HubConfig{Repo: &staticSnapshotRepo{}, HistoryEpoch: serveBase})
		if err != nil {
			t.Fatal(err)
		}
		final := serveBase<<32 | math.MaxUint32
		h.historyEpoch = final
		h.epochUsed = false
		if epoch, err := h.claimEpoch(); err != nil || epoch != final {
			t.Fatalf("final epoch = %d, err=%v", epoch, err)
		}
		for range 2 {
			h.rotateEpoch(final)
			if _, err := h.claimEpoch(); status.Code(err) != codes.ResourceExhausted {
				t.Fatalf("exhausted subscription counter accepted: %v", err)
			}
		}
		if h.currentEpoch() != final {
			t.Fatal("exhaustion changed the last history epoch")
		}
	}
}

func TestAB10_HistoryEpochClaimsIncreaseAcrossServeBases(t *testing.T) {
	var last uint64
	for _, base := range []uint64{1, 2, math.MaxUint32} {
		h, err := NewHub(HubConfig{Repo: &staticSnapshotRepo{}, HistoryEpoch: base})
		if err != nil {
			t.Fatal(err)
		}
		for subscription := uint64(1); subscription <= 3; subscription++ {
			epoch, err := h.claimEpoch()
			want := base<<32 | subscription
			if err != nil || epoch != want || epoch == 0 || epoch <= last {
				t.Fatalf("base %d subscription %d: epoch=%d want=%d previous=%d err=%v", base, subscription, epoch, want, last, err)
			}
			last = epoch
		}
	}
}

func TestAB10_HistoryEpochRejectsInvalidServeBase(t *testing.T) {
	// ADR-114: zero must not select a random history, and a truncated base
	// must not recycle a previous serve range.
	for _, base := range []uint64{0, uint64(math.MaxUint32) + 1, math.MaxUint64} {
		h, err := NewHub(HubConfig{Repo: &staticSnapshotRepo{}, HistoryEpoch: base})
		if err == nil || h != nil {
			t.Fatalf("invalid serve base %d accepted", base)
		}
	}
}
