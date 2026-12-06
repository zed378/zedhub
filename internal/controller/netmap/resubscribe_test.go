package netmap

import (
	"math"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAB10_HistoryEpochClaimsAreUniqueAndBounded(t *testing.T) {
	h := &Hub{historyEpoch: 7}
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
		if seen[epoch] || epoch < 7 || epoch >= 7+claims {
			t.Errorf("reused or out-of-range epoch: %d", epoch)
		}
		seen[epoch] = true
	}
	if len(seen) != claims {
		t.Fatalf("unique histories = %d, want %d", len(seen), claims)
	}

	// ADR-030, AB-10: neither ordinary resubscribe nor sequence rollover
	// may wrap the epoch back to an identity already used by this process.
	h = &Hub{historyEpoch: math.MaxUint64}
	if epoch, err := h.claimEpoch(); err != nil || epoch != math.MaxUint64 {
		t.Fatalf("final epoch = %d, err=%v", epoch, err)
	}
	for range 2 {
		h.rotateEpoch(math.MaxUint64)
		if _, err := h.claimEpoch(); status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("exhausted epoch accepted: %v", err)
		}
	}
	if h.currentEpoch() != math.MaxUint64 {
		t.Fatal("exhaustion changed the last history epoch")
	}
}
