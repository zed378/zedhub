package serve

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
)

type startupContextRepository struct {
	store.Repository
	cancel   context.CancelFunc
	observed context.Context
}

func (r *startupContextRepository) NextHistoryEpoch(context.Context) (uint64, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return 1, nil
}

func (r *startupContextRepository) LatestOutboxCommitPos(ctx context.Context) (int64, error) {
	r.observed = ctx
	return 0, ctx.Err()
}

// AB-10 / ADR-114: interrupted startup must not outlive its process owner
// while reading the initial outbox position after reserving an epoch.
func TestAB10_HubStartupPreservesCallerContext(t *testing.T) {
	t.Run("cancellation after epoch reservation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		repo := &startupContextRepository{cancel: cancel}
		hub, err := NewNetmapHub(ctx, netmap.HubConfig{Repo: repo})
		if repo.observed == nil || repo.observed.Err() != context.Canceled {
			t.Fatal("initial outbox read lost startup cancellation")
		}
		if hub != nil || err == nil {
			t.Fatal("canceled startup returned a hub")
		}
	})
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		repo := &startupContextRepository{}
		if _, err := NewNetmapHub(ctx, netmap.HubConfig{Repo: repo}); err != nil {
			t.Fatal(err)
		}
		want, _ := ctx.Deadline()
		got, ok := repo.observed.Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("initial outbox read lost startup deadline")
		}
	})
}
