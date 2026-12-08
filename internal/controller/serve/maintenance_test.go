package serve

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type retentionRepo struct {
	store.Repository
	seen chan int64
	fail bool
}

func (r retentionRepo) PruneRemovedNodes(_ context.Context, now int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	r.seen <- now
	if r.fail {
		return 0, errors.New("sensitive dependency diagnostic")
	}
	return 0, nil
}

func TestADR142_MaintenanceClockFailureAndJoin(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "failure"}[fail], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			seen := make(chan int64, 1)
			joined := make(chan struct{})
			publisher := retentionPublisher{joined: joined}
			worker := maintainedPublisher{controllerPublisher: publisher, repo: retentionRepo{seen: seen, fail: fail}, now: func() time.Time { return time.Unix(123456789, 0) }}
			done := make(chan error, 1)
			go func() { done <- worker.Run(ctx) }()
			select {
			case got := <-seen:
				if got != 123456789 {
					t.Fatalf("maintenance clock = %d", got)
				}
			case <-time.After(time.Second * 5):
				t.Fatal("maintenance did not run")
			}
			if !fail {
				cancel()
			}
			select {
			case err := <-done:
				if fail && (!errors.Is(err, store.ErrStorage) || err.Error() != "controller tombstone maintenance: "+store.ErrStorage.Error()) {
					t.Fatalf("maintenance failure = %v", err)
				}
				if !fail && !errors.Is(err, context.Canceled) {
					t.Fatalf("stop = %v", err)
				}
			case <-time.After(time.Second * 5):
				t.Fatal("maintenance did not stop")
			}
			select {
			case <-joined:
			default:
				t.Fatal("publisher was not joined")
			}
		})
	}
}

type retentionPublisher struct{ joined chan struct{} }

func (p retentionPublisher) Run(ctx context.Context) error {
	defer close(p.joined)
	<-ctx.Done()
	return ctx.Err()
}
