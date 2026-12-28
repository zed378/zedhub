package serve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

type retentionRepo struct {
	pruneAudit func(store.PruneAuditParams) (int64, error)
	store.Repository
	prune            func(ctx context.Context, now int64) error
	pruneRevocations func(ctx context.Context, now int64) error
}

func (r retentionRepo) PruneRemovedNodes(ctx context.Context, now int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, r.prune(ctx, now)
}

func (r retentionRepo) ExpireNodes(_ context.Context, _ int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, nil
}

func (r retentionRepo) MaintainJoinRequests(_ context.Context, _ int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, nil
}

func (r retentionRepo) PruneSessions(_ context.Context, _ int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, nil
}

func (r retentionRepo) PruneAPITokens(_ context.Context, _ int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, nil
}

func (r retentionRepo) PruneReplays(_ context.Context, _ int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	return 0, nil
}

func (r retentionRepo) PruneAuditEvents(_ context.Context, p store.PruneAuditParams) (int64, error) {
	if p.Limit != 1000 {
		panic("unexpected maintenance limit")
	}
	if r.pruneAudit == nil {
		return 0, nil
	}
	return r.pruneAudit(p)
}

func (r retentionRepo) PruneExpiredRelayRevocations(ctx context.Context, now int64, limit int) (int64, error) {
	if limit != 1000 {
		panic("unexpected maintenance limit")
	}
	if r.pruneRevocations == nil {
		return 0, nil
	}
	return 0, r.pruneRevocations(ctx, now)
}

type retentionPublisher struct {
	joined  chan struct{}
	fail    chan error
	stopErr error // reported in addition to the cancellation
}

func (p retentionPublisher) Run(ctx context.Context) error {
	defer close(p.joined)
	select {
	case <-ctx.Done():
		return errors.Join(ctx.Err(), p.stopErr)
	case err := <-p.fail:
		return err
	}
}

func assertJoined(t *testing.T, joined <-chan struct{}) {
	t.Helper()
	select {
	case <-joined:
	default:
		t.Fatal("publisher was not joined")
	}
}

func TestADR142_MaintenanceClockAndJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var seen []int64
		joined := make(chan struct{})
		worker := &maintainedPublisher{
			controllerPublisher: retentionPublisher{joined: joined},
			repo:                retentionRepo{prune: func(_ context.Context, now int64) error { seen = append(seen, now); return nil }},
			now:                 func() time.Time { return time.Unix(123456789, 0) },
		}
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()
		time.Sleep(2500 * time.Millisecond)
		synctest.Wait()
		if !slices.Equal(seen, []int64{123456789, 123456789, 123456789}) {
			t.Fatalf("maintenance clocks = %v, want one pass at start and one per second", seen)
		}
		cancel()
		if err := <-done; !onlyPublisherStop(err, context.Canceled) {
			t.Fatalf("stop = %v", err)
		}
		assertJoined(t, joined)
	})
}

// ADR-153: a failed pass only delays pruning; it never stops the controller.
func TestADR153_MaintenanceFailureRetriesWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const failures = 7
		start := time.Now()
		var passes []time.Duration
		joined := make(chan struct{})
		var log bytes.Buffer
		worker := &maintainedPublisher{
			controllerPublisher: retentionPublisher{joined: joined},
			repo: retentionRepo{prune: func(context.Context, int64) error {
				passes = append(passes, time.Since(start))
				switch n := len(passes); {
				case n <= failures:
					return errors.New("sensitive dependency diagnostic")
				case n == failures+3:
					return fmt.Errorf("sensitive lock detail: %w", store.ErrBusy)
				case n == failures+4:
					// The publisher is not stopping, so this is a failure too.
					return context.Canceled
				}
				return nil
			}},
			now:    time.Now,
			events: NewEventLogger(&log),
		}
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()
		time.Sleep(125 * time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("maintenance failure stopped the publisher: %v", err)
		default:
		}
		var gaps []time.Duration
		for i := 1; i < len(passes); i++ {
			gaps = append(gaps, passes[i]-passes[i-1])
		}
		// Recovery resets the delay, and later failures back off again.
		want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 1, 1, 1, 2, 1}
		for i := range want {
			want[i] *= time.Second
		}
		if len(gaps) < len(want) || !slices.Equal(gaps[:len(want)], want) {
			t.Fatalf("delays between passes = %v, want prefix %v", gaps, want)
		}
		cancel()
		if err := <-done; !onlyPublisherStop(err, context.Canceled) {
			t.Fatalf("stop = %v", err)
		}
		assertJoined(t, joined)
		out := log.String()
		for reason, want := range map[string]int{"failure": failures, "busy": 1, "canceled": 1} {
			if got := strings.Count(out, "event=maintenance outcome=failure reason="+reason+"\n"); got != want {
				t.Errorf("%s events = %d, want %d\n%s", reason, got, want, out)
			}
		}
		if got := strings.Count(out, "event=maintenance outcome=success reason=none"); got != 2 {
			t.Errorf("recovery events = %d, want one per recovery\n%s", got, out)
		}
		// AB-21: only the category is logged.
		if strings.Contains(out, "sensitive") {
			t.Errorf("repository diagnostic reached the log: %s", out)
		}
	})
}

// ADR-153: a long retry delay must not hold up shutdown or hide a publisher failure.
func TestADR153_MaintenanceBackoffStillStops(t *testing.T) {
	publisherFailure := errors.New("publisher failed")
	for _, stop := range []string{"cancel", "cancel during pass", "cancel with failing publisher", "publisher"} {
		t.Run(stop, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				joined, fail := make(chan struct{}), make(chan error, 1)
				var log bytes.Buffer
				publisher := retentionPublisher{joined: joined, fail: fail}
				if stop == "cancel with failing publisher" {
					publisher.stopErr = publisherFailure
				}
				worker := &maintainedPublisher{
					controllerPublisher: publisher,
					repo: retentionRepo{prune: func(ctx context.Context, _ int64) error {
						if stop == "cancel during pass" {
							// SQLite reports an interrupted statement as a storage error.
							<-ctx.Done()
							return store.ErrStorage
						}
						return store.ErrStorage
					}},
					now:    time.Now,
					events: NewEventLogger(&log),
				}
				done := make(chan error, 1)
				go func() { done <- worker.Run(ctx) }()
				time.Sleep(40 * time.Second) // inside a 30 s delay, or still in the first pass
				synctest.Wait()
				stopped := time.Now()
				if stop == "publisher" {
					fail <- publisherFailure
				} else {
					cancel()
				}
				err := <-done
				if waited := time.Since(stopped); waited != 0 {
					t.Errorf("stop waited %v for the retry delay", waited)
				}
				if stop == "publisher" || stop == "cancel with failing publisher" {
					if !errors.Is(err, publisherFailure) {
						t.Errorf("publisher failure = %v", err)
					}
				} else if !onlyPublisherStop(err, context.Canceled) {
					t.Errorf("stop = %v", err)
				}
				if stop == "cancel during pass" && log.Len() != 0 {
					t.Errorf("a clean stop was logged as a failure: %s", log.String())
				}
				assertJoined(t, joined)
			})
		})
	}
}

func TestADR153_MaintenancePublisherExitDuringPass(t *testing.T) {
	publisherFailure := errors.New("publisher failed")
	cases := []struct {
		name    string
		wantErr error
	}{
		{name: "publisher failure", wantErr: publisherFailure},
		{name: "publisher nil exit", wantErr: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				joined, fail := make(chan struct{}), make(chan error, 1)
				passStarted, passExited := make(chan struct{}), make(chan struct{})
				var log bytes.Buffer
				worker := &maintainedPublisher{
					controllerPublisher: retentionPublisher{joined: joined, fail: fail},
					repo: retentionRepo{prune: func(ctx context.Context, _ int64) error {
						close(passStarted)
						defer close(passExited)
						// Simulate a pass blocked on a locked DB up to the 5 s busy timeout.
						timer := time.NewTimer(5 * time.Second)
						defer timer.Stop()
						select {
						case <-ctx.Done():
							return store.ErrStorage
						case <-timer.C:
							return store.ErrBusy
						}
					}},
					now:    time.Now,
					events: NewEventLogger(&log),
				}
				done := make(chan error, 1)
				go func() { done <- worker.Run(ctx) }()
				<-passStarted
				synctest.Wait()
				stopped := time.Now()
				fail <- tc.wantErr
				err := <-done
				if waited := time.Since(stopped); waited != 0 {
					t.Errorf("stop waited %v for blocked maintenance pass", waited)
				}
				if err != tc.wantErr {
					t.Errorf("Run() err = %v, want %v", err, tc.wantErr)
				}
				if log.Len() != 0 {
					t.Errorf("interrupted pass was logged as a failure: %s", log.String())
				}
				assertJoined(t, joined)
				select {
				case <-passExited:
				default:
					t.Fatal("maintenance pass did not exit before Run returned")
				}
			})
		})
	}
}

// Q-10: old audit events go away once an hour, and at once while more is waiting.
func TestAuditRetentionSchedule(t *testing.T) {
	const start = int64(1_800_000_000)
	now, calls, deleted := start, 0, int64(1000)
	var last store.PruneAuditParams
	p := &maintainedPublisher{now: func() time.Time { return time.Unix(now, 0) }, repo: retentionRepo{
		prune: func(context.Context, int64) error { return nil },
		pruneAudit: func(in store.PruneAuditParams) (int64, error) {
			calls, last = calls+1, in
			if deleted < 0 {
				return 0, store.ErrBusy
			}
			return deleted, nil
		},
	}}
	pass := func(at, result int64, wantCalls int, wantErr error) {
		t.Helper()
		now, deleted = at, result
		if err := p.pass(t.Context()); !errors.Is(err, wantErr) || calls != wantCalls {
			t.Fatalf("at %d: %d calls and error %v, want %d and %v", at-start, calls, err, wantCalls, wantErr)
		}
	}
	pass(start, 1000, 1, nil)
	pass(start+1, -1, 2, store.ErrBusy)
	pass(start+2, 7, 3, nil)
	if last.CutoffUnix != start+2-365*24*60*60 || last.Audit.Actor != "system:retention" || last.Audit.Validate() != nil {
		t.Fatalf("prune parameters %+v", last)
	}
	pass(start+3, 0, 3, nil)
	pass(start+2+3599, 0, 3, nil)
	pass(start+2+3600, 0, 4, nil)
	pass(start-90000, 0, 5, nil) // The clock went back by more than a day.
}
