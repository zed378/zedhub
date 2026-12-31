package serve

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
)

type retentionRepo struct {
	pruneAudit  func(store.PruneAuditParams) (int64, error)
	pruneOutbox func(store.PruneOutboxParams) (int64, error)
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

func (r retentionRepo) PruneOutbox(_ context.Context, p store.PruneOutboxParams) (int64, error) {
	if p.Limit != 1000 {
		panic("unexpected maintenance limit")
	}
	if r.pruneOutbox == nil {
		return 0, nil
	}
	return r.pruneOutbox(p)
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

// ADR-061: old outbox rows below the live floor go away once an hour, and at
// once while a full batch is returned.
func TestOutboxRetentionSchedule(t *testing.T) {
	const start = int64(1_800_000_000)
	now, calls, deleted := start, 0, int64(store.MaxMaintenanceBatchRows)
	floor, floorOK := int64(42), true
	var last store.PruneOutboxParams
	p := &maintainedPublisher{
		now:         func() time.Time { return time.Unix(now, 0) },
		outboxFloor: func() (int64, bool) { return floor, floorOK },
		repo: retentionRepo{
			prune: func(context.Context, int64) error { return nil },
			pruneOutbox: func(in store.PruneOutboxParams) (int64, error) {
				calls, last = calls+1, in
				if deleted < 0 {
					return 0, store.ErrBusy
				}
				return deleted, nil
			},
		},
	}
	pass := func(at, result int64, wantCalls int, wantErr error) {
		t.Helper()
		now, deleted = at, result
		if err := p.pass(t.Context()); !errors.Is(err, wantErr) || calls != wantCalls {
			t.Fatalf("at %d: %d calls and error %v, want %d and %v", at-start, calls, err, wantCalls, wantErr)
		}
	}

	// Clock before retention window prunes nothing.
	pass(store.DefaultOutboxRetentionSeconds-1, 0, 0, nil)

	// Unknown floor prunes nothing.
	floorOK = false
	pass(start, 0, 0, nil)
	floorOK = true

	// Full batch continues immediately on the next pass; error does not advance nextOutbox.
	pass(start, store.MaxMaintenanceBatchRows, 1, nil)
	pass(start+1, -1, 2, store.ErrBusy)
	pass(start+2, 7, 3, nil)
	if last.CutoffUnix != start+2-store.DefaultOutboxRetentionSeconds || !last.HasActiveSequencers || last.MinActiveCommitPos == nil || *last.MinActiveCommitPos != 42 {
		t.Fatalf("prune parameters %+v", last)
	}

	// Short batch sleeps for one hour, unless the clock jumps back past the interval.
	pass(start+3, 0, 3, nil)
	pass(start+2+3599, 0, 3, nil)
	pass(start+2+3600, 0, 4, nil)
	pass(start-90000, 0, 5, nil)

	// Missing floor callback prunes nothing.
	p.outboxFloor = nil
	pass(start+10000, 0, 5, nil)
}

func TestOutboxRetention_FailingPruneDoesNotStopController(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		joined := make(chan struct{})
		var log bytes.Buffer
		var attempts int
		worker := &maintainedPublisher{
			controllerPublisher: retentionPublisher{joined: joined},
			outboxFloor:         func() (int64, bool) { return 10, true },
			repo: retentionRepo{
				prune: func(context.Context, int64) error { return nil },
				pruneOutbox: func(store.PruneOutboxParams) (int64, error) {
					attempts++
					if attempts <= 2 {
						return 0, errors.New("sensitive outbox failure")
					}
					return 0, nil
				},
			},
			now:    time.Now,
			events: NewEventLogger(&log),
		}
		done := make(chan error, 1)
		go func() { done <- worker.Run(ctx) }()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("outbox prune failure stopped the publisher: %v", err)
		default:
		}
		if attempts != 3 {
			t.Fatalf("attempts = %d, want 3 (2 failures + 1 recovery)", attempts)
		}
		cancel()
		if err := <-done; !onlyPublisherStop(err, context.Canceled) {
			t.Fatalf("stop = %v", err)
		}
		assertJoined(t, joined)
		out := log.String()
		if strings.Contains(out, "sensitive") {
			t.Fatalf("outbox prune diagnostic leaked into log: %s", out)
		}
		if got := strings.Count(out, "event=maintenance outcome=failure reason=failure"); got != 2 {
			t.Fatalf("failure events = %d, want 2\n%s", got, out)
		}
		if got := strings.Count(out, "event=maintenance outcome=success reason=none"); got != 1 {
			t.Fatalf("recovery events = %d, want 1\n%s", got, out)
		}
	})
}

func TestOutboxRetention_EmptyOutboxRestartAndRevocation(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	const t0 = int64(1_800_000_000)
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: netID, Name: "mesh", IPv4Prefix: "100.64.0.0/24", IPv6ULAPrefix: "fd00:1:2::/48",
		NodeKeyLifetimeS: store.DefaultNodeKeyLifetimeSeconds, NowUnix: t0,
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", TargetID: &netID, Outcome: "success", OccurredAt: t0},
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	var pepper, salt [32]byte
	copy(pepper[:], "0123456789abcdef0123456789abcdef")
	copy(salt[:], "abcdef0123456789abcdef0123456789")
	token := []byte("zhpa_test_token_for_outbox_restart_0000000000")
	mac := hmac.New(sha256.New, pepper[:])
	mac.Write(token)
	var lookupTag [32]byte
	copy(lookupTag[:], mac.Sum(nil))
	sum := sha256.New()
	sum.Write(salt[:])
	sum.Write(token)
	var verifier [32]byte
	copy(verifier[:], sum.Sum(nil))

	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID: credID, NetworkID: netID, VerifierVersion: 1,
		Salt: salt, LookupTag: lookupTag, Verifier: verifier,
		CreatedAt: t0, ExpiresAt: t0 + 3600, CreatedBy: "test",
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionPreAuthCreate, TargetType: "preauth_key", TargetID: &credID, Outcome: "success", OccurredAt: t0},
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID: netID, ClientOpID: []byte("op-1"),
		MachinePubKey: [32]byte{1}, NodePubKey: [32]byte{2}, NodeName: "alpha",
		PresentedToken: token, Pepper: pepper, NowUnix: t0, RetryRetention: store.DefaultRetryRetentionSeconds,
		AllocateIPs: func(string, string, [][4]byte, [][16]byte) ([4]byte, [16]byte, error) {
			return [4]byte{100, 64, 0, 1}, [16]byte{0xfd, 0, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0}, nil
		},
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionNodeEnroll, TargetType: "node", Outcome: "success", OccurredAt: t0},
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	nodeID := res.Node.Node.NodeID

	// Prune everything so netmap_outbox is completely empty.
	deleted, err := s.PruneOutbox(ctx, store.PruneOutboxParams{
		CutoffUnix: t0 + store.DefaultOutboxRetentionSeconds + 1,
		Limit:      store.MaxMaintenanceBatchRows,
	})
	if err != nil || deleted == 0 {
		t.Fatalf("PruneOutbox() = (%d, %v), want (>0, nil)", deleted, err)
	}
	if latest, err := s.LatestOutboxCommitPos(ctx); err != nil || latest != 0 {
		t.Fatalf("LatestOutboxCommitPos after full prune = (%d, %v), want (0, nil)", latest, err)
	}

	// Restart a fresh hub against the empty outbox.
	reg := transport.NewStreamRegistry(16, transport.NewAdmissionController(nil))
	hub, err := netmap.NewHubContext(ctx, netmap.HubConfig{
		Repo: s, Registry: reg, HistoryEpoch: 1,
		Now: func() time.Time { return time.Unix(t0+store.DefaultOutboxRetentionSeconds+10, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewHubContext: %v", err)
	}
	if floor, ok := hub.OutboxFloor(); !ok || floor != 0 {
		t.Fatalf("restarted hub OutboxFloor() = (%d, %v), want (0, true)", floor, ok)
	}

	// Disable (revoke) the node; SQLite AUTOINCREMENT assigns commit_pos > 0.
	revokeAt := t0 + store.DefaultOutboxRetentionSeconds + 10
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: nodeID, ToState: store.NodeStateDisabled, NowUnix: revokeAt,
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionNodeDisable, TargetType: "node", TargetID: &nodeID, Outcome: "success", OccurredAt: revokeAt},
	}); err != nil {
		t.Fatalf("TransitionNodeState: %v", err)
	}

	// Polling from 0 must observe the new revocation event.
	events, err := s.ListOutboxEventsAfter(ctx, 0, 10)
	if err != nil || len(events) != 1 || events[0].ChangeKind != "node.state.disabled" || events[0].CommitPos <= res.CommitPos {
		t.Fatalf("ListOutboxEventsAfter(0) = (%+v, %v), want single node.state.disabled after %d", events, err, res.CommitPos)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if floor, ok := hub.OutboxFloor(); !ok || floor != events[0].CommitPos {
		t.Fatalf("OutboxFloor after revocation poll = (%d, %v), want (%d, true)", floor, ok, events[0].CommitPos)
	}
}
