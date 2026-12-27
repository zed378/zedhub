package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestParseKeysFile_ValidAndRejectsInvalid(t *testing.T) {
	k1, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	net1 := "11111111-1111-4111-8111-111111111111"
	net2 := "22222222-2222-4222-8222-222222222222"

	input := fmt.Sprintf("%s %s\n%s %s\n", net1, k1.WireValue(), net2, k2.WireValue())
	entries, err := ParseKeysFile(strings.NewReader(input), 2, 1)
	if err != nil {
		t.Fatalf("ParseKeysFile failed: %v", err)
	}
	if len(entries) != 2 || entries[0].NetworkIdx != 0 || entries[1].NetworkIdx != 1 {
		t.Fatalf("unexpected entries: %d", len(entries))
	}

	if _, err := ParseKeysFile(strings.NewReader(input), 2, 2); err == nil {
		t.Fatal("expected error for wrong count")
	}

	bad := fmt.Sprintf("%s not-a-key\n", net1)
	_, err = ParseKeysFile(strings.NewReader(bad), 1, 1)
	if err == nil {
		t.Fatal("expected error for malformed key")
	}
	if strings.Contains(err.Error(), "not-a-key") || strings.Contains(err.Error(), net1) {
		t.Fatalf("ParseKeysFile error leaked input (AB-21): %v", err)
	}
}

func TestEnrollWithRetry_CountsRefusalsAndRespectsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var counters RetryCounters
		var waits []time.Duration
		calls := 0
		backoff := BackoffConfig{
			Initial: 100 * time.Millisecond,
			Max:     500 * time.Millisecond,
			Jitter:  func(max time.Duration) time.Duration { return max },
		}
		wantSelf := &controlv1.SelfNode{NodeId: "33333333-3333-4333-8333-333333333333"}
		got, err := EnrollWithRetry(
			t.Context(),
			func(_ context.Context) (*controlv1.SelfNode, error) {
				calls++
				if calls <= 2 {
					return nil, status.Error(codes.ResourceExhausted, "rate limited")
				}
				return wantSelf, nil
			},
			&counters,
			backoff,
			func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				return nil
			},
			5,
		)
		if err != nil {
			t.Fatalf("EnrollWithRetry failed: %v", err)
		}
		if got.GetNodeId() != wantSelf.GetNodeId() {
			t.Fatalf("unexpected node returned")
		}
		if counters.Refusals.Load() != 2 || counters.Retries.Load() != 2 {
			t.Fatalf("counters refusals=%d retries=%d, want 2/2", counters.Refusals.Load(), counters.Retries.Load())
		}
		if len(waits) != 2 || waits[0] != 100*time.Millisecond || waits[1] != 200*time.Millisecond {
			t.Fatalf("unexpected backoff waits: %v", waits)
		}
	})
}

func TestEnrollWithRetry_StopsOnPermanentError(t *testing.T) {
	var counters RetryCounters
	calls := 0
	_, err := EnrollWithRetry(
		t.Context(),
		func(_ context.Context) (*controlv1.SelfNode, error) {
			calls++
			return nil, status.Error(codes.Unauthenticated, "bad key")
		},
		&counters,
		BackoffConfig{Initial: time.Millisecond, Max: time.Millisecond},
		func(_ context.Context, _ time.Duration) error { return nil },
		5,
	)
	if err == nil || calls != 1 {
		t.Fatalf("expected immediate stop on permanent error; calls=%d err=%v", calls, err)
	}
	if counters.Refusals.Load() != 1 || counters.Retries.Load() != 0 {
		t.Fatalf("unexpected counters: refusals=%d retries=%d", counters.Refusals.Load(), counters.Retries.Load())
	}
}

func TestNetmapTracker_AndWaitForFanout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		updated := make(chan struct{}, 16)
		notify := func() {
			select {
			case updated <- struct{}{}:
			default:
			}
		}

		t1 := NewNetmapTracker(func() time.Time { return now }, notify)
		t2 := NewNetmapTracker(func() time.Time { return now }, notify)

		snap := func(epoch uint64, rev, relayRev uint64) *controlv1.NetmapEnvelope {
			return &controlv1.NetmapEnvelope{
				HistoryEpoch:   epoch,
				Seq:            1,
				PolicyRevision: rev,
				Payload: &controlv1.NetmapEnvelope_Snapshot{
					Snapshot: &controlv1.NetmapSnapshot{
						RelayMap: &controlv1.RelayMap{Revision: relayRev},
					},
				},
			}
		}
		if err := t1.HandleNetmap(t.Context(), snap(1<<32|1, 1, 1)); err != nil {
			t.Fatal(err)
		}
		if err := t2.HandleNetmap(t.Context(), snap(1<<32|2, 1, 1)); err != nil {
			t.Fatal(err)
		}

		sub, err := t1.BuildSubscribeRequest(t.Context(), controlproto.ProtocolVersion{Major: 1, Minor: 1})
		if err != nil || sub.GetLastHistoryEpoch() != (1<<32|1) || sub.GetLastSeq() != 1 {
			t.Fatalf("unexpected subscribe request: %+v err=%v", sub, err)
		}

		start := now
		commitReturn := start.Add(50 * time.Millisecond)
		t1.ArmRelayTarget(2)
		t2.ArmRelayTarget(2)

		delta := &controlv1.NetmapEnvelope{
			HistoryEpoch:   1<<32 | 1,
			Seq:            2,
			PolicyRevision: 2,
			Payload: &controlv1.NetmapEnvelope_Delta{
				Delta: &controlv1.NetmapDelta{
					RelayMapUpdate: &controlv1.RelayMap{Revision: 2},
				},
			},
		}
		now = commitReturn.Add(200 * time.Millisecond)
		if err := t1.HandleNetmap(t.Context(), delta); err != nil {
			t.Fatal(err)
		}
		now = commitReturn.Add(500 * time.Millisecond)
		delta2 := &controlv1.NetmapEnvelope{
			HistoryEpoch:   1<<32 | 2,
			Seq:            2,
			PolicyRevision: 2,
			Payload: &controlv1.NetmapEnvelope_Delta{
				Delta: &controlv1.NetmapDelta{
					RelayMapUpdate: &controlv1.RelayMap{Revision: 2},
				},
			},
		}
		if err := t2.HandleNetmap(t.Context(), delta2); err != nil {
			t.Fatal(err)
		}

		sample := WaitForFanout(t.Context(), updated, []*NetmapTracker{t1, t2}, 2, commitReturn, start, func() time.Time { return now }, 30*time.Second)
		if sample.ExpectedNodes != 2 || sample.ReceivedNodes != 2 || sample.MissingNodes != 0 {
			t.Fatalf("unexpected counts: %+v", sample)
		}
		if sample.FromReturn != 500*time.Millisecond {
			t.Fatalf("FromReturn = %v, want 500ms", sample.FromReturn)
		}
		if sample.FromStart != 550*time.Millisecond {
			t.Fatalf("FromStart = %v, want 550ms", sample.FromStart)
		}
	})
}

func TestWaitForFanout_CountsTimeoutMissingNodes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		updated := make(chan struct{}, 4)
		t1 := NewNetmapTracker(func() time.Time { return now }, nil)
		t2 := NewNetmapTracker(func() time.Time { return now }, nil)
		t1.ArmRelayTarget(3)
		t2.ArmRelayTarget(3)

		env := &controlv1.NetmapEnvelope{
			HistoryEpoch:   1,
			Seq:            1,
			PolicyRevision: 3,
			Payload: &controlv1.NetmapEnvelope_Snapshot{
				Snapshot: &controlv1.NetmapSnapshot{
					RelayMap: &controlv1.RelayMap{Revision: 3},
				},
			},
		}
		if err := t1.HandleNetmap(t.Context(), env); err != nil {
			t.Fatal(err)
		}

		done := make(chan FanoutSample, 1)
		go func() {
			done <- WaitForFanout(t.Context(), updated, []*NetmapTracker{t1, t2}, 3, now, now, func() time.Time { return time.Now() }, 30*time.Second)
		}()
		time.Sleep(30 * time.Second)
		synctest.Wait()

		sample := <-done
		if sample.ExpectedNodes != 2 || sample.ReceivedNodes != 1 || sample.MissingNodes != 1 {
			t.Fatalf("unexpected timeout sample: %+v", sample)
		}
	})
}

func TestIsRetryableEnrollError(t *testing.T) {
	if !IsRetryableEnrollError(status.Error(codes.ResourceExhausted, "busy")) {
		t.Fatal("expected ResourceExhausted retryable")
	}
	if !IsRetryableEnrollError(status.Error(codes.Unavailable, "down")) {
		t.Fatal("expected Unavailable retryable")
	}
	if IsRetryableEnrollError(status.Error(codes.PermissionDenied, "denied")) {
		t.Fatal("expected PermissionDenied non-retryable")
	}
	if IsRetryableEnrollError(context.Canceled) {
		t.Fatal("expected context.Canceled non-retryable")
	}
	if !IsRetryableEnrollError(errors.New("tls 1.3 control connection failed")) {
		t.Fatal("expected a connection closed by the listener retryable")
	}
}
