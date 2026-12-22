package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type blockingSignalWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *blockingSignalWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

// P1-14: blocked signal delivery must not consume the observation window.
func TestObservationStartsOnlyAfterSnapshotSignal(t *testing.T) {
	writer := &blockingSignalWriter{entered: make(chan struct{}), release: make(chan struct{})}
	started := make(chan uint64, 1)
	o := &observation{network: "network", node: "node", signal: writer}
	o.onFirst = func() { started <- o.count }
	done := make(chan error, 1)
	go func() {
		done <- o.HandleNetmap(context.Background(), &controlv1.NetmapEnvelope{
			NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
		})
	}()
	<-writer.entered
	select {
	case <-started:
		t.Error("observation started before snapshot signal completed")
	default:
	}
	released := time.Now()
	close(writer.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case count := <-started:
		if count != 1 {
			t.Fatalf("observation started with count %d, want 1", count)
		}
	default:
		if !t.Failed() {
			t.Fatal("observation did not start after signal delivery")
		}
	}
	if o.first.Before(released) {
		t.Error("observation timestamp predates signal delivery")
	}
}

type partialSignalWriter struct{ err error }

func (w partialSignalWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestObservationPartialUpdateAtDeadlineFails(t *testing.T) {
	for name, fault := range map[string]error{"short": nil, "disk_full": errors.New("disk full")} {
		t.Run(name, func(t *testing.T) {
			o := &observation{network: "network", node: "node", signal: io.Discard}
			err := observeStream(t.Context(), time.Millisecond, time.Second, o, func(ctx context.Context) error {
				e := &controlv1.NetmapEnvelope{
					NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
					Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
				}
				if err := o.HandleNetmap(ctx, e); err != nil {
					t.Fatal(err)
				}
				o.signal = partialSignalWriter{fault}
				e.Seq, e.PolicyRevision = 2, 2
				<-ctx.Done()
				if err := o.HandleNetmap(ctx, e); err != errProbe {
					t.Errorf("partial signal returned %v, want errProbe", err)
				}
				return ctx.Err()
			})
			if err != errProbe || o.count != 1 || o.seq != 1 || o.revision != 1 {
				t.Fatalf("after partial update: err=%v count=%d seq=%d revision=%d", err, o.count, o.seq, o.revision)
			}
		})
	}
}

type failedSignalWriter struct{}

func (failedSignalWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// P1-14/AB-21: a failed signal write is not a successful first observation.
func TestObservationFailedSignalDoesNotStartWindow(t *testing.T) {
	started := false
	o := &observation{network: "network", node: "node", signal: failedSignalWriter{}, onFirst: func() { started = true }}
	envelope := &controlv1.NetmapEnvelope{
		NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
	}
	err := o.HandleNetmap(context.Background(), envelope)
	if err == nil || started || !o.first.IsZero() {
		t.Fatal("failed snapshot signal started observation")
	}
	// P1-14: a failed signal arriving after the startup deadline must not turn
	// a zero first-observation timestamp into an apparently complete window.
	o = &observation{network: "network", node: "node", signal: failedSignalWriter{}}
	err = observeStream(context.Background(), time.Second, time.Millisecond, o, func(ctx context.Context) error {
		<-ctx.Done()
		return o.HandleNetmap(ctx, envelope)
	})
	if err == nil {
		t.Fatal("failed signal after startup timeout accepted as a complete observation")
	}
}

// P1-14: a late healthy snapshot still requires the entire observation window.
func TestObservationSlowHandshakeGetsFullWindow(t *testing.T) {
	o := &observation{network: "network", node: "node"}
	err := observeStream(context.Background(), 100*time.Millisecond, 200*time.Millisecond, o, func(ctx context.Context) error {
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
		if err := o.HandleNetmap(ctx, &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal("healthy slow handshake lost its observation window")
	}
	if time.Since(o.first) < 100*time.Millisecond {
		t.Fatal("minimum observation duration was shortened")
	}
}

func TestObservationStartupTimeoutSurvivesDelayedReturn(t *testing.T) {
	o := &observation{network: "network", node: "node"}
	const window = time.Millisecond
	err := observeStream(t.Context(), window, time.Millisecond, o, func(ctx context.Context) error {
		<-ctx.Done()
		if err := o.HandleNetmap(ctx, &controlv1.NetmapEnvelope{
			NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}},
		}); err != nil {
			return err
		}
		time.Sleep(window)
		return ctx.Err()
	})
	if err != errProbe {
		t.Fatalf("startup timeout followed by delayed return got %v, want errProbe", err)
	}
}

func TestObservationEarlyCloseOrMissingSnapshotFails(t *testing.T) {
	for _, snapshot := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing_snapshot", true: "early_close"}[snapshot], func(t *testing.T) {
			o := &observation{network: "network", node: "node"}
			err := observeStream(context.Background(), 100*time.Millisecond, 200*time.Millisecond, o, func(ctx context.Context) error {
				if snapshot {
					_ = o.HandleNetmap(ctx, &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1,
						Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}})
					return errProbe
				}
				<-ctx.Done()
				return ctx.Err()
			})
			if err == nil {
				t.Fatal("incomplete observation accepted")
			}
		})
	}
}

func TestObservationOptsIntoKeepalive(t *testing.T) {
	req, err := (&observation{}).BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1})
	if err != nil || req.GetProtocolMajor() != 1 || req.GetProtocolMinor() != 0 || !req.GetAcceptsKeepalive() {
		t.Fatalf("subscribe request = %v, %v; accepts_keepalive must be true", req, err)
	}
}

func TestObservationRejectsUnsupportedSubscriptionVersion(t *testing.T) {
	for _, version := range []controlproto.ProtocolVersion{{}, {Major: 1, Minor: 1}, {Major: 2}} {
		req, err := (&observation{}).BuildSubscribeRequest(t.Context(), version)
		if req != nil || !errors.Is(err, controlproto.ErrUnsupportedVersion) {
			t.Errorf("subscription for %d.%d returned request=%t, err=%v, want no request and ErrUnsupportedVersion", version.Major, version.Minor, req != nil, err)
		}
	}
}

func TestAB21_ObservationRequiresSnapshotAndBinding(t *testing.T) {
	for _, env := range []*controlv1.NetmapEnvelope{
		nil,
		{NetworkId: "other", RecipientNodeId: "node", Seq: 1},
		{NetworkId: "network", RecipientNodeId: "node", Seq: 1},
		{NetworkId: "network", RecipientNodeId: "node", Seq: 1,
			Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}},
	} {
		o := observation{network: "network", node: "node"}
		if o.HandleNetmap(context.Background(), env) == nil {
			t.Fatal("accepted missing snapshot or foreign binding")
		}
	}
}

func TestObservationRefusesRegression(t *testing.T) {
	o := observation{network: "network", node: "node"}
	e := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}
	if err := o.HandleNetmap(context.Background(), e); err != nil {
		t.Fatal("initial observation refused")
	}
	if err := o.HandleNetmap(context.Background(), e); err == nil {
		t.Fatal("repeated sequence accepted")
	}
}

// AB-04/P1-14: isolate revision ordering from epoch and sequence rejection.
func TestObservationPolicyRevisionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		initial, next uint64
		refuse        bool
	}{
		{"zero_equal", 0, 0, false},
		{"zero_increase", 0, 1, false},
		{"one_regresses", 1, 0, true},
		{"maximum_equal", ^uint64(0), ^uint64(0), false},
		{"maximum_regresses", ^uint64(0), ^uint64(0) - 1, true},
		{"maximum_wrap", ^uint64(0), 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := observation{network: "network", node: "node"}
			e := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: tc.initial,
				Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}
			if err := o.HandleNetmap(context.Background(), e); err != nil {
				t.Fatal("initial observation refused")
			}
			before := o
			e.Seq = 2
			e.PolicyRevision = tc.next
			e.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}
			err := o.HandleNetmap(context.Background(), e)
			if (err != nil) != tc.refuse {
				t.Fatalf("revision refusal = %v, want %v", err != nil, tc.refuse)
			}
			if tc.refuse && (o.epoch != before.epoch || o.seq != before.seq || o.revision != before.revision || o.count != before.count || o.first != before.first) {
				t.Fatal("refused revision changed observation")
			}
		})
	}
}

// P1-14: the signal file tells snapshot from update receipt and is bounded.
func TestObservationSignalsSnapshotThenUpdates(t *testing.T) {
	var sink strings.Builder
	o := observation{network: "network", node: "node", signal: &sink}
	snap := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}
	if err := o.HandleNetmap(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(2); seq <= 65; seq++ {
		delta := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: seq, PolicyRevision: seq,
			Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}}
		if err := o.HandleNetmap(context.Background(), delta); err != nil {
			t.Fatal(err)
		}
		// P1-14: exactly 64 signals fit; the 65th netmap must still be counted.
		if seq >= 64 && (strings.Count(sink.String(), "\n") != 64 || o.count != seq) {
			t.Fatalf("at netmap %d: signals=%d count=%d", seq, strings.Count(sink.String(), "\n"), o.count)
		}
	}
	lines := strings.Split(strings.TrimSpace(sink.String()), "\n")
	if lines[0] != "snapshot" || len(lines) != maxSignals {
		t.Fatalf("first=%q lines=%d, want snapshot and %d lines", lines[0], len(lines), maxSignals)
	}
	for _, l := range lines[1:] {
		if l != "update" {
			t.Fatalf("unexpected word %q", l)
		}
	}
}

func TestADR113_StoredOriginMatchesConfiguredAddress(t *testing.T) {
	const stored = "https://controller.test:443"
	for _, tc := range []struct {
		configured, stored string
		ok                 bool
	}{
		{"", stored, true},
		{"https://controller.test", stored, true},
		{"https://CONTROLLER.test:443/", stored, true},
		{"https://controller.test:8443", stored, false},
		{"https://other.test", stored, false},
		{"https://controller.test", "", false},
	} {
		got, err := storedOrigin(tc.configured, tc.stored)
		if (err == nil) != tc.ok || tc.ok && got != stored {
			t.Errorf("configured %q, stored %q: got %q, %v", tc.configured, tc.stored, got, err)
		}
	}
}
