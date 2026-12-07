package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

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
	if err != nil || !req.GetAcceptsKeepalive() {
		t.Fatalf("subscribe request = %v, %v; accepts_keepalive must be true", req, err)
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

// P1-14: the signal file tells snapshot from update receipt and is bounded.
func TestObservationSignalsSnapshotThenUpdates(t *testing.T) {
	var sink strings.Builder
	o := observation{network: "network", node: "node", signal: &sink}
	snap := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{}}}
	if err := o.HandleNetmap(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(2); seq < 200; seq++ {
		delta := &controlv1.NetmapEnvelope{NetworkId: "network", RecipientNodeId: "node", HistoryEpoch: 1, Seq: seq, PolicyRevision: seq,
			Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}}}
		if err := o.HandleNetmap(context.Background(), delta); err != nil {
			t.Fatal(err)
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
