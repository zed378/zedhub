package install

import (
	"context"
	"reflect"
	"testing"
)

// AB-10/AB-11: an epoch reset must not clear still-authorized live echo state,
// but must retain the ADR-055 gate and verification/durable-commit ordering.
func TestAB10_AB11_EqualSnapshotPreservesLiveState(t *testing.T) {
	h := &harness{}
	i, v := setup(t, h)
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	h.events = nil
	v.HistoryEpoch++
	v.EnvelopeDigest = [32]byte{5}
	if err := i.Apply(context.Background(), v, [32]byte{2}); err != nil {
		t.Fatal(err)
	}
	want := []string{"close", "pending", "apply", "verify-filter", "verify-device", "commit", "open"}
	if !reflect.DeepEqual(h.events, want) {
		t.Fatalf("equal snapshot barrier mutated live filter state: %v", h.events)
	}
	if !i.Status().GateOpen || i.Status().ActiveEpoch != 2 {
		t.Fatal("fresh epoch not committed and opened")
	}
}
