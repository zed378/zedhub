package netmap

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
)

// ADR-208 point 7: a map for another node key is refused, and the agent learns
// that key because it may be the one it staged.
func TestReceiver_ReportsOtherSelfKeyAndRefusesTheMap(t *testing.T) {
	r, _, _ := newCaptureReceiver(t)
	var got [][controlproto.WireGuardPublicKeySize]byte
	r.onOtherSelfKey = func(key [controlproto.WireGuardPublicKeySize]byte) { got = append(got, key) }
	if _, err := r.BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 3}); err != nil {
		t.Fatal(err)
	}
	env := twoPeerSnapshot(3)
	other := bytes.Repeat([]byte{0x6b}, controlproto.WireGuardPublicKeySize)
	env.GetSnapshot().Self.NodePublicKey = other
	if err := r.HandleNetmap(context.Background(), env); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("map for another key: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0][:], other) || r.Status().HasInstalled {
		t.Fatalf("reported %x, status %+v", got, r.Status())
	}
	if err := r.HandleNetmap(context.Background(), twoPeerSnapshot(3)); err != nil || len(got) != 1 {
		t.Fatalf("map for the own key: %v, reports %d", err, len(got))
	}
}
