package netmap

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type fuzzApplier struct{}

func (fuzzApplier) ApplyView(context.Context, CandidateView) error { return nil }
func (fuzzApplier) OnIntegrityError(context.Context, error)        {}

// FuzzDecodeAndHandleNetmapEnvelope keeps the agent-side wire entry point
// bounded before any receiver state or protobuf-derived collections are used.
func FuzzDecodeAndHandleNetmapEnvelope(f *testing.F) {
	env := peerViewSnapshot()
	raw, err := proto.Marshal(env)
	if err != nil {
		f.Fatalf("marshal seed: %v", err)
	}
	f.Add(raw)
	f.Add([]byte{})
	f.Add([]byte{0x2a, 0x00})
	f.Add([]byte{0xff})
	f.Add(make([]byte, controlproto.MaxControlMessageBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		var selfKey [controlproto.WireGuardPublicKeySize]byte
		copy(selfKey[:], env.GetSnapshot().GetSelf().GetNodePublicKey())
		r, err := NewReceiver(ReceiverConfig{
			NetworkID:      env.GetNetworkId(),
			NodeID:         env.GetRecipientNodeId(),
			SelfNodePubKey: selfKey,
			Applier:        fuzzApplier{},
			MonoNow:        func() time.Time { return time.Unix(1500, 0) },
			WallNow:        func() time.Time { return time.Unix(1500, 0) },
		})
		if err != nil {
			t.Fatalf("receiver setup: %v", err)
		}
		decoded, err := controlproto.DecodeNetmapEnvelope(data)
		if err == nil {
			err = r.HandleNetmap(context.Background(), decoded)
		}
		// AB-04/AB-12: neither wire rejection nor receiver validation failure
		// may publish a partial installation or authorized peer directory.
		if err != nil && (r.Status().HasInstalled || len(r.AuthorizedPeers()) != 0) {
			t.Fatal("rejected netmap input retained authorization state")
		}
	})
}

func TestNetmapEnvelopeRoundTripDigestStable(t *testing.T) {
	env := peerViewSnapshot()
	first, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := controlproto.DecodeNetmapEnvelope(first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := proto.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("valid netmap envelope changed during decode/marshal round trip")
	}
	if !proto.Equal(env, decoded) {
		t.Fatal("valid netmap envelope is not equal after round trip")
	}
}

func TestMaterializeDeltaIdempotent(t *testing.T) {
	env := peerViewSnapshot()
	base := env.GetSnapshot()
	var selfKey [controlproto.WireGuardPublicKeySize]byte
	copy(selfKey[:], base.GetSelf().GetNodePublicKey())
	delta := &controlv1.NetmapDelta{}
	first, err := materializeDelta(base, delta, env.GetNetworkId(), env.GetRecipientNodeId(), selfKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := materializeDelta(first, delta, env.GetNetworkId(), env.GetRecipientNodeId(), selfKey)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(first, second) {
		t.Fatal("materializing an empty delta twice changed the effective view")
	}
}
