package netmap

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func discoSnapshot(minor uint32, epoch, seq, revision uint64, key []byte) *controlv1.NetmapEnvelope {
	env := peerViewSnapshot()
	env.ProtocolMinor = minor
	env.HistoryEpoch, env.Seq, env.PolicyRevision = epoch, seq, revision
	env.GetSnapshot().Peers[0].DiscoPublicKey = key
	return env
}

func subscribeMinor(t *testing.T, r *Receiver, minor uint32) {
	t.Helper()
	if _, err := r.BuildSubscribeRequest(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: minor}); err != nil {
		t.Fatal(err)
	}
}

func TestNetmapReceiver_DiscoKeyRevisionConflict(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	base := peerViewSnapshot()
	epoch, rev := base.GetHistoryEpoch(), base.GetPolicyRevision()

	for _, tc := range []struct {
		name        string
		first, next []byte
		epoch, rev  uint64
		conflict    bool
	}{
		{"same key", keyA, keyA, epoch, rev, false},
		{"changed key, same revision", keyA, keyB, epoch, rev, true},
		{"added key, same revision", nil, keyA, epoch, rev, true},
		{"removed key, same revision", keyA, nil, epoch, rev, true},
		{"changed key, higher revision", keyA, keyB, epoch, rev + 1, false},
		{"added key, higher revision", nil, keyA, epoch, rev + 1, false},
		{"changed key, new history epoch", keyA, keyB, epoch + 1, rev, false},
	} {
		for _, via10 := range []bool{false, true} {
			name := tc.name
			if via10 {
				name += ", 1.0 snapshot between"
			}
			t.Run(name, func(t *testing.T) {
				r, a, _ := newCaptureReceiver(t)
				ctx := context.Background()
				subscribeMinor(t, r, 1)
				if err := r.HandleNetmap(ctx, discoSnapshot(1, epoch, 1, rev, tc.first)); err != nil {
					t.Fatal(err)
				}
				if via10 {
					subscribeMinor(t, r, 0)
					if err := r.HandleNetmap(ctx, discoSnapshot(0, epoch, 2, rev, nil)); err != nil {
						t.Fatalf("1.0 snapshot: %v", err)
					}
					subscribeMinor(t, r, 1)
				}
				installed := len(a.candidates)
				err := r.HandleNetmap(ctx, discoSnapshot(1, tc.epoch, 3, tc.rev, tc.next))
				if !tc.conflict {
					if err != nil {
						t.Fatalf("snapshot refused: %v", err)
					}
					var want [32]byte
					copy(want[:], tc.next)
					if peers := r.AuthorizedPeers(); len(peers) == 0 || peers[0].DiscoPublicKey != want {
						t.Fatal("authorized peer does not carry the installed disco key")
					}
					return
				}
				if !errors.Is(err, ErrPolicyRevisionConflict) || len(a.integrity) != 1 {
					t.Fatalf("got %v and %d integrity errors, want one policy revision conflict", err, len(a.integrity))
				}
				if len(a.candidates) != installed {
					t.Fatal("conflicting view reached the applier")
				}
			})
		}
	}
}

func TestNetmapReceiver_DiscoKeyConflictInDelta(t *testing.T) {
	keyA, keyB := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	ctx := context.Background()
	for _, tc := range []struct {
		rev  uint64
		want error
	}{{5, ErrPolicyRevisionConflict}, {6, nil}} {
		r, a, _ := newCaptureReceiver(t)
		subscribeMinor(t, r, 1)
		if err := r.HandleNetmap(ctx, discoSnapshot(1, 1, 1, 5, keyA)); err != nil {
			t.Fatal(err)
		}
		env := discoSnapshot(1, 1, 2, tc.rev, keyB)
		env.BaseSeq, env.LeaseIssuedUnixS, env.LeaseExpiresUnixS = 1, 0, 0
		peer := env.GetSnapshot().Peers[0]
		env.Payload = &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{UpsertPeers: []*controlv1.PeerView{peer}}}
		if err := r.HandleNetmap(ctx, env); !errors.Is(err, tc.want) {
			t.Fatalf("delta at revision %d = %v, want %v", tc.rev, err, tc.want)
		}
		if tc.want != nil {
			if len(a.integrity) != 1 {
				t.Fatalf("integrity errors: %v", a.integrity)
			}
			continue
		}
		if got := r.AuthorizedPeers()[0].DiscoPublicKey; !bytes.Equal(got[:], keyB) {
			t.Fatal("delta did not install the new key")
		}
	}
}
