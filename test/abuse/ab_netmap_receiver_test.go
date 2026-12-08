package abuse

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type receiverRecordingApplier struct {
	views  []agentnetmap.CandidateView
	errors []error
}

func (a *receiverRecordingApplier) ApplyView(_ context.Context, view agentnetmap.CandidateView) error {
	a.views = append(a.views, view)
	return nil
}

func (a *receiverRecordingApplier) OnIntegrityError(_ context.Context, err error) {
	a.errors = append(a.errors, err)
}

func newABNetmapReceiver(t *testing.T, applier *receiverRecordingApplier, now time.Time) *agentnetmap.Receiver {
	return newABNetmapReceiverWithFloor(t, applier, now, 1)
}

func newABNetmapReceiverWithFloor(t *testing.T, applier *receiverRecordingApplier, now time.Time, floor uint64) *agentnetmap.Receiver {
	t.Helper()
	env := netmapBoundFixture()
	var selfKey [controlproto.WireGuardPublicKeySize]byte
	for i := range selfKey {
		selfKey[i] = 1
	}
	receiver, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: env.GetNetworkId(), NodeID: env.GetRecipientNodeId(), SelfNodePubKey: selfKey,
		InitialRevisionFloor: floor, Applier: applier, MonoNow: func() time.Time { return now },
		WallNow: func() time.Time { return now.UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return receiver
}

func TestAB10_NetmapReceiver_SeedsAndRetainsProtectedRevisionFloor(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1500, 0)
	applier := &receiverRecordingApplier{}
	receiver := newABNetmapReceiverWithFloor(t, applier, now, 4)
	if err := receiver.SeedRevisionFloor(6); err != nil {
		t.Fatalf("seed protected revision floor: %v", err)
	}
	if got := receiver.Status().RevisionFloor; got != 6 {
		t.Fatalf("seeded floor = %d, want 6", got)
	}
	if err := receiver.SeedRevisionFloor(5); err == nil {
		t.Fatal("lower protected floor was accepted")
	}

	stale := netmapBoundFixture()
	stale.PolicyRevision = 5
	if err := receiver.HandleNetmap(ctx, stale); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Fatalf("snapshot below seeded floor error = %v, want ErrPolicyRevisionConflict", err)
	}

	current := netmapBoundFixture()
	current.PolicyRevision = 6
	if err := receiver.HandleNetmap(ctx, current); err != nil {
		t.Fatalf("snapshot at seeded floor: %v", err)
	}
	receiver.Detach()
	if got := receiver.Status().RevisionFloor; got != 6 {
		t.Fatalf("floor after detach = %d, want 6", got)
	}

	staleAfterDown := netmapBoundFixture()
	staleAfterDown.HistoryEpoch = 2
	staleAfterDown.PolicyRevision = 5
	if err := receiver.HandleNetmap(ctx, staleAfterDown); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Fatalf("post-down snapshot below floor error = %v, want ErrPolicyRevisionConflict", err)
	}

	fresh := netmapBoundFixture()
	fresh.HistoryEpoch = 2
	fresh.PolicyRevision = 7
	if err := receiver.HandleNetmap(ctx, fresh); err != nil {
		t.Fatalf("higher post-down snapshot: %v", err)
	}
	if got := receiver.Status().RevisionFloor; got != 7 {
		t.Fatalf("advanced floor = %d, want 7", got)
	}
	if len(applier.views) != 2 || len(applier.errors) != 2 {
		t.Fatalf("rollback reached installer: views=%d integrity errors=%d", len(applier.views), len(applier.errors))
	}

	// ADR-089/109: a new overlay composition inherits only the protected floor,
	// never the old installed view or its remaining lease (AB-10, AB-13).
	restartedApplier := &receiverRecordingApplier{}
	restarted := newABNetmapReceiverWithFloor(t, restartedApplier, now, receiver.Status().RevisionFloor)
	if restarted.Status().HasInstalled || len(restarted.AuthorizedPeers()) != 0 {
		t.Fatal("re-composition restored cached authorization")
	}
	if err := restarted.HandleNetmap(ctx, current); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Fatalf("re-composed receiver accepted older revision: %v", err)
	}
	if len(restartedApplier.views) != 0 {
		t.Fatal("re-composed rollback reached installer")
	}
	if err := restarted.HandleNetmap(ctx, fresh); err != nil {
		t.Fatalf("fresh full snapshot after re-composition: %v", err)
	}
}

func TestAB10_NetmapReceiver_RejectsOlderSnapshotWithinEpoch(t *testing.T) {
	ctx := context.Background()
	applier := &receiverRecordingApplier{}
	receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	current := netmapBoundFixture()
	current.HistoryEpoch, current.Seq, current.PolicyRevision = 8, 3, 2
	if err := receiver.HandleNetmap(ctx, current); err != nil {
		t.Fatal(err)
	}

	stale := proto.Clone(current).(*controlv1.NetmapEnvelope)
	stale.Seq = 2
	stale.PolicyRevision = 3
	if err := receiver.HandleNetmap(ctx, stale); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		t.Fatalf("stale snapshot error = %v, want ErrSequenceDivergence", err)
	}
	if len(applier.views) != 1 || receiver.Status().Seq != 3 {
		t.Fatalf("stale snapshot changed installed state: views=%d status=%+v", len(applier.views), receiver.Status())
	}
}

func TestAB12_NetmapReceiver_AppliesDeltaAndRejectsReplayAndGap(t *testing.T) {
	ctx := context.Background()
	applier := &receiverRecordingApplier{}
	now := time.Unix(1500, 0)
	receiver := newABNetmapReceiver(t, applier, now)
	snapshot := netmapBoundFixture()
	if err := receiver.HandleNetmap(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	peerID := snapshot.GetSnapshot().GetPeers()[0].GetNodeId()
	delta := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: snapshot.GetNetworkId(), RecipientNodeId: snapshot.GetRecipientNodeId(),
		HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
		Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{
			RemovePeerIds: []string{peerID},
			FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
		}},
	}
	if err := receiver.HandleNetmap(ctx, delta); err != nil {
		t.Fatal(err)
	}
	if got := len(applier.views[1].EffectiveView.GetPeers()); got != 0 {
		t.Fatalf("peer count after removal = %d, want 0", got)
	}
	if err := receiver.HandleNetmap(ctx, delta); err != nil {
		t.Fatalf("exact replay should be a no-op: %v", err)
	}
	gap := proto.Clone(delta).(*controlv1.NetmapEnvelope)
	gap.Seq, gap.BaseSeq = 4, 3
	if err := receiver.HandleNetmap(ctx, gap); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
		t.Fatalf("gap error = %v, want ErrSequenceDivergence", err)
	}
	if len(applier.views) != 2 {
		t.Fatalf("ApplyView calls = %d, want 2", len(applier.views))
	}
}

func TestAB13_NetmapReceiver_LeaseExpiryAndClockSkewFailClosed(t *testing.T) {
	ctx := context.Background()
	applier := &receiverRecordingApplier{}
	now := time.Unix(1500, 0)
	receiver := newABNetmapReceiver(t, applier, now)
	expired := netmapBoundFixture()
	expired.LeaseExpiresUnixS = 1400
	if err := receiver.HandleNetmap(ctx, expired); !errors.Is(err, agentnetmap.ErrLeaseExpired) {
		t.Fatalf("expired lease error = %v, want ErrLeaseExpired", err)
	}
	if len(applier.views) != 0 {
		t.Fatalf("expired snapshot applied %d views", len(applier.views))
	}

	fastClock := time.Unix(1950, 0)
	fastApplier := &receiverRecordingApplier{}
	fastReceiver := newABNetmapReceiver(t, fastApplier, fastClock)
	valid := netmapBoundFixture()
	if err := fastReceiver.HandleNetmap(ctx, valid); err != nil {
		t.Fatal(err)
	}
	if got := fastApplier.views[0].LeaseDuration; got != 50*time.Second {
		t.Fatalf("fast-clock lease duration = %s, want 50s", got)
	}
}

func TestAB10_AB12_NetmapReceiver_RevisionFloorAndDigestConflict(t *testing.T) {
	ctx := context.Background()
	applier := &receiverRecordingApplier{}
	receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	snapshot := netmapBoundFixture()
	snapshot.PolicyRevision = 2
	if err := receiver.HandleNetmap(ctx, snapshot); err != nil {
		t.Fatal(err)
	}

	downgrade := proto.Clone(snapshot).(*controlv1.NetmapEnvelope)
	downgrade.Seq, downgrade.PolicyRevision = 2, 1
	if err := receiver.HandleNetmap(ctx, downgrade); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Fatalf("revision downgrade error = %v, want ErrPolicyRevisionConflict", err)
	}

	conflict := proto.Clone(snapshot).(*controlv1.NetmapEnvelope)
	conflict.Seq = 2
	conflict.GetSnapshot().GetPeers()[0].MayInitiateEcho = true
	if err := receiver.HandleNetmap(ctx, conflict); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Fatalf("same-revision digest conflict = %v, want ErrPolicyRevisionConflict", err)
	}
	if len(applier.views) != 1 || receiver.Status().Seq != 1 {
		t.Fatalf("rejected revisions changed installed state: views=%d status=%+v", len(applier.views), receiver.Status())
	}
}

func TestAB04_AB21_NetmapReceiver_RejectsUnknownContentWithoutEchoingInput(t *testing.T) {
	applier := &receiverRecordingApplier{}
	receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
	unknown := netmapBoundFixture()
	unknown.GetSnapshot().ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
	if err := receiver.HandleNetmap(context.Background(), unknown); err == nil {
		t.Fatal("accepted snapshot with unknown fields")
	}
	canary := "SECRET_CANARY_DO_NOT_ECHO"
	malformed := netmapBoundFixture()
	malformed.RecipientNodeId = canary
	err := receiver.HandleNetmap(context.Background(), malformed)
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("malformed input error leaked input or was nil: %v", err)
	}
	oversized := netmapBoundFixture()
	oversized.ProtoReflect().SetUnknown(make([]byte, controlproto.MaxControlMessageBytes+1))
	if err := receiver.HandleNetmap(context.Background(), oversized); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf("oversized envelope error = %v, want ErrMessageTooLarge", err)
	}
}

func FuzzNetmapReceiverInput(f *testing.F) {
	seed, err := proto.Marshal(netmapBoundFixture())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{0x5a, 0x00})
	f.Add(make([]byte, controlproto.MaxControlMessageBytes+1))
	f.Fuzz(func(t *testing.T, raw []byte) {
		env, err := controlproto.DecodeNetmapEnvelope(raw)
		if len(raw) > controlproto.MaxControlMessageBytes {
			if !errors.Is(err, controlproto.ErrMessageTooLarge) || env != nil {
				t.Fatal("oversized input was not refused before decoding")
			}
			return
		}
		if err != nil {
			return
		}
		applier := &receiverRecordingApplier{}
		receiver := newABNetmapReceiver(t, applier, time.Unix(1500, 0))
		_ = receiver.HandleNetmap(context.Background(), env)
	})
}
