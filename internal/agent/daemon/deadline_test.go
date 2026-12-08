package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type deadlineBarrier struct {
	local    admission.LocalIdentity
	now      time.Time
	deadline time.Time
}

func (b *deadlineBarrier) Apply(_ context.Context, v admission.View, _ [32]byte) error {
	validated, err := admission.ValidateView(v, b.local)
	if err != nil {
		return err
	}
	var ok bool
	b.deadline, ok = admission.ComputeSnapshotDeadline(validated, b.now, b.now.Unix())
	if !ok {
		return admission.ErrInvalidView
	}
	return nil
}

func (*deadlineBarrier) CloseGateOnExpiry(context.Context) error { return nil }

// ADR-045/AB-13: crossing a wall-clock second during conversion must consume
// the receipt lease, rather than add the later sample's fractional second.
func TestAB13_ViewMappingDeadlineAcrossWholeSecond(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	received := time.Unix(1800000000, 100000000)
	local := admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}
	b := &deadlineBarrier{local: local, now: received.Add(1100 * time.Millisecond)}
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: network, NodeID: node, SelfNodePubKey: local.NodePublicKey,
		Applier: viewApplier{installer: b, local: local},
		MonoNow: func() time.Time { return received }, WallNow: func() time.Time { return received },
	})
	if err != nil {
		t.Fatal(err)
	}
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: network, RecipientNodeId: node,
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		LeaseIssuedUnixS: received.Unix(), LeaseExpiresUnixS: received.Unix() + 10,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{NodeId: node, NetworkId: network,
				NodePublicKey:  append([]byte(nil), local.NodePublicKey[:]...),
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				Addresses:      []string{"100.64.0.1/32", "fd00::1/128"}, NodeKeyExpiresUnixS: received.Unix() + 3600},
		}},
	}
	if err := r.HandleNetmap(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	want := time.Unix(1800000010, 100000000)
	if ttl := admission.ComputeGateTTL(b.deadline, want, received.Unix()+3600, want.Unix()); ttl != 0 {
		t.Fatal("installer gate outlived the receiver deadline after delayed conversion")
	}
	if !b.deadline.Equal(want) {
		t.Fatal("view conversion changed the receiver deadline")
	}
}
