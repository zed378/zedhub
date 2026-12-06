package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type captureBarrier struct {
	calls  int
	view   admission.View
	closed bool
}

func (b *captureBarrier) Apply(_ context.Context, v admission.View, _ [32]byte) error {
	b.calls++
	b.view = v
	return nil
}
func (b *captureBarrier) CloseGateOnExpiry(context.Context) error { b.closed = true; return nil }

func TestAB04_AB10_InvalidViewNeverReachesInstaller(t *testing.T) {
	b := new(captureBarrier)
	a := viewApplier{installer: b}
	for _, s := range []*controlv1.NetmapSnapshot{nil, {}, {Self: &controlv1.SelfNode{NodePublicKey: make([]byte, 33)}}} {
		if a.ApplyView(context.Background(), agentnetmap.CandidateView{EffectiveView: s}) == nil {
			t.Fatal("invalid view accepted")
		}
	}
	if b.calls != 0 {
		t.Fatal("invalid view reached installation")
	}
	a.OnIntegrityError(context.Background(), ErrBinding)
	if !b.closed {
		t.Fatal("integrity error left gate open")
	}
}

func TestAB10_ComposeRejectsMissingInputs(t *testing.T) {
	if _, err := Compose(Inputs{}); err == nil {
		t.Fatal("missing identity accepted")
	}
}

func TestAB12_ViewMappingPreservesNarrowPeerPermission(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	const peer = "33333333-3333-4333-8333-333333333333"
	b := new(captureBarrier)
	a := viewApplier{installer: b, local: admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}}
	key := make([]byte, 32)
	key[0] = 1
	peerKey := make([]byte, 32)
	peerKey[0] = 2
	s := &controlv1.NetmapSnapshot{
		Self:  &controlv1.SelfNode{NodeId: node, NetworkId: network, NodePublicKey: key, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, Addresses: []string{"100.64.0.1/32", "fd00::1/128"}, NodeKeyExpiresUnixS: 2000000000},
		Peers: []*controlv1.PeerView{{NodeId: peer, NodePublicKey: peerKey, AllowedIps: []string{"100.64.0.2/32", "fd00::2/128"}, Endpoints: []string{"192.0.2.1:51820"}, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, NodeKeyExpiresUnixS: 2000000000, MayInitiateEcho: false}},
	}
	c := agentnetmap.CandidateView{EffectiveView: s, HistoryEpoch: 1, Seq: 2, PolicyRevision: 3, IsSnapshot: false}
	if err := a.ApplyView(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if b.calls != 1 || b.view.BaseSeq != 1 || b.view.Peers[0].MayInitiateEcho || len(b.view.InboundGrants) != 0 {
		t.Fatalf("mapping widened or altered view: %+v", b.view)
	}
	if b.view.Peers[0].AllowedIPs[0].String() != "100.64.0.2/32" || b.view.Peers[0].Endpoints[0].String() != "192.0.2.1:51820" {
		t.Fatal("peer configuration changed")
	}
}

func FuzzViewAdapter(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// ADR-046 snapshot bound precedes protobuf allocation (AB-04).
		if len(data) > 1<<20 {
			return
		}
		var s controlv1.NetmapSnapshot
		if proto.Unmarshal(data, &s) != nil {
			return
		}
		b := new(captureBarrier)
		a := viewApplier{installer: b}
		_ = a.ApplyView(context.Background(), agentnetmap.CandidateView{EffectiveView: &s})
		if b.calls != 0 {
			t.Fatal("unbound view reached installation")
		}
	})
}

type deltaAdmissionBarrier struct {
	local admission.LocalIdentity
	views []admission.View
}

func (b *deltaAdmissionBarrier) Apply(_ context.Context, v admission.View, _ [32]byte) error {
	if _, err := admission.ValidateView(v, b.local); err != nil {
		return err
	}
	b.views = append(b.views, v)
	return nil
}

func (*deltaAdmissionBarrier) CloseGateOnExpiry(context.Context) error { return nil }

func TestAB13_DeltaAdmissionRetainsSnapshotLease(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	now := time.Unix(1800000000, 0)
	local := admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}
	b := &deltaAdmissionBarrier{local: local}
	r, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID: network, NodeID: node, SelfNodePubKey: local.NodePublicKey,
		Applier: viewApplier{installer: b, local: local},
		MonoNow: func() time.Time { return now }, WallNow: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: network, RecipientNodeId: node,
		HistoryEpoch: 1, Seq: 1, PolicyRevision: 1,
		LeaseIssuedUnixS: now.Unix(), LeaseExpiresUnixS: now.Add(time.Hour).Unix(),
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{NodeId: node, NetworkId: network,
				NodePublicKey:  append([]byte(nil), local.NodePublicKey[:]...),
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				Addresses:      []string{"100.64.0.1/32", "fd00::1/128"}, NodeKeyExpiresUnixS: now.Add(2 * time.Hour).Unix()},
		}},
	}
	if err := r.HandleNetmap(t.Context(), snapshot); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Minute)
	delta := &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: network, RecipientNodeId: node,
		HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 2,
		Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{}},
	}
	if err := r.HandleNetmap(t.Context(), delta); err != nil {
		t.Fatalf("admit materialized delta: %v", err)
	}
	if len(b.views) != 2 || b.views[1].BaseSeq != 1 || b.views[1].IsSnapshot || b.views[1].LeaseIssuedUnixS != 0 || b.views[1].LeaseExpiresUnixS != 0 {
		t.Fatal("delta admission retained snapshot-only lease metadata")
	}
	if b.views[0].LeaseIssuedUnixS != snapshot.GetLeaseIssuedUnixS() || b.views[0].LeaseExpiresUnixS != snapshot.GetLeaseExpiresUnixS() {
		t.Fatal("snapshot admission lost its lease metadata")
	}
	if r.Status().LeaseExpiresUnixS != snapshot.GetLeaseExpiresUnixS() {
		t.Fatal("delta replaced the snapshot lease")
	}
	now = time.Unix(snapshot.GetLeaseExpiresUnixS(), 0)
	if r.CheckLease(t.Context()) {
		t.Fatal("delta extended the snapshot lease")
	}
}
