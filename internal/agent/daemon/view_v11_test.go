package daemon

import (
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestViewApplier_RelayMapValidatedForProtocolMinor(t *testing.T) {
	const network = "11111111-1111-4111-8111-111111111111"
	const node = "22222222-2222-4222-8222-222222222222"
	const relay = "55555555-5555-4555-8555-555555555555"

	key := make([]byte, 32)
	key[0] = 1
	snap := &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{
			NodeId:              node,
			NetworkId:           network,
			NodePublicKey:       key,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			Addresses:           []string{"100.64.0.1/32", "fd00::1/128"},
			NodeKeyExpiresUnixS: 2000000000,
		},
		RelayMap: &controlv1.RelayMap{
			Revision: 1,
			Relays: []*controlv1.RelayEntry{{
				RelayId:       relay,
				Hostname:      "relay-1.zhlab.test",
				TlsServerName: "relay-1.zhlab.test",
				TcpPort:       443,
				UdpStunPort:   3478,
			}},
		},
	}

	b := new(captureBarrier)
	a := viewApplier{installer: b, local: admission.LocalIdentity{NetworkID: network, NodeID: node, NodePublicKey: [32]byte{1}}}

	if err := a.ApplyView(context.Background(), agentnetmap.CandidateView{EffectiveView: snap, ProtocolMinor: 0, HistoryEpoch: 1, Seq: 2, PolicyRevision: 2}); err == nil {
		t.Fatal("minor 0 accepted snapshot with RelayMap")
	}
	if b.calls != 0 {
		t.Fatal("minor 0 invalid view reached barrier")
	}

	if err := a.ApplyView(context.Background(), agentnetmap.CandidateView{EffectiveView: snap, ProtocolMinor: 1, HistoryEpoch: 1, Seq: 2, PolicyRevision: 2}); err != nil {
		t.Fatalf("minor 1 rejected valid snapshot with RelayMap: %v", err)
	}
	if b.calls != 1 {
		t.Fatalf("expected 1 barrier call, got %d", b.calls)
	}

	// ADR-202: rules that the packet filter cannot enforce yet stop the view.
	snap.PolicyFilter = &controlv1.PolicyFilter{}
	if err := a.ApplyView(context.Background(), agentnetmap.CandidateView{EffectiveView: snap, ProtocolMinor: 2, HistoryEpoch: 1, Seq: 3, PolicyRevision: 3}); err == nil || b.calls != 1 {
		t.Fatalf("policy filter reached the barrier: %v, %d calls", err, b.calls)
	}
}
