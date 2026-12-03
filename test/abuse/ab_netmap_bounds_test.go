package abuse

import (
	"bytes"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

func netmapBoundFixture() *controlv1.NetmapEnvelope {
	network := "11111111-1111-4111-8111-111111111111"
	self := "22222222-2222-4222-8222-222222222222"
	return &controlv1.NetmapEnvelope{ProtocolMajor: 1, NetworkId: network, RecipientNodeId: self, HistoryEpoch: 1, Seq: 1, PolicyRevision: 1, LeaseIssuedUnixS: 1000, LeaseExpiresUnixS: 2000,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self:  &controlv1.SelfNode{NodeId: self, NetworkId: network, LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, NodePublicKey: bytes.Repeat([]byte{1}, 32), Addresses: []string{"100.64.0.1/32", "fd12::1/128"}, NodeKeyExpiresUnixS: 5000},
			Peers: []*controlv1.PeerView{{NodeId: "33333333-3333-4333-8333-333333333333", LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE, NodePublicKey: bytes.Repeat([]byte{2}, 32), AllowedIps: []string{"100.64.0.2/32", "fd12::2/128"}, NodeKeyExpiresUnixS: 5000}},
		}},
	}
}

func TestAB03_Netmap_RejectWideAllowedIPs(t *testing.T) {
	for _, prefix := range []string{"100.64.0.0/24", "0.0.0.0/0", "::/0", "fd12::/64"} {
		env := netmapBoundFixture()
		env.GetSnapshot().Peers[0].AllowedIps[0] = prefix
		if err := controlproto.ValidateStrictP1NetmapEnvelope(env); err == nil {
			t.Fatalf("accepted %s", prefix)
		}
	}
}

func TestAB04_Netmap_StrictContentBounds(t *testing.T) {
	if err := controlproto.ValidateStrictP1NetmapEnvelope(netmapBoundFixture()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*controlv1.NetmapEnvelope)
	}{
		{"duplicate-peer", func(e *controlv1.NetmapEnvelope) {
			s := e.GetSnapshot()
			s.Peers = append(s.Peers, proto.Clone(s.Peers[0]).(*controlv1.PeerView))
		}},
		{"fifty-peers", func(e *controlv1.NetmapEnvelope) {
			s := e.GetSnapshot()
			for len(s.Peers) < 50 {
				s.Peers = append(s.Peers, proto.Clone(s.Peers[0]).(*controlv1.PeerView))
			}
		}},
		{"multiple-endpoints", func(e *controlv1.NetmapEnvelope) {
			e.GetSnapshot().Peers[0].Endpoints = []string{"198.51.100.2:1234", "198.51.100.3:1234"}
		}},
		{"one-family", func(e *controlv1.NetmapEnvelope) { e.GetSnapshot().Peers[0].AllowedIps = []string{"100.64.0.2/32"} }},
		{"unknown-field", func(e *controlv1.NetmapEnvelope) {
			e.GetSnapshot().Peers[0].ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1})
		}},
		{"foreign-recipient", func(e *controlv1.NetmapEnvelope) { e.RecipientNodeId = "44444444-4444-4444-8444-444444444444" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := netmapBoundFixture()
			tc.mutate(env)
			if err := controlproto.ValidateStrictP1NetmapEnvelope(env); err == nil {
				t.Fatal("accepted invalid P1 view")
			}
		})
	}
}
