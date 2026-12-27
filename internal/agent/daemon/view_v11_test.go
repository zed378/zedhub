package daemon

import (
	"context"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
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

	// ADR-202: only 1.2 can distinguish an empty policy from legacy grants.
	snap.PolicyFilter = &controlv1.PolicyFilter{}
	c := agentnetmap.CandidateView{EffectiveView: snap, ProtocolMinor: 1, HistoryEpoch: 1, Seq: 3, PolicyRevision: 3}
	if err := a.ApplyView(t.Context(), c); err == nil || b.calls != 1 || b.view.Policy != nil {
		t.Fatal("minor 1 accepted policy authority")
	}
	c.ProtocolMinor = 2
	if err := a.ApplyView(t.Context(), c); err != nil || b.calls != 2 || !reflect.DeepEqual(b.view.Policy, &admission.PolicyRules{}) {
		t.Fatal("minor 2 lost empty policy authority")
	}
}

func TestAB04PolicyFromFilter(t *testing.T) {
	const peer = "33333333-3333-4333-8333-333333333333"
	const v4, v6 = controlv1.AddressFamily_ADDRESS_FAMILY_IPV4, controlv1.AddressFamily_ADDRESS_FAMILY_IPV6
	const tcp, udp, echo = controlv1.RuleProtocol_RULE_PROTOCOL_TCP, controlv1.RuleProtocol_RULE_PROTOCOL_UDP, controlv1.RuleProtocol_RULE_PROTOCOL_ECHO
	filter := &controlv1.PolicyFilter{
		InboundRules:  []*controlv1.PolicyRule{{PeerNodeId: peer, Family: v4, Protocol: tcp, DestinationPorts: []*controlv1.PortRange{{FromPort: 1, ToPort: 2}, {FromPort: 4, ToPort: 65535}}}},
		OutboundRules: []*controlv1.PolicyRule{{PeerNodeId: peer, Family: v4, Protocol: echo}, {PeerNodeId: peer, Family: v6, Protocol: udp, DestinationPorts: []*controlv1.PortRange{{FromPort: 53, ToPort: 53}}}},
	}
	want := &admission.PolicyRules{
		Inbound:  []admission.PolicyRule{{PeerNodeID: peer, Protocol: admission.RuleTCP, Ports: []admission.PortRange{{From: 1, To: 2}, {From: 4, To: 65535}}}},
		Outbound: []admission.PolicyRule{{PeerNodeID: peer, Protocol: admission.RuleEcho}, {PeerNodeID: peer, IPv6: true, Protocol: admission.RuleUDP, Ports: []admission.PortRange{{From: 53, To: 53}}}},
	}
	got, err := PolicyFromFilter(filter)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("policy conversion lost a rule or range")
	}
	for name, mutate := range map[string]func(*controlv1.PolicyRule){
		"family":   func(r *controlv1.PolicyRule) { r.Family = 257 },
		"protocol": func(r *controlv1.PolicyRule) { r.Protocol = 257 },
		"from":     func(r *controlv1.PolicyRule) { r.DestinationPorts[0].FromPort = 65537 },
		"to":       func(r *controlv1.PolicyRule) { r.DestinationPorts[0].ToPort = 65537 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := proto.Clone(filter).(*controlv1.PolicyFilter)
			mutate(bad.OutboundRules[1])
			if got, err := PolicyFromFilter(bad); got != nil || err == nil {
				t.Fatal("unrepresentable policy converted")
			}
		})
	}
}
