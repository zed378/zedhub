package controlproto

import (
	"errors"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	policyV4   = controlv1.AddressFamily_ADDRESS_FAMILY_IPV4
	policyV6   = controlv1.AddressFamily_ADDRESS_FAMILY_IPV6
	policyEcho = controlv1.RuleProtocol_RULE_PROTOCOL_ECHO
	policyTCP  = controlv1.RuleProtocol_RULE_PROTOCOL_TCP
	policyUDP  = controlv1.RuleProtocol_RULE_PROTOCOL_UDP
)

func policyRange(from, to uint32) *controlv1.PortRange {
	return &controlv1.PortRange{FromPort: from, ToPort: to}
}

func policyRule(family controlv1.AddressFamily, protocol controlv1.RuleProtocol, ports ...*controlv1.PortRange) *controlv1.PolicyRule {
	return &controlv1.PolicyRule{PeerNodeId: testPeerUUID, Family: family, Protocol: protocol, DestinationPorts: ports}
}

func validPolicy() *controlv1.PolicyFilter {
	return &controlv1.PolicyFilter{
		InboundRules: []*controlv1.PolicyRule{
			policyRule(policyV4, policyTCP, policyRange(1, 1), policyRange(3, 65535)),
			policyRule(policyV4, policyUDP, policyRange(65535, 65535)),
		},
		OutboundRules: []*controlv1.PolicyRule{policyRule(policyV4, policyEcho), policyRule(policyV6, policyEcho)},
	}
}

func policySnapshot() *controlv1.NetmapEnvelope {
	env := validStrictSnapshot(2, nil)
	s := env.GetSnapshot()
	s.InboundGrants = nil
	s.PolicyFilter = validPolicy()
	return env
}

func policyDelta() *controlv1.NetmapEnvelope {
	env := validDelta(2, nil)
	env.GetDelta().PolicyFilterUpdate = validPolicy()
	return env
}

func wrappedPolicy(env *controlv1.NetmapEnvelope) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: env}}
}

func TestValidatePolicyFilter(t *testing.T) {
	peers := map[string]struct{}{testPeerUUID: {}}
	for _, tc := range []struct {
		name  string
		rules []*controlv1.PolicyRule
		want  error
	}{
		{"both transports", validPolicy().InboundRules, nil},
		{"echo", validPolicy().OutboundRules, nil},
		{"nil rule", []*controlv1.PolicyRule{nil}, ErrInvalidField},
		{"self", []*controlv1.PolicyRule{{PeerNodeId: testNodeUUID, Family: policyV4, Protocol: policyEcho}}, ErrInvalidField},
		{"uppercase", []*controlv1.PolicyRule{{PeerNodeId: strings.ToUpper(syntheticPeerUUID(1)), Family: policyV4, Protocol: policyEcho}}, ErrInvalidField},
		{"missing id", []*controlv1.PolicyRule{{Family: policyV4, Protocol: policyEcho}}, ErrInvalidField},
		{"zero family", []*controlv1.PolicyRule{policyRule(0, policyEcho)}, ErrInvalidField},
		{"unknown family", []*controlv1.PolicyRule{policyRule(3, policyEcho)}, ErrInvalidField},
		{"zero protocol", []*controlv1.PolicyRule{policyRule(policyV4, 0)}, ErrInvalidField},
		{"unknown protocol", []*controlv1.PolicyRule{policyRule(policyV4, 4, policyRange(1, 1))}, ErrInvalidField},
		{"duplicate", []*controlv1.PolicyRule{policyRule(policyV4, policyTCP, policyRange(1, 1)), policyRule(policyV4, policyTCP, policyRange(3, 3))}, ErrInvalidField},
		{"peer order", []*controlv1.PolicyRule{{PeerNodeId: testPeerUUID2, Family: policyV4, Protocol: policyEcho}, policyRule(policyV6, policyEcho)}, ErrInvalidField},
		{"family order", []*controlv1.PolicyRule{policyRule(policyV6, policyEcho), policyRule(policyV4, policyUDP, policyRange(1, 1))}, ErrInvalidField},
		{"protocol order", []*controlv1.PolicyRule{policyRule(policyV4, policyUDP, policyRange(1, 1)), policyRule(policyV4, policyEcho)}, ErrInvalidField},
		{"echo ports", []*controlv1.PolicyRule{policyRule(policyV4, policyEcho, policyRange(1, 1))}, ErrInvalidField},
		{"empty TCP", []*controlv1.PolicyRule{policyRule(policyV4, policyTCP)}, ErrInvalidField},
		{"empty UDP", []*controlv1.PolicyRule{policyRule(policyV6, policyUDP)}, ErrInvalidField},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range []*controlv1.PolicyFilter{{InboundRules: tc.rules}, {OutboundRules: tc.rules}} {
				if err := ValidatePolicyFilter(f, nil, testNodeUUID); !errors.Is(err, tc.want) {
					t.Fatalf("rules: %v, want %v", err, tc.want)
				}
			}
		})
	}
	if err := ValidatePolicyFilter(nil, peers, testNodeUUID); err == nil {
		t.Fatal("nil filter accepted")
	}
	unknown := validPolicy()
	unknown.InboundRules[0].ProtoReflect().SetUnknown([]byte{0x98, 0x06, 0x01})
	if err := ValidatePolicyFilter(unknown, peers, testNodeUUID); !errors.Is(err, ErrMalformedMessage) {
		t.Errorf("unknown field in a rule: %v", err)
	}
	if err := ValidatePolicyFilter(validPolicy(), peers, "bad"); err == nil {
		t.Fatal("bad self ID accepted")
	}
	if err := ValidatePolicyFilter(validPolicy(), peers, testNodeUUID); err != nil {
		t.Fatal(err)
	}
	peers[testPeerUUID2] = struct{}{}
	if err := ValidatePolicyFilter(validPolicy(), peers, testNodeUUID); err == nil {
		t.Fatal("unrelated peer accepted")
	}
	delete(peers, testPeerUUID)
	if err := ValidatePolicyFilter(validPolicy(), peers, testNodeUUID); err == nil {
		t.Fatal("wrong peer accepted")
	}
}

func TestPolicyPortsAB04AB21(t *testing.T) {
	for name, ports := range map[string][]*controlv1.PortRange{
		"nil":        {nil},
		"zero":       {policyRange(0, 1)},
		"high":       {policyRange(1, 65536)},
		"reversed":   {policyRange(50002, 50001)},
		"overlap":    {policyRange(1, 10), policyRange(10, 12)},
		"adjacent":   {policyRange(1, 10), policyRange(11, 12)},
		"descending": {policyRange(10, 12), policyRange(1, 3)},
	} {
		t.Run(name, func(t *testing.T) {
			f := validPolicy()
			f.InboundRules[0].DestinationPorts = ports
			err := ValidatePolicyFilter(f, nil, testNodeUUID)
			if !errors.Is(err, ErrInvalidField) {
				t.Fatalf("invalid ports: %v", err)
			}
			for _, value := range []string{testNodeUUID, testPeerUUID, "50001", "50002", "65536"} {
				if strings.Contains(err.Error(), value) {
					t.Fatal("diagnostic disclosed input")
				}
			}
		})
	}
}

func TestPolicyFilterExactLimits(t *testing.T) {
	var ports []*controlv1.PortRange
	for p := uint32(50001); p <= 50129; p += 2 {
		ports = append(ports, policyRange(p, p))
	}
	var rules []*controlv1.PolicyRule
	for i := range 257 {
		r := policyRule(policyV4, policyTCP, ports[:64]...)
		r.PeerNodeId = syntheticPeerUUID(i)
		rules = append(rules, r)
	}
	f := &controlv1.PolicyFilter{InboundRules: rules[:256], OutboundRules: rules[:256]}
	if err := ValidatePolicyFilter(f, nil, testNodeUUID); err != nil {
		t.Fatal(err)
	}
	if err := prescanMessageForVersion(mustMarshal(t, f), kindPolicyFilter, true, 2); err != nil {
		t.Fatal(err)
	}
	// Both directions fit the collection limits but together exceed the delta byte limit.
	delta := policyDelta()
	delta.GetDelta().PolicyFilterUpdate = f
	if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, delta), 2); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("oversized delta decode: %v", err)
	}
	if _, err := (BoundedCodec{}).Marshal(wrappedPolicy(delta)); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("oversized delta marshal: %v", err)
	}
	for _, bad := range []*controlv1.PolicyFilter{{InboundRules: rules}, {OutboundRules: rules}, {OutboundRules: []*controlv1.PolicyRule{policyRule(policyV6, policyUDP, ports...)}}} {
		if err := ValidatePolicyFilter(bad, nil, testNodeUUID); !errors.Is(err, ErrCollectionLimit) {
			t.Fatalf("over limit: %v", err)
		}
	}
}

func TestPolicySnapshotADR029(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*controlv1.NetmapSnapshot)
		want error
	}{
		{"dual outbound echo", func(*controlv1.NetmapSnapshot) {}, nil},
		{"empty deny all", func(s *controlv1.NetmapSnapshot) { s.Peers = nil; s.PolicyFilter = &controlv1.PolicyFilter{} }, nil},
		{"inbound only", func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRules = nil
			s.Peers[0].MayInitiateEcho = false
		}, nil},
		{"outbound only", func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundRules = nil }, nil},
		{"one family", func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRules = s.PolicyFilter.OutboundRules[1:]
			s.Peers[0].MayInitiateEcho = false
		}, nil},
		{"echo bit missing", func(s *controlv1.NetmapSnapshot) { s.Peers[0].MayInitiateEcho = false }, ErrInvalidField},
		{"one family marked dual", func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.OutboundRules = s.PolicyFilter.OutboundRules[:1] }, ErrInvalidField},
		{"inbound echo marked outbound", func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.InboundRules, s.PolicyFilter.OutboundRules = s.PolicyFilter.OutboundRules, nil
		}, ErrInvalidField},
		{"unrelated peer", func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter = &controlv1.PolicyFilter{}
			s.Peers[0].MayInitiateEcho = false
		}, ErrInvalidField},
		{"absent peer", func(s *controlv1.NetmapSnapshot) { s.Peers = nil }, ErrInvalidField},
		{"unknown outbound peer", func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRules[1].PeerNodeId = testPeerUUID2
			s.Peers[0].MayInitiateEcho = false
		}, ErrInvalidField},
		{"mixed grants", func(s *controlv1.NetmapSnapshot) {
			s.InboundGrants = validStrictSnapshot(2, nil).GetSnapshot().InboundGrants
		}, ErrInvalidField},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := policySnapshot()
			tc.edit(env.GetSnapshot())
			if err := ValidateNetmapEnvelopeForVersion(env, 2); !errors.Is(err, tc.want) {
				t.Fatalf("envelope: %v, want %v", err, tc.want)
			}
			if err := ValidateStrictP1SnapshotForVersion(env.GetSnapshot(), testNetworkUUID, testNodeUUID, 2); !errors.Is(err, tc.want) {
				t.Fatalf("materialized: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPolicyDeltaADR202(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*controlv1.NetmapDelta)
		want error
	}{
		{"peer in base", func(*controlv1.NetmapDelta) {}, nil},
		{"clear grants", func(d *controlv1.NetmapDelta) { d.FilterUpdate = &controlv1.InboundFilterUpdate{ReplaceAll: true} }, nil},
		{"clear rules", func(d *controlv1.NetmapDelta) { d.PolicyFilterUpdate = &controlv1.PolicyFilter{} }, nil},
		{"partial grants", func(d *controlv1.NetmapDelta) { d.FilterUpdate = &controlv1.InboundFilterUpdate{} }, ErrInvalidField},
		{"mixed grants", func(d *controlv1.NetmapDelta) {
			d.FilterUpdate = &controlv1.InboundFilterUpdate{ReplaceAll: true, Grants: validStrictSnapshot(2, nil).GetSnapshot().InboundGrants}
		}, ErrInvalidField},
		{"self", func(d *controlv1.NetmapDelta) { d.PolicyFilterUpdate.InboundRules[0].PeerNodeId = testNodeUUID }, ErrInvalidField},
		{"bad ports", func(d *controlv1.NetmapDelta) { d.PolicyFilterUpdate.InboundRules[0].DestinationPorts = nil }, ErrInvalidField},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := policyDelta()
			tc.edit(env.GetDelta())
			if err := ValidateStrictP1NetmapEnvelopeForVersion(env, 2); !errors.Is(err, tc.want) {
				t.Fatalf("delta: %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPolicyCodecADR202(t *testing.T) {
	codec := BoundedCodec{}
	emptySnap, emptyDelta := policySnapshot(), policyDelta()
	emptySnap.GetSnapshot().Peers = nil
	emptySnap.GetSnapshot().PolicyFilter = &controlv1.PolicyFilter{}
	emptyDelta.GetDelta().PolicyFilterUpdate = &controlv1.PolicyFilter{}
	for _, env := range []*controlv1.NetmapEnvelope{policySnapshot(), policyDelta(), emptySnap, emptyDelta} {
		for _, minor := range []uint32{0, 1, 2} {
			env.ProtocolMinor = minor
			for _, msg := range []proto.Message{env, wrappedPolicy(env)} {
				buf, err := codec.Marshal(msg)
				back := msg.ProtoReflect().New().Interface()
				if minor < 2 {
					if !errors.Is(err, ErrMalformedMessage) {
						t.Fatalf("1.%d marshal %T: %v", minor, msg, err)
					}
					data := mem.BufferSlice{mem.SliceBuffer(mustMarshal(t, msg))}
					if err := codec.Unmarshal(data, back); !errors.Is(err, ErrMalformedMessage) || proto.Size(back) != 0 {
						t.Fatalf("1.%d unmarshal %T: %v", minor, msg, err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				err = codec.Unmarshal(buf, back)
				buf.Free()
				if err != nil || !proto.Equal(msg, back) {
					t.Fatalf("1.2 round trip %T: %v", msg, err)
				}
			}
		}
		for _, minor := range []uint32{0, 1} {
			if _, err := DecodeControllerMessageForVersion(mustMarshal(t, wrappedPolicy(env)), minor); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("1.%d selected: %v", minor, err)
			}
		}
	}
}

func TestPolicyCodecMinorAfterPayload(t *testing.T) {
	env := policySnapshot()
	s := env.GetSnapshot()
	s.RelayMap = validRelayMap()
	s.Peers[0].HomeRelayId = testRelayUUID1
	s.Peers[0].DiscoPublicKey = testValidDiscoKey(t, 0x42)
	s.Peers[0].Candidates = []string{"198.51.100.3:51820"}
	env.ProtocolMinor = 0
	raw := mustMarshal(t, env)
	for _, minor := range []byte{1, 2} {
		late := append(raw, 0x10, minor)
		var back controlv1.NetmapEnvelope
		err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(late)}, &back)
		if minor == 1 {
			if !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("late 1.1 minor: %v", err)
			}
			continue
		}
		env.ProtocolMinor = 2
		if err != nil || !proto.Equal(env, &back) {
			t.Fatalf("late 1.2 minor: %v", err)
		}
	}
}

func TestAB04_PolicyFilterWireBounds(t *testing.T) {
	// AB-04: an enum above int32 must not wrap to a different value on re-encode.
	badFamily := protowire.AppendVarint([]byte{0x10}, 1<<31)
	if err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(badFamily)}, &controlv1.PolicyRule{}); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("overflowing enum: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*controlv1.PolicyFilter)
		want error
	}{
		{"inbound", func(f *controlv1.PolicyFilter) { f.InboundRules = make([]*controlv1.PolicyRule, 257) }, ErrCollectionLimit},
		{"outbound", func(f *controlv1.PolicyFilter) { f.OutboundRules = make([]*controlv1.PolicyRule, 257) }, ErrCollectionLimit},
		{"ports", func(f *controlv1.PolicyFilter) { f.InboundRules[0].DestinationPorts = make([]*controlv1.PortRange, 65) }, ErrCollectionLimit},
		{"id length", func(f *controlv1.PolicyFilter) { f.InboundRules[0].PeerNodeId = strings.Repeat("a", 37) }, ErrMessageTooLarge},
		{"filter unknown", func(f *controlv1.PolicyFilter) { f.ProtoReflect().SetUnknown([]byte{0x78, 1}) }, ErrMalformedMessage},
		{"rule unknown", func(f *controlv1.PolicyFilter) { f.OutboundRules[0].ProtoReflect().SetUnknown([]byte{0x78, 1}) }, ErrMalformedMessage},
		{"range unknown", func(f *controlv1.PolicyFilter) {
			f.InboundRules[0].DestinationPorts[0].ProtoReflect().SetUnknown([]byte{0x78, 1})
		}, ErrMalformedMessage},
		{"duplicate field", func(f *controlv1.PolicyFilter) { f.InboundRules[0].ProtoReflect().SetUnknown([]byte{0x10, 1}) }, ErrMalformedMessage},
		{"overflowing port", func(f *controlv1.PolicyFilter) {
			p := f.InboundRules[0].DestinationPorts[0]
			p.FromPort = 0
			p.ProtoReflect().SetUnknown(protowire.AppendVarint([]byte{8}, 1<<32+1))
		}, ErrMalformedMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, env := range []*controlv1.NetmapEnvelope{policySnapshot(), policyDelta()} {
				if s := env.GetSnapshot(); s != nil {
					tc.edit(s.PolicyFilter)
				} else {
					tc.edit(env.GetDelta().PolicyFilterUpdate)
				}
				raw := mustMarshal(t, wrappedPolicy(env))
				if err := prescanMessageForVersion(raw, kindControllerMessage, false, 2); !errors.Is(err, tc.want) {
					t.Fatalf("prescan: %v, want %v", err, tc.want)
				}
				if _, err := DecodeControllerMessageForVersion(raw, 2); !errors.Is(err, tc.want) {
					t.Fatalf("decode: %v, want %v", err, tc.want)
				}
			}
		})
	}
	snap := policySnapshot()
	snap.GetSnapshot().PolicyFilter.ProtoReflect().SetUnknown(protowire.AppendBytes([]byte{0x7a}, make([]byte, MaxControlMessageBytes)))
	if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, snap), 2); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized snapshot: %v", err)
	}
}
