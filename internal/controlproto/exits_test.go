package controlproto

import (
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func exitRule(peer string, ports ...*controlv1.PortRange) *controlv1.PolicyRule {
	r := &controlv1.PolicyRule{PeerNodeId: peer, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4,
		Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO, DestinationPorts: ports}
	if len(ports) != 0 {
		r.Protocol = controlv1.RuleProtocol_RULE_PROTOCOL_TCP
	}
	return r
}

// exitSnapshot is a node that may use its only peer as an exit, and serves it.
func exitSnapshot(minor uint32) *controlv1.NetmapEnvelope {
	env := policySnapshot()
	env.ProtocolMinor = minor
	s := env.GetSnapshot()
	id := s.Peers[0].NodeId
	s.PolicyFilter.InboundExitRules = []*controlv1.PolicyRule{exitRule(id)}
	s.PolicyFilter.OutboundExitRules = []*controlv1.PolicyRule{exitRule(id), exitRule(id, policyRange(443, 443))}
	return env
}

// AB-10: an older stream never carries an exit, in memory or on the wire.
func TestAB10_ExitsNeedProtocol16(t *testing.T) {
	for minor := range uint32(ExitNodesMinor + 1) {
		ok := minor >= ExitNodesMinor
		env := exitSnapshot(minor)
		raw, err := proto.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		_, decodeErr := DecodeNetmapEnvelopeForVersion(raw, minor)
		if validErr := ValidateNetmapEnvelopeForVersion(env, minor); (validErr == nil) != ok || (decodeErr == nil) != ok {
			t.Errorf("snapshot on 1.%d: validate %v, decode %v", minor, validErr, decodeErr)
		}
		rawReq, _ := proto.Marshal(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetExitOffer{
			SetExitOffer: &controlv1.SetExitOfferRequest{Ipv4: true, Ipv6: true}}})
		rawResp, _ := proto.Marshal(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetExitOfferResponse{
			SetExitOfferResponse: &controlv1.SetExitOfferResponse{Accepted: true}}})
		_, errReq := DecodeAgentMessageForVersion(rawReq, minor)
		_, errResp := DecodeControllerMessageForVersion(rawResp, minor)
		if (errReq == nil) != ok || (errResp == nil) != ok {
			t.Errorf("messages on 1.%d: %v, %v", minor, errReq, errResp)
		}
	}
}

func TestAB19_ExitRuleValidation(t *testing.T) {
	for name, change := range map[string]func(*controlv1.NetmapSnapshot){
		"foreign peer": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.InboundExitRules[0].PeerNodeId = "99999999-9999-4999-8999-999999999999"
		},
		"self as exit":     func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.OutboundExitRules[0].PeerNodeId = s.Self.NodeId },
		"rules not sorted": func(s *controlv1.NetmapSnapshot) { slices.Reverse(s.PolicyFilter.OutboundExitRules) },
		"no family":        func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundExitRules[0].Family = 0 },
		"no protocol":      func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundExitRules[0].Protocol = 0 },
		"ports missing":    func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.OutboundExitRules[1].DestinationPorts = nil },
		"default as subnet route": func(s *controlv1.NetmapSnapshot) {
			s.Peers[0].Routes = []string{"0.0.0.0/0"}
		},
	} {
		env := exitSnapshot(6)
		change(env.GetSnapshot())
		if err := ValidateNetmapEnvelopeForVersion(env, 6); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A peer that is visible only because it is an exit.
	env := exitSnapshot(6)
	s := env.GetSnapshot()
	s.PolicyFilter.InboundRules, s.PolicyFilter.OutboundRules = nil, nil
	s.Peers[0].MayInitiateEcho = false
	if err := ValidateNetmapEnvelopeForVersion(env, 6); err != nil {
		t.Errorf("peer with exit rules only: %v", err)
	}
	many := &controlv1.PolicyFilter{InboundExitRules: make([]*controlv1.PolicyRule, MaxPolicyRulesPerDirection+1)}
	if err := ValidatePolicyFilter(many, nil, s.Self.NodeId); !errors.Is(err, ErrCollectionLimit) {
		t.Errorf("too many rules: %v", err)
	}
}

// AB-04: whatever decodes holds only the two flags.
func FuzzDecodeExitOffer(f *testing.F) {
	for _, req := range []*controlv1.SetExitOfferRequest{{}, {Ipv4: true}, {Ipv4: true, Ipv6: true}} {
		raw, err := proto.Marshal(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetExitOffer{SetExitOffer: req}})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, err := DecodeAgentMessageForVersion(raw, ExitNodesMinor)
		if err != nil || msg.GetSetExitOffer() == nil {
			return
		}
		if len(raw) > 16 || len(msg.GetSetExitOffer().ProtoReflect().GetUnknown()) != 0 {
			t.Fatalf("decoded an offer with other content: %x", raw)
		}
	})
}
