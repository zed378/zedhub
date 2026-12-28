package controlproto

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/zed378/zedhub/internal/subnet"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func routeRule(peer, dest string, ports ...*controlv1.PortRange) *controlv1.RouteRule {
	r := &controlv1.RouteRule{PeerNodeId: peer, DestinationPrefix: dest, Protocol: controlv1.RuleProtocol_RULE_PROTOCOL_ECHO, DestinationPorts: ports}
	if len(ports) != 0 {
		r.Protocol = controlv1.RuleProtocol_RULE_PROTOCOL_TCP
	}
	return r
}

// routedSnapshot is a client that may use two routes of its only peer.
func routedSnapshot(minor uint32) *controlv1.NetmapEnvelope {
	env := policySnapshot()
	env.ProtocolMinor = minor
	s := env.GetSnapshot()
	peer := s.Peers[0]
	peer.Routes = []string{"192.0.2.0/24", "2001:db8::/64"}
	s.PolicyFilter.InboundRouteRules = []*controlv1.RouteRule{routeRule(peer.NodeId, "198.51.100.0/24")}
	s.PolicyFilter.OutboundRouteRules = []*controlv1.RouteRule{
		routeRule(peer.NodeId, "192.0.2.0/24", policyRange(22, 22)),
		routeRule(peer.NodeId, "192.0.2.7/32"),
		routeRule(peer.NodeId, "2001:db8::/64", policyRange(443, 443)),
	}
	return env
}

// AB-10: an older stream never carries a route, in memory or on the wire.
func TestAB10_RoutesNeedProtocol15(t *testing.T) {
	for minor := range uint32(SubnetRoutesMinor + 1) {
		env := routedSnapshot(minor)
		raw, err := proto.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		_, decodeErr := DecodeNetmapEnvelopeForVersion(raw, minor)
		validErr := ValidateNetmapEnvelopeForVersion(env, minor)
		if ok := minor >= SubnetRoutesMinor; (validErr == nil) != ok || (decodeErr == nil) != ok {
			t.Errorf("snapshot on 1.%d: validate %v, decode %v", minor, validErr, decodeErr)
		}
		req := &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{
			SetAdvertisedRoutes: &controlv1.SetAdvertisedRoutesRequest{Prefixes: []string{"192.0.2.0/24"}}}}
		resp := &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetAdvertisedRoutesResponse{
			SetAdvertisedRoutesResponse: &controlv1.SetAdvertisedRoutesResponse{AcceptedCount: 1}}}
		rawReq, _ := proto.Marshal(req)
		rawResp, _ := proto.Marshal(resp)
		_, errReq := DecodeAgentMessageForVersion(rawReq, minor)
		_, errResp := DecodeControllerMessageForVersion(rawResp, minor)
		if ok := minor >= SubnetRoutesMinor; (errReq == nil) != ok || (errResp == nil) != ok {
			t.Errorf("messages on 1.%d: %v, %v", minor, errReq, errResp)
		}
	}
	// The codec knows only the version that the envelope declares.
	raw, err := proto.Marshal(routedSnapshot(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := decodeFrame(raw, &controlv1.NetmapEnvelope{}, kindNetmapEnvelope, func() error { return nil }); err != nil {
		t.Fatalf("widest prescan: %v", err)
	}
	if ValidateNetmapEnvelopeForVersion(routedSnapshot(4), 4) == nil {
		t.Fatal("accepted routes in a 1.4 envelope")
	}
}

func TestAB18_RouteFieldValidation(t *testing.T) {
	const stranger = "99999999-9999-4999-8999-999999999999"
	for name, change := range map[string]func(*controlv1.NetmapSnapshot){
		"default route":        func(s *controlv1.NetmapSnapshot) { s.Peers[0].Routes[0] = "0.0.0.0/0" },
		"not canonical":        func(s *controlv1.NetmapSnapshot) { s.Peers[0].Routes[0] = "192.0.2.1/24" },
		"overlay address":      func(s *controlv1.NetmapSnapshot) { s.Peers[0].Routes[0] = s.Peers[0].AllowedIps[0] },
		"not sorted":           func(s *controlv1.NetmapSnapshot) { slices.Reverse(s.Peers[0].Routes) },
		"route without a rule": func(s *controlv1.NetmapSnapshot) { s.Peers[0].Routes[0] = "192.0.2.0/25" },
		"unused route": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRouteRules = s.PolicyFilter.OutboundRouteRules[:2]
		},
		"wider rule": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRouteRules[0].DestinationPrefix = "192.0.0.0/16"
		},
		"foreign peer":     func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundRouteRules[0].PeerNodeId = stranger },
		"self as peer":     func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundRouteRules[0].PeerNodeId = s.Self.NodeId },
		"rules not sorted": func(s *controlv1.NetmapSnapshot) { slices.Reverse(s.PolicyFilter.OutboundRouteRules) },
		"ports missing": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.OutboundRouteRules[0].DestinationPorts = nil
		},
		"ports on ping": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter.InboundRouteRules[0].DestinationPorts = []*controlv1.PortRange{policyRange(1, 1)}
		},
		"unknown protocol": func(s *controlv1.NetmapSnapshot) { s.PolicyFilter.InboundRouteRules[0].Protocol = 9 },
		"no filter": func(s *controlv1.NetmapSnapshot) {
			s.PolicyFilter = nil
			s.Peers[0].MayInitiateEcho = false
		},
	} {
		env := routedSnapshot(5)
		change(env.GetSnapshot())
		if err := ValidateNetmapEnvelopeForVersion(env, 5); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A peer that is visible only because of a route.
	env := routedSnapshot(5)
	s := env.GetSnapshot()
	s.PolicyFilter.InboundRules, s.PolicyFilter.OutboundRules = nil, nil
	s.Peers[0].MayInitiateEcho = false
	if err := ValidateNetmapEnvelopeForVersion(env, 5); err != nil {
		t.Errorf("peer with route rules only: %v", err)
	}
}

func TestRoutesOfTwoPeersMustNotOverlap(t *testing.T) {
	peers := []*controlv1.PeerView{
		{NodeId: "11111111-1111-4111-8111-111111111111", Routes: []string{"10.0.0.0/8"}},
		{NodeId: "22222222-2222-4222-8222-222222222222", Routes: []string{"10.1.0.0/16"}},
	}
	if err := ValidateRouteFields(peers, nil, false, 5); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("overlap in a delta: %v", err)
	}
	peers[1].Routes[0] = "172.16.0.0/12"
	if err := ValidateRouteFields(peers, nil, false, 5); err != nil {
		t.Fatalf("separate routes: %v", err)
	}
}

func TestAB04_AdvertisedRoutesBounds(t *testing.T) {
	list := func(n int) *controlv1.SetAdvertisedRoutesRequest {
		req := &controlv1.SetAdvertisedRoutesRequest{}
		for i := range n {
			req.Prefixes = append(req.Prefixes, fmt.Sprintf("2001:db8:0:%x::/64", 0x1000+i))
		}
		return req
	}
	for n, want := range map[int]error{0: nil, subnet.MaxPerNode: nil, subnet.MaxPerNode + 1: ErrCollectionLimit} {
		raw, err := proto.Marshal(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{SetAdvertisedRoutes: list(n)}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeAgentMessageForVersion(raw, 5); !errors.Is(err, want) {
			t.Errorf("%d prefixes: %v, want %v", n, err, want)
		}
	}
	filter := &controlv1.PolicyFilter{}
	for i := range MaxPolicyRulesPerDirection + 1 {
		filter.InboundRouteRules = append(filter.InboundRouteRules, routeRule("11111111-1111-4111-8111-111111111111", fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)))
	}
	if err := ValidateRouteFields(nil, filter, false, 5); !errors.Is(err, ErrCollectionLimit) {
		t.Errorf("too many rules: %v", err)
	}
	filter.InboundRouteRules = filter.InboundRouteRules[1:]
	if err := ValidateRouteFields(nil, filter, false, 5); err != nil {
		t.Errorf("most rules: %v", err)
	}
	if err := ValidateSetAdvertisedRoutesResponse(&controlv1.SetAdvertisedRoutesResponse{AcceptedCount: subnet.MaxPerNode + 1}); err == nil {
		t.Error("accepted a count over the limit")
	}
}

func FuzzDecodeAdvertisedRoutes(f *testing.F) {
	for _, list := range [][]string{nil, {"192.0.2.0/24"}, {"10.0.0.0/8", "2001:db8::/32"}, {"0.0.0.0/0"}} {
		raw, err := proto.Marshal(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetAdvertisedRoutes{SetAdvertisedRoutes: &controlv1.SetAdvertisedRoutesRequest{Prefixes: list}}})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		msg, err := DecodeAgentMessageForVersion(raw, SubnetRoutesMinor)
		if err != nil || msg.GetSetAdvertisedRoutes() == nil {
			return
		}
		if _, err := subnet.ParseList(msg.GetSetAdvertisedRoutes().Prefixes); err != nil {
			t.Fatalf("decoded an invalid list: %v", err)
		}
	})
}
