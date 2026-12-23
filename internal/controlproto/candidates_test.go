package controlproto

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const testRelayUUID = "77777777-7777-4777-8777-777777777777"

func pathPeer(relay string, endpoints, candidates []string) *controlv1.PeerView {
	return &controlv1.PeerView{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		Endpoints:           endpoints,
		HomeRelayId:         relay,
		Candidates:          candidates,
	}
}

func manyCandidates(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.0.0.%d:51820", i+1)
	}
	return out
}

func published(class controlv1.CandidateClass, addrs ...string) *controlv1.PublishCandidatesRequest {
	req := &controlv1.PublishCandidatesRequest{}
	for _, a := range addrs {
		req.Candidates = append(req.Candidates, &controlv1.PublishedCandidate{Class: class, AddrPort: a})
	}
	return req
}

func agentPublish(req *controlv1.PublishCandidatesRequest) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_PublishCandidates{PublishCandidates: req}}
}

func agentHomeRelay(id string) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetHomeRelay{SetHomeRelay: &controlv1.SetHomeRelayRequest{RelayId: id}}}
}

func TestPathMessages_Protocol10RefusedAnd11Accepted(t *testing.T) {
	const local = controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL
	for name, msg := range map[string]*controlv1.AgentMessage{
		"home relay":       agentHomeRelay(testRelayUUID),
		"home relay clear": agentHomeRelay(""),
		"candidates":       agentPublish(published(local, manyCandidates(MaxCandidatesPerPeer)...)),
		"no candidates":    agentPublish(&controlv1.PublishCandidatesRequest{}),
	} {
		raw := mustMarshal(t, msg)
		if _, err := DecodeAgentMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("%s: 1.0 decode err = %v", name, err)
		}
		if err := ValidateAgentMessageForVersion(msg, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("%s: 1.0 validate err = %v", name, err)
		}
		if _, err := DecodeAgentMessageForVersion(raw, 1); err != nil {
			t.Errorf("%s: 1.1 decode err = %v", name, err)
		}
	}
	for name, msg := range map[string]*controlv1.ControllerMessage{
		"home relay": {Payload: &controlv1.ControllerMessage_SetHomeRelayResponse{SetHomeRelayResponse: &controlv1.SetHomeRelayResponse{Accepted: true}}},
		"candidates": {Payload: &controlv1.ControllerMessage_PublishCandidatesResponse{PublishCandidatesResponse: &controlv1.PublishCandidatesResponse{AcceptedCount: 8}}},
	} {
		raw := mustMarshal(t, msg)
		if _, err := DecodeControllerMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("%s response: 1.0 decode err = %v", name, err)
		}
		if err := ValidateControllerMessageForVersion(msg, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("%s response: 1.0 validate err = %v", name, err)
		}
		if _, err := DecodeControllerMessageForVersion(raw, 1); err != nil {
			t.Errorf("%s response: 1.1 decode err = %v", name, err)
		}
	}
	for name, peer := range map[string]*controlv1.PeerView{
		"home relay": pathPeer(testRelayUUID, nil, nil),
		"candidates": pathPeer("", nil, manyCandidates(MaxCandidatesPerPeer)),
	} {
		if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, testEnvelopeWithPeerDisco(0, []*controlv1.PeerView{peer})), 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("peer %s: 1.0 decode err = %v", name, err)
		}
		if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(0, []*controlv1.PeerView{peer}), 0); !errors.Is(err, ErrMalformedMessage) {
			t.Errorf("peer %s: 1.0 validate err = %v", name, err)
		}
		if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{peer})), 1); err != nil {
			t.Errorf("peer %s: 1.1 decode err = %v", name, err)
		}
	}
}

func TestAB04_PathFields_PeerViewBounds(t *testing.T) {
	endpoint := []string{"198.18.0.9:51820"}
	ok := map[string]*controlv1.PeerView{
		"7 and an endpoint": pathPeer(testRelayUUID, endpoint, manyCandidates(7)),
		// The agent checks ranges itself; one such entry must not cost the netmap.
		"forbidden range": pathPeer("", nil, []string{"127.0.0.1:1"}),
	}
	for name, p := range ok {
		if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p}), 1); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]*controlv1.PeerView{
		"9 candidates":      pathPeer("", nil, manyCandidates(9)),
		"8 and an endpoint": pathPeer("", endpoint, manyCandidates(8)),
		"relay not a UUID":  pathPeer("relay-1", nil, nil),
		"hostname":          pathPeer("", nil, []string{"example.test:1"}),
		"port 0":            pathPeer("", nil, []string{"10.0.0.1:0"}),
		"not canonical":     pathPeer("", nil, []string{"[2606:4700:0::1]:1"}),
		"not sorted":        pathPeer("", nil, []string{"10.0.0.2:1", "10.0.0.1:1"}),
		"duplicate":         pathPeer("", nil, []string{"10.0.0.1:1", "10.0.0.1:1"}),
		"too long":          pathPeer("", nil, []string{strings.Repeat("1", MaxEndpointStringBytes+1)}),
	}
	for name, p := range bad {
		env := testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p})
		if err := ValidateNetmapEnvelopeForVersion(env, 1); err == nil {
			t.Errorf("%s: validator accepted it", name)
		}
		if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, env), 1); err == nil {
			t.Errorf("%s: decoder accepted it", name)
		}
	}
}

func TestAB04_Candidates_WireBounds(t *testing.T) {
	const (
		local     = controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL
		reflexive = controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE
	)
	for name, msg := range map[string]*controlv1.AgentMessage{
		"9 candidates":   agentPublish(published(local, manyCandidates(9)...)),
		"class 0":        agentPublish(published(0, "10.0.0.1:1")),
		"class 3":        agentPublish(published(3, "10.0.0.1:1")),
		"hostname":       agentPublish(published(local, "example.test:1")),
		"empty address":  agentPublish(published(local, "")),
		"IPv4-mapped":    agentPublish(published(local, "[::ffff:10.0.0.1]:1")),
		"zone":           agentPublish(published(local, "[fe80::1%eth0]:1")),
		"65 bytes":       agentPublish(published(local, strings.Repeat("1", 65))),
		"same address":   agentPublish(&controlv1.PublishCandidatesRequest{Candidates: append(published(local, "10.0.0.1:1").Candidates, published(reflexive, "10.0.0.1:1").Candidates...)}),
		"relay not UUID": agentHomeRelay("relay-1"),
		"relay too long": agentHomeRelay(testRelayUUID + "0"),
	} {
		if err := ValidateAgentMessageForVersion(msg, 1); err == nil {
			t.Errorf("%s: validator accepted it", name)
		}
		if _, err := DecodeAgentMessageForVersion(mustMarshal(t, msg), 1); err == nil {
			t.Errorf("%s: decoder accepted it", name)
		}
	}
	for name, msg := range map[string]*controlv1.AgentMessage{
		"nil relay request":     {Payload: &controlv1.AgentMessage_SetHomeRelay{}},
		"nil candidate request": {Payload: &controlv1.AgentMessage_PublishCandidates{}},
		"nil candidate":         agentPublish(&controlv1.PublishCandidatesRequest{Candidates: []*controlv1.PublishedCandidate{nil}}),
	} {
		if err := ValidateAgentMessageForVersion(msg, 1); err == nil {
			t.Errorf("%s: validator accepted it", name)
		}
	}
	over := &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_PublishCandidatesResponse{PublishCandidatesResponse: &controlv1.PublishCandidatesResponse{AcceptedCount: 9}}}
	if _, err := DecodeControllerMessageForVersion(mustMarshal(t, over), 1); err == nil {
		t.Error("accepted_count 9 accepted")
	}

	// The prescan stops an oversized list before protobuf allocates it.
	var list []byte
	for range MaxCandidatesPerPeer + 1 {
		list = protowire.AppendTag(list, 1, protowire.BytesType)
		list = protowire.AppendBytes(list, nil)
	}
	raw := protowire.AppendTag(nil, 10, protowire.BytesType)
	raw = protowire.AppendBytes(raw, list)
	if _, err := DecodeAgentMessageForVersion(raw, 1); !errors.Is(err, ErrCollectionLimit) {
		t.Errorf("oversized list err = %v, want ErrCollectionLimit", err)
	}
}

func FuzzDecodePathMessages(f *testing.F) {
	f.Add(mustMarshal(f, agentHomeRelay(testRelayUUID)))
	f.Add(mustMarshal(f, agentPublish(published(controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE, "198.18.0.1:1", "[2606:4700::1]:2"))))
	f.Add(mustMarshal(f, testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{pathPeer(testRelayUUID, nil, manyCandidates(8))})))
	f.Add([]byte{0x52, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if msg, err := DecodeAgentMessageForVersion(data, 0); err == nil && (msg.GetSetHomeRelay() != nil || msg.GetPublishCandidates() != nil) {
			t.Fatal("1.0 decoded a 1.1 message")
		}
		if msg, err := DecodeAgentMessageForVersion(data, 1); err == nil {
			if len(msg.GetPublishCandidates().GetCandidates()) > MaxCandidatesPerPeer {
				t.Fatal("candidate limit bypassed")
			}
			back, err := DecodeAgentMessageForVersion(mustMarshal(t, msg), 1)
			if err != nil || !proto.Equal(msg, back) {
				t.Fatal("message changed on round trip")
			}
		}
		if env, err := DecodeNetmapEnvelopeForVersion(data, 1); err == nil {
			for _, p := range env.GetSnapshot().GetPeers() {
				if len(p.GetCandidates()) > 0 && len(p.GetCandidates())+len(p.GetEndpoints()) > MaxCandidatesPerPeer {
					t.Fatal("peer candidate limit bypassed")
				}
			}
		}
	})
}
