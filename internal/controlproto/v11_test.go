package controlproto

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	testRelayUUID1 = "55555555-5555-4555-8555-555555555555"
	testRelayUUID2 = "66666666-6666-4666-8666-666666666666"
	testPeerUUID2  = "77777777-7777-4777-8777-777777777777"
)

func syntheticPeerUUID(i int) string {
	return fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012x", i+1)
}

func syntheticRelayUUID(i int) string {
	return fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%012x", i+1)
}

func validRelayEntry(id string) *controlv1.RelayEntry {
	return &controlv1.RelayEntry{
		RelayId:       id,
		Hostname:      "relay-1.zhlab.test",
		TlsServerName: "relay-1.zhlab.test",
		TcpPort:       443,
		UdpRelayPort:  0,
		UdpStunPort:   3478,
		Addresses:     []string{"198.51.100.10", "2001:db8::10"},
	}
}

func validRelayMap() *controlv1.RelayMap {
	return &controlv1.RelayMap{
		Revision: 1,
		Relays:   []*controlv1.RelayEntry{validRelayEntry(testRelayUUID1)},
	}
}

func validStrictSnapshot(minor uint32, rm *controlv1.RelayMap) *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     minor,
		NetworkId:         testNetworkUUID,
		RecipientNodeId:   testNodeUUID,
		HistoryEpoch:      1,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    1,
		LeaseIssuedUnixS:  1770000000,
		LeaseExpiresUnixS: 1770086400,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              testNodeUUID,
					NetworkId:           testNetworkUUID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
					Addresses:           []string{"100.64.0.1/32", "fd12:3456:1::1/128"},
					NodeKeyExpiresUnixS: 1770090000,
				},
				Peers: []*controlv1.PeerView{
					{
						NodeId:              testPeerUUID,
						NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
						AllowedIps:          []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
						Endpoints:           []string{"198.51.100.2:51820"},
						LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodeKeyExpiresUnixS: 1770090000,
						MayInitiateEcho:     true,
					},
				},
				InboundGrants: []*controlv1.InboundEchoGrant{
					{
						GrantId:      testGrantUUID,
						SourceNodeId: testPeerUUID,
						SourceIps:    []string{"100.64.0.2/32", "fd12:3456:1::2/128"},
					},
				},
				RelayMap: rm,
			},
		},
	}
}

func validDelta(minor uint32, rm *controlv1.RelayMap) *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   minor,
		NetworkId:       testNetworkUUID,
		RecipientNodeId: testNodeUUID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  2,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				RelayMapUpdate: rm,
			},
		},
	}
}

func validTokenRequest() *controlv1.RelayTokenRequest {
	return &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     testRelayUUID1,
		DestNodeIds: []string{testPeerUUID, testPeerUUID2},
	}
}

func validTokenResponse() *controlv1.RelayTokenResponse {
	return &controlv1.RelayTokenResponse{
		RequestId: 1,
		RelayId:   testRelayUUID1,
		Results: []*controlv1.RelayTokenResult{
			{DestNodeId: testPeerUUID, Token: bytes.Repeat([]byte{0xab}, 40)},
			{DestNodeId: testPeerUUID2, Token: nil},
		},
	}
}

func TestVersionNegotiationForVersionADR167(t *testing.T) {
	tests := []struct {
		name      string
		maxMinor  uint32
		req       *controlv1.VersionHelloRequest
		wantMinor uint32
		wantErr   error
	}{
		{"p1_agent_p1_ctrl", 0, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, 0, nil},
		{"p1_agent_p2_ctrl", 1, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, 0, nil},
		{"p2_agent_p1_ctrl", 0, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 1}, 0, nil},
		{"p2_agent_p2_ctrl", 1, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 1}, 1, nil},
		{"future_agent_p2_ctrl", 1, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 5}, 1, nil},
		{"minor_1_only_p2_ctrl", 1, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 1, MaximumMinor: 1}, 1, nil},
		{"minor_1_only_p1_ctrl", 0, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 1, MaximumMinor: 1}, 0, ErrUnsupportedVersion},
		{"minor_2_only_p2_ctrl", 1, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 2, MaximumMinor: 2}, 0, ErrUnsupportedVersion},
		{"ctrl_minor_2", 2, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 2}, 2, nil},
		{"ctrl_minor_6_refused", 6, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 3}, 0, ErrUnsupportedVersion},
		{"ctrl_minor_max_refused", math.MaxUint32, &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 1}, 0, ErrUnsupportedVersion},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NegotiateVersionForVersion(tc.req, tc.maxMinor)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got.Major != 1 || got.Minor != tc.wantMinor {
				t.Fatalf("got %+v, want 1.%d", got, tc.wantMinor)
			}
		})
	}

	offer := &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 1}
	resp1 := &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 1}
	ver, err := ValidateVersionHelloResponseForVersion(offer, resp1, 1)
	if err != nil || ver.Major != 1 || ver.Minor != 1 {
		t.Fatalf("ValidateVersionHelloResponseForVersion(1.1) = (%+v, %v), want 1.1", ver, err)
	}
	if _, err := ValidateVersionHelloResponseForVersion(offer, resp1, 0); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("ValidateVersionHelloResponseForVersion(1.1 on maxMinor=0) err = %v, want ErrUnsupportedVersion", err)
	}
	if _, err := ValidateVersionHelloResponseForVersion(offer, &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 2}, 1); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("selected 1.2 accepted")
	}
}

func TestInvalidMinorRejectedByAllVersionedEntryPoints(t *testing.T) {
	badMinors := []uint32{6, math.MaxUint32}
	for _, m := range badMinors {
		if _, err := DecodeAgentMessageForVersion([]byte{0x0a, 0x00}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("DecodeAgentMessageForVersion minor=%d err=%v", m, err)
		}
		if _, err := DecodeControllerMessageForVersion([]byte{0x0a, 0x00}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("DecodeControllerMessageForVersion minor=%d err=%v", m, err)
		}
		if _, err := DecodeNetmapEnvelopeForVersion([]byte{0x08, 0x01}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("DecodeNetmapEnvelopeForVersion minor=%d err=%v", m, err)
		}
		if _, err := DecodeSubscribeNetmapRequestForVersion([]byte{0x08, 0x01}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("DecodeSubscribeNetmapRequestForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateAgentMessageForVersion(&controlv1.AgentMessage{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateAgentMessageForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateControllerMessageForVersion(&controlv1.ControllerMessage{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateControllerMessageForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateNetmapEnvelopeForVersion(validStrictSnapshot(0, nil), m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateNetmapEnvelopeForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateStrictP1NetmapEnvelopeForVersion(validStrictSnapshot(0, nil), m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateStrictP1NetmapEnvelopeForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateStrictP1SnapshotForVersion(validStrictSnapshot(0, nil).GetSnapshot(), testNetworkUUID, testNodeUUID, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateStrictP1SnapshotForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateSubscribeNetmapRequestForVersion(&controlv1.SubscribeNetmapRequest{ProtocolMajor: 1}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateSubscribeNetmapRequestForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateMachineChallengeForVersion(&controlv1.MachineChallenge{SelectedMajor: 1}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateMachineChallengeForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateProveMachineChallengeRequestForVersion(&controlv1.ProveMachineChallengeRequest{SelectedMajor: 1}, 0, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateProveMachineChallengeRequestForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateEnrollRequestForVersion(&controlv1.EnrollRequest{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateEnrollRequestForVersion minor=%d err=%v", m, err)
		}
		if _, err := BuildChallengeTranscriptForVersion(ChallengeTranscriptParams{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("BuildChallengeTranscriptForVersion minor=%d err=%v", m, err)
		}
		if _, err := ParseChallengeTranscriptForVersion(nil, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ParseChallengeTranscriptForVersion minor=%d err=%v", m, err)
		}
		if err := ValidateVersionHelloRequestForVersion(&controlv1.VersionHelloRequest{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateVersionHelloRequestForVersion minor=%d err=%v", m, err)
		}
		if _, err := ValidateVersionHelloResponseForVersion(&controlv1.VersionHelloRequest{}, &controlv1.VersionHelloResponse{}, m); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("ValidateVersionHelloResponseForVersion minor=%d err=%v", m, err)
		}
	}
}

// ADR-167: a 1.0 stream must refuse every Phase 2 field even though the
// generated protobuf code knows all four field numbers and message types.
func TestProtocol10RefusesEveryPhase2Field(t *testing.T) {
	t.Run("NetmapSnapshot.relay_map", func(t *testing.T) {
		env := validStrictSnapshot(0, validRelayMap())
		raw := mustMarshal(t, env)
		if _, err := DecodeNetmapEnvelope(raw); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeNetmapEnvelope(1.0 snapshot relay_map) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeNetmapEnvelopeForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeNetmapEnvelopeForVersion(0, snapshot relay_map) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateNetmapEnvelope(env); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateNetmapEnvelope(1.0 snapshot relay_map) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateStrictP1NetmapEnvelope(env); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateStrictP1NetmapEnvelope(1.0 snapshot relay_map) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateStrictP1Snapshot(env.GetSnapshot(), testNetworkUUID, testNodeUUID); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateStrictP1Snapshot(relay_map) err = %v, want ErrMalformedMessage", err)
		}
		// Empty relay_map (field 4 length 0) also refused on 1.0.
		emptyEnv := validStrictSnapshot(0, &controlv1.RelayMap{})
		if _, err := DecodeNetmapEnvelope(mustMarshal(t, emptyEnv)); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("empty relay_map accepted on 1.0: %v", err)
		}
		// Explicit wire tag 4 length 0 inside snapshot.
		var rawSnap []byte
		rawSnap = protowire.AppendTag(rawSnap, 4, protowire.BytesType)
		rawSnap = protowire.AppendBytes(rawSnap, nil)
		var rawEnv []byte
		rawEnv = protowire.AppendTag(rawEnv, 10, protowire.BytesType)
		rawEnv = protowire.AppendBytes(rawEnv, rawSnap)
		if _, err := DecodeNetmapEnvelope(rawEnv); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("wire empty relay_map accepted on 1.0: %v", err)
		}
	})

	t.Run("NetmapDelta.relay_map_update", func(t *testing.T) {
		env := validDelta(0, validRelayMap())
		raw := mustMarshal(t, env)
		if _, err := DecodeNetmapEnvelope(raw); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeNetmapEnvelope(1.0 delta relay_map_update) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeNetmapEnvelopeForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeNetmapEnvelopeForVersion(0, delta relay_map_update) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateNetmapEnvelope(env); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateNetmapEnvelope(1.0 delta relay_map_update) err = %v, want ErrMalformedMessage", err)
		}
		var rawDelta []byte
		rawDelta = protowire.AppendTag(rawDelta, 5, protowire.BytesType)
		rawDelta = protowire.AppendBytes(rawDelta, nil)
		var rawEnv []byte
		rawEnv = protowire.AppendTag(rawEnv, 11, protowire.BytesType)
		rawEnv = protowire.AppendBytes(rawEnv, rawDelta)
		if _, err := DecodeNetmapEnvelope(rawEnv); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("wire empty relay_map_update accepted on 1.0: %v", err)
		}
	})

	t.Run("AgentMessage.relay_token_request", func(t *testing.T) {
		msg := &controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: validTokenRequest()},
		}
		raw := mustMarshal(t, msg)
		if _, err := DecodeAgentMessage(raw); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeAgentMessage(relay_token_request) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeAgentMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeAgentMessageForVersion(0, relay_token_request) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateAgentMessage(msg); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateAgentMessage(relay_token_request) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeAgentMessage([]byte{0x32, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("empty wire relay_token_request accepted on 1.0")
		}
		typedNil := &controlv1.AgentMessage{Payload: (*controlv1.AgentMessage_RelayTokenRequest)(nil)}
		if err := ValidateAgentMessage(typedNil); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("typed nil relay_token_request accepted on 1.0: %v", err)
		}
	})

	t.Run("ControllerMessage.relay_token_response", func(t *testing.T) {
		msg := &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: validTokenResponse()},
		}
		raw := mustMarshal(t, msg)
		if _, err := DecodeControllerMessage(raw); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeControllerMessage(relay_token_response) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeControllerMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("DecodeControllerMessageForVersion(0, relay_token_response) err = %v, want ErrMalformedMessage", err)
		}
		if err := ValidateControllerMessage(msg); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("ValidateControllerMessage(relay_token_response) err = %v, want ErrMalformedMessage", err)
		}
		if _, err := DecodeControllerMessage([]byte{0x3a, 0x00}); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("empty wire relay_token_response accepted on 1.0")
		}
		typedNil := &controlv1.ControllerMessage{Payload: (*controlv1.ControllerMessage_RelayTokenResponse)(nil)}
		if err := ValidateControllerMessage(typedNil); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("typed nil relay_token_response accepted on 1.0: %v", err)
		}
	})

	t.Run("VersionMismatchOnEnvelope", func(t *testing.T) {
		if err := ValidateNetmapEnvelopeForVersion(validStrictSnapshot(1, nil), 0); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("minor=1 envelope accepted on 1.0 stream: %v", err)
		}
		if err := ValidateNetmapEnvelopeForVersion(validStrictSnapshot(0, nil), 1); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("minor=0 envelope accepted on 1.1 stream: %v", err)
		}
	})
}

func TestProtocol11AcceptsPhase2AndRefusesOtherUnknownFields(t *testing.T) {
	// Snapshot with RelayMap round-trips on 1.1.
	snapEnv := validStrictSnapshot(1, validRelayMap())
	snapRaw := mustMarshal(t, snapEnv)
	decodedSnap, err := DecodeNetmapEnvelopeForVersion(snapRaw, 1)
	if err != nil {
		t.Fatalf("DecodeNetmapEnvelopeForVersion(1, snapshot with relay_map): %v", err)
	}
	if err := ValidateStrictP1NetmapEnvelopeForVersion(decodedSnap, 1); err != nil {
		t.Fatalf("ValidateStrictP1NetmapEnvelopeForVersion(1): %v", err)
	}
	if !proto.Equal(decodedSnap, snapEnv) {
		t.Fatal("snapshot with relay_map did not round-trip identically")
	}

	// Delta with RelayMapUpdate (including empty relays list at revision 2) round-trips on 1.1.
	for _, rm := range []*controlv1.RelayMap{validRelayMap(), {Revision: 2}, nil} {
		deltaEnv := validDelta(1, rm)
		decodedDelta, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, deltaEnv), 1)
		if err != nil {
			t.Fatalf("DecodeNetmapEnvelopeForVersion(1, delta): %v", err)
		}
		if !proto.Equal(decodedDelta, deltaEnv) {
			t.Fatal("delta did not round-trip identically")
		}
	}

	// AgentMessage with RelayTokenRequest round-trips on 1.1.
	reqMsg := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: validTokenRequest()},
	}
	decodedReq, err := DecodeAgentMessageForVersion(mustMarshal(t, reqMsg), 1)
	if err != nil {
		t.Fatalf("DecodeAgentMessageForVersion(1, relay_token_request): %v", err)
	}
	if !proto.Equal(decodedReq, reqMsg) {
		t.Fatal("relay_token_request did not round-trip identically")
	}

	// ControllerMessage with RelayTokenResponse round-trips on 1.1.
	respMsg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: validTokenResponse()},
	}
	decodedResp, err := DecodeControllerMessageForVersion(mustMarshal(t, respMsg), 1)
	if err != nil {
		t.Fatalf("DecodeControllerMessageForVersion(1, relay_token_response): %v", err)
	}
	if !proto.Equal(decodedResp, respMsg) {
		t.Fatal("relay_token_response did not round-trip identically")
	}

	// ControllerMessage wrapping a 1.1 snapshot with RelayMap round-trips on 1.1.
	wrappedSnap := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: snapEnv},
	}
	if _, err := DecodeControllerMessageForVersion(mustMarshal(t, wrappedSnap), 1); err != nil {
		t.Fatalf("wrapped 1.1 snapshot rejected: %v", err)
	}

	// Unknown fields stay refused on 1.1 everywhere.
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	if _, err := DecodeAgentMessageForVersion(append(mustMarshal(t, reqMsg), unknown...), 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on 1.1 AgentMessage accepted")
	}
	if _, err := DecodeControllerMessageForVersion(append(mustMarshal(t, respMsg), unknown...), 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on 1.1 ControllerMessage accepted")
	}
	if _, err := DecodeNetmapEnvelopeForVersion(append(snapRaw, unknown...), 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on 1.1 NetmapEnvelope accepted")
	}
	rmWithUnknown := validRelayMap()
	rmWithUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRelayMap(rmWithUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on RelayMap accepted")
	}
	entryWithUnknown := validRelayEntry(testRelayUUID1)
	entryWithUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRelayEntry(entryWithUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on RelayEntry accepted")
	}
	reqWithUnknown := validTokenRequest()
	reqWithUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRelayTokenRequest(reqWithUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on RelayTokenRequest accepted")
	}
	respWithUnknown := validTokenResponse()
	respWithUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRelayTokenResponse(respWithUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on RelayTokenResponse accepted")
	}
	resWithUnknown := validTokenResponse()
	resWithUnknown.Results[0].ProtoReflect().SetUnknown(unknown)
	if err := ValidateRelayTokenResponse(resWithUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on RelayTokenResult accepted")
	}
	// Combined oneof arm on 1.1 stays refused.
	if _, err := DecodeAgentMessageForVersion(append(mustMarshal(t, reqMsg), 0x0a, 0x00), 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("multiple oneof arms on 1.1 AgentMessage accepted")
	}
	if _, err := DecodeControllerMessageForVersion(append(mustMarshal(t, respMsg), 0x32, 0x00), 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("multiple oneof arms on 1.1 ControllerMessage accepted")
	}
}

func TestValidateRelayMapAndEntryRules(t *testing.T) {
	// Valid map cases.
	empty := &controlv1.RelayMap{Revision: 1}
	if err := ValidateRelayMap(empty); err != nil {
		t.Fatalf("empty relay map at rev 1 rejected: %v", err)
	}
	maxRelays := &controlv1.RelayMap{Revision: math.MaxUint64}
	for i := 0; i < MaxEnabledRelays; i++ {
		maxRelays.Relays = append(maxRelays.Relays, validRelayEntry(syntheticRelayUUID(i)))
	}
	if err := ValidateRelayMap(maxRelays); err != nil {
		t.Fatalf("16 valid relays rejected: %v", err)
	}

	// Map-level rejections.
	mapBad := []struct {
		name    string
		rm      *controlv1.RelayMap
		wantErr error
	}{
		{"nil", nil, ErrInvalidField},
		{"zero_revision", &controlv1.RelayMap{Revision: 0}, ErrInvalidField},
		{"nil_entry", &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{nil}}, ErrInvalidField},
		{"duplicate_relay_id", &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{validRelayEntry(testRelayUUID1), validRelayEntry(testRelayUUID1)}}, ErrInvalidField},
		{"descending_relay_id", &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{validRelayEntry(testRelayUUID2), validRelayEntry(testRelayUUID1)}}, ErrInvalidField},
	}
	for _, tc := range mapBad {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateRelayMap(tc.rm); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	over16 := proto.Clone(maxRelays).(*controlv1.RelayMap)
	over16.Relays = append(over16.Relays, validRelayEntry(syntheticRelayUUID(16)))
	if err := ValidateRelayMap(over16); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("17 relays ValidateRelayMap err = %v, want ErrCollectionLimit", err)
	}
	if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, validStrictSnapshot(1, over16)), 1); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("17 relays prescan err = %v, want ErrCollectionLimit", err)
	}

	// Entry valid host / address / port cases.
	label63 := strings.Repeat("a", 63)
	dns253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	if len(dns253) != 253 {
		t.Fatalf("test fixture len = %d, want 253", len(dns253))
	}
	goodHosts := []string{
		"relay-1.zhlab.test",
		"localhost",
		"Relay-01.Example.COM",
		dns253,
		"198.51.100.1",
		"127.0.0.1",
		"2001:db8::1",
		"::1",
	}
	for _, h := range goodHosts {
		e := validRelayEntry(testRelayUUID1)
		e.Hostname = h
		e.TlsServerName = h
		if err := ValidateRelayEntry(e); err != nil {
			t.Fatalf("valid host %q rejected: %v", h, err)
		}
	}

	// Entry invalid host cases (matching store.ValidateRelayHost semantics).
	badHosts := []string{
		"",
		dns253 + "a",
		strings.Repeat("a", 64) + ".test",
		"-relay.test",
		"relay-.test",
		".relay.test",
		"relay.test.",
		"relay..test",
		"relay_1.test",
		"https://relay.test",
		"relay.test:443",
		"relay.test/path",
		"relay.test?q=1",
		"relay test",
		"relay\ntest",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"::ffff:198.51.100.1",
		"fe80::1%eth0",
		"2001:0db8::1",
		"2001:DB8::1",
	}
	for _, h := range badHosts {
		e1 := validRelayEntry(testRelayUUID1)
		e1.Hostname = h
		if err := ValidateRelayEntry(e1); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("invalid hostname %q accepted (err=%v)", h, err)
		}
		e2 := validRelayEntry(testRelayUUID1)
		e2.TlsServerName = h
		if err := ValidateRelayEntry(e2); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("invalid tls_server_name %q accepted (err=%v)", h, err)
		}
	}

	// Entry UUID and port checks.
	badID := validRelayEntry("55555555-5555-4555-8555-55555555555A")
	if err := ValidateRelayEntry(badID); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("uppercase relay_id accepted")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*controlv1.RelayEntry)
	}{
		{"tcp_0", func(e *controlv1.RelayEntry) { e.TcpPort = 0 }},
		{"tcp_65536", func(e *controlv1.RelayEntry) { e.TcpPort = 65536 }},
		{"udp_relay_1", func(e *controlv1.RelayEntry) { e.UdpRelayPort = 1 }},
		{"udp_relay_443", func(e *controlv1.RelayEntry) { e.UdpRelayPort = 443 }},
		{"udp_stun_65536", func(e *controlv1.RelayEntry) { e.UdpStunPort = 65536 }},
	} {
		e := validRelayEntry(testRelayUUID1)
		tc.mutate(e)
		if err := ValidateRelayEntry(e); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("%s accepted (err=%v)", tc.name, err)
		}
	}
	for _, stunPort := range []uint32{0, 1, 3478, 65535} {
		e := validRelayEntry(testRelayUUID1)
		e.UdpStunPort = stunPort
		e.TcpPort = 1
		if stunPort == 65535 {
			e.TcpPort = 65535
		}
		if err := ValidateRelayEntry(e); err != nil {
			t.Fatalf("valid ports tcp=%d stun=%d rejected: %v", e.TcpPort, stunPort, err)
		}
	}

	// Entry address checks.
	for _, addrs := range [][]string{
		nil,
		{"198.51.100.1"},
		{"2001:db8::1"},
		{"2001:db8::1", "198.51.100.1"},
	} {
		e := validRelayEntry(testRelayUUID1)
		e.Addresses = addrs
		if err := ValidateRelayEntry(e); err != nil {
			t.Fatalf("valid addresses %v rejected: %v", addrs, err)
		}
	}
	for _, badAddrs := range [][]string{
		{"198.51.100.1", "198.51.100.2"},
		{"2001:db8::1", "2001:db8::2"},
		{"0.0.0.0"},
		{"::"},
		{"224.0.0.1"},
		{"ff02::1"},
		{"::ffff:198.51.100.1"},
		{"fe80::1%eth0"},
		{"2001:0db8::1"},
		{"2001:DB8::1"},
		{"198.51.100.1/32"},
		{"198.51.100.1:443"},
		{"relay.test"},
		{""},
	} {
		e := validRelayEntry(testRelayUUID1)
		e.Addresses = badAddrs
		if err := ValidateRelayEntry(e); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("invalid addresses %v accepted (err=%v)", badAddrs, err)
		}
	}
	threeAddrs := validRelayEntry(testRelayUUID1)
	threeAddrs.Addresses = []string{"198.51.100.1", "2001:db8::1", "198.51.100.2"}
	if err := ValidateRelayEntry(threeAddrs); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("3 addresses err = %v, want ErrCollectionLimit", err)
	}
	if _, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, validStrictSnapshot(1, &controlv1.RelayMap{Revision: 1, Relays: []*controlv1.RelayEntry{threeAddrs}})), 1); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("3 addresses prescan err = %v, want ErrCollectionLimit", err)
	}
}

func TestValidateRelayTokenRequestResponseAndMatch(t *testing.T) {
	// Boundary 49 peers accepted.
	req49 := &controlv1.RelayTokenRequest{RequestId: 42, RelayId: testRelayUUID1}
	resp49 := &controlv1.RelayTokenResponse{RequestId: 42, RelayId: testRelayUUID1}
	for i := 0; i < MaxRelayTokenPeers; i++ {
		id := syntheticPeerUUID(i)
		req49.DestNodeIds = append(req49.DestNodeIds, id)
		var tok []byte
		if i == 0 {
			tok = bytes.Repeat([]byte{0x5a}, MaxRelayTokenBytes)
		}
		resp49.Results = append(resp49.Results, &controlv1.RelayTokenResult{DestNodeId: id, Token: tok})
	}
	if err := ValidateRelayTokenRequest(req49); err != nil {
		t.Fatalf("49-peer request rejected: %v", err)
	}
	if err := ValidateRelayTokenResponse(resp49); err != nil {
		t.Fatalf("49-peer response with 659B token rejected: %v", err)
	}
	if err := ValidateRelayTokenResponseMatchesRequest(req49, resp49); err != nil {
		t.Fatalf("matching 49-peer response rejected: %v", err)
	}
	if _, err := DecodeAgentMessageForVersion(mustMarshal(t, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: req49},
	}), 1); err != nil {
		t.Fatalf("49-peer request failed 1.1 decode: %v", err)
	}
	if _, err := DecodeControllerMessageForVersion(mustMarshal(t, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: resp49},
	}), 1); err != nil {
		t.Fatalf("49-peer response failed 1.1 decode: %v", err)
	}

	// Worst-case 49-peer response: all 49 results carry MaxRelayTokenBytes (659 B, ADR-176)
	// and request_id uses the widest varint (math.MaxUint64).
	if MaxRelayTokenBytes != 659 {
		t.Fatalf("MaxRelayTokenBytes = %d, want 659", MaxRelayTokenBytes)
	}
	fullResp49 := &controlv1.RelayTokenResponse{RequestId: math.MaxUint64, RelayId: testRelayUUID1}
	for i := 0; i < MaxRelayTokenPeers; i++ {
		fullResp49.Results = append(fullResp49.Results, &controlv1.RelayTokenResult{
			DestNodeId: syntheticPeerUUID(i),
			Token:      bytes.Repeat([]byte{0x5a}, MaxRelayTokenBytes),
		})
	}
	resultSize := proto.Size(fullResp49.Results[0])
	// 1+1+36 (dest_node_id) + 1+2+659 (token) = 700 bytes per result.
	if resultSize != 700 || resultSize > 1024 {
		t.Fatalf("max RelayTokenResult wire size = %d, want 700 (<= 1024)", resultSize)
	}
	fullRespRaw := mustMarshal(t, fullResp49)
	// 1+10 (request_id) + 1+1+36 (relay_id) + 49*(1+2+700) (results) = 34496 bytes.
	if len(fullRespRaw) != 34496 || len(fullRespRaw) > 65536 {
		t.Fatalf("max 49-peer RelayTokenResponse wire size = %d, want 34496 (<= 65536)", len(fullRespRaw))
	}
	fullMsgRaw := mustMarshal(t, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: fullResp49},
	})
	// 1+3 (field 7 length-delimited wrapper) + 34496 = 34500 bytes.
	if len(fullMsgRaw) != 34500 || len(fullMsgRaw) > MaxControlMessageBytes {
		t.Fatalf("max 49-peer ControllerMessage wire size = %d, want 34500 (<= %d)", len(fullMsgRaw), MaxControlMessageBytes)
	}
	if _, err := DecodeControllerMessageForVersion(fullMsgRaw, 1); err != nil {
		t.Fatalf("max 49-peer 659B response failed 1.1 decode: %v", err)
	}

	// Request rejections.
	if err := ValidateRelayTokenRequest(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil req err = %v", err)
	}
	for _, tc := range []struct {
		name    string
		req     *controlv1.RelayTokenRequest
		wantErr error
	}{
		{"zero_request_id", &controlv1.RelayTokenRequest{RequestId: 0, RelayId: testRelayUUID1, DestNodeIds: []string{testPeerUUID}}, ErrInvalidField},
		{"bad_relay_id", &controlv1.RelayTokenRequest{RequestId: 1, RelayId: "bad", DestNodeIds: []string{testPeerUUID}}, ErrInvalidField},
		{"empty_peers", &controlv1.RelayTokenRequest{RequestId: 1, RelayId: testRelayUUID1}, ErrInvalidField},
		{"duplicate_peer", &controlv1.RelayTokenRequest{RequestId: 1, RelayId: testRelayUUID1, DestNodeIds: []string{testPeerUUID, testPeerUUID}}, ErrInvalidField},
		{"uppercase_peer", &controlv1.RelayTokenRequest{RequestId: 1, RelayId: testRelayUUID1, DestNodeIds: []string{"33333333-3333-4333-8333-33333333333A"}}, ErrInvalidField},
	} {
		if err := ValidateRelayTokenRequest(tc.req); !errors.Is(err, tc.wantErr) {
			t.Fatalf("req %s err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
	req50 := proto.Clone(req49).(*controlv1.RelayTokenRequest)
	req50.DestNodeIds = append(req50.DestNodeIds, syntheticPeerUUID(49))
	if err := ValidateRelayTokenRequest(req50); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 peers req err = %v, want ErrCollectionLimit", err)
	}
	if _, err := DecodeAgentMessageForVersion(mustMarshal(t, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: req50},
	}), 1); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 peers req prescan err = %v, want ErrCollectionLimit", err)
	}

	// Response rejections.
	if err := ValidateRelayTokenResponse(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil resp err = %v", err)
	}
	for _, tc := range []struct {
		name    string
		resp    *controlv1.RelayTokenResponse
		wantErr error
	}{
		{"zero_request_id", &controlv1.RelayTokenResponse{RequestId: 0, RelayId: testRelayUUID1, Results: []*controlv1.RelayTokenResult{{DestNodeId: testPeerUUID}}}, ErrInvalidField},
		{"bad_relay_id", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: "bad", Results: []*controlv1.RelayTokenResult{{DestNodeId: testPeerUUID}}}, ErrInvalidField},
		{"empty_results", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: testRelayUUID1}, ErrInvalidField},
		{"nil_result", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: testRelayUUID1, Results: []*controlv1.RelayTokenResult{nil}}, ErrInvalidField},
		{"duplicate_result", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: testRelayUUID1, Results: []*controlv1.RelayTokenResult{{DestNodeId: testPeerUUID}, {DestNodeId: testPeerUUID}}}, ErrInvalidField},
		{"bad_dest_uuid", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: testRelayUUID1, Results: []*controlv1.RelayTokenResult{{DestNodeId: "nope"}}}, ErrInvalidField},
		{"token_660_bytes", &controlv1.RelayTokenResponse{RequestId: 1, RelayId: testRelayUUID1, Results: []*controlv1.RelayTokenResult{{DestNodeId: testPeerUUID, Token: make([]byte, MaxRelayTokenBytes+1)}}}, ErrMessageTooLarge},
	} {
		if err := ValidateRelayTokenResponse(tc.resp); !errors.Is(err, tc.wantErr) {
			t.Fatalf("resp %s err = %v, want %v", tc.name, err, tc.wantErr)
		}
	}
	resp50 := proto.Clone(resp49).(*controlv1.RelayTokenResponse)
	resp50.Results = append(resp50.Results, &controlv1.RelayTokenResult{DestNodeId: syntheticPeerUUID(49)})
	if err := ValidateRelayTokenResponse(resp50); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 results resp err = %v, want ErrCollectionLimit", err)
	}
	if _, err := DecodeControllerMessageForVersion(mustMarshal(t, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: resp50},
	}), 1); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 results resp prescan err = %v, want ErrCollectionLimit", err)
	}
	overTok := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{
			RelayTokenResponse: &controlv1.RelayTokenResponse{
				RequestId: 1,
				RelayId:   testRelayUUID1,
				Results:   []*controlv1.RelayTokenResult{{DestNodeId: testPeerUUID, Token: make([]byte, MaxRelayTokenBytes+1)}},
			},
		},
	}
	if _, err := DecodeControllerMessageForVersion(mustMarshal(t, overTok), 1); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("660B token prescan err = %v, want ErrMessageTooLarge", err)
	}

	// Response-matches-request rejections.
	baseReq := validTokenRequest()
	baseResp := validTokenResponse()
	if err := ValidateRelayTokenResponseMatchesRequest(baseReq, baseResp); err != nil {
		t.Fatalf("valid match rejected: %v", err)
	}
	wrongReqID := proto.Clone(baseResp).(*controlv1.RelayTokenResponse)
	wrongReqID.RequestId = 2
	wrongRelay := proto.Clone(baseResp).(*controlv1.RelayTokenResponse)
	wrongRelay.RelayId = testRelayUUID2
	reordered := proto.Clone(baseResp).(*controlv1.RelayTokenResponse)
	reordered.Results[0], reordered.Results[1] = reordered.Results[1], reordered.Results[0]
	shortResp := proto.Clone(baseResp).(*controlv1.RelayTokenResponse)
	shortResp.Results = shortResp.Results[:1]
	replacedPeer := proto.Clone(baseResp).(*controlv1.RelayTokenResponse)
	replacedPeer.Results[1].DestNodeId = testRelayUUID2
	for name, r := range map[string]*controlv1.RelayTokenResponse{
		"wrong_request_id": wrongReqID,
		"wrong_relay_id":   wrongRelay,
		"reordered_peers":  reordered,
		"missing_peer":     shortResp,
		"replaced_peer":    replacedPeer,
	} {
		if err := ValidateRelayTokenResponseMatchesRequest(baseReq, r); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("match %s err = %v, want ErrInvalidField", name, err)
		}
	}
}

func TestChallengeTranscriptAndSubscribeVersion11(t *testing.T) {
	sub := &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1, AcceptsKeepalive: true}
	if err := ValidateSubscribeNetmapRequest(sub); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("1.0 validator accepted 1.1 subscribe")
	}
	rawSub := mustMarshal(t, sub)
	gotSub, err := DecodeSubscribeNetmapRequestForVersion(rawSub, 1)
	if err != nil || gotSub.ProtocolMinor != 1 {
		t.Fatalf("DecodeSubscribeNetmapRequestForVersion(1) = (%+v, %v)", gotSub, err)
	}

	var nonce [NonceSize]byte
	var attempt [AttemptIDSize]byte
	var pub [Ed25519PublicKeySize]byte
	var epoch [BootEpochSize]byte
	p := ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attempt,
		MachinePubKey: pub,
		BootEpoch:     epoch,
		ControllerID:  "ctrl.test",
		NetworkID:     testNetworkUUID,
		NodeID:        testNodeUUID,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: 1,
		SelectedMinor: 1,
	}
	tx, err := BuildChallengeTranscriptForVersion(p, 1)
	if err != nil {
		t.Fatalf("BuildChallengeTranscriptForVersion(1): %v", err)
	}
	parsed, err := ParseChallengeTranscriptForVersion(tx, 1)
	if err != nil || parsed.SelectedMinor != 1 {
		t.Fatalf("ParseChallengeTranscriptForVersion(1) = (%+v, %v)", parsed, err)
	}
	if _, err := ParseChallengeTranscript(tx); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("1.0 ParseChallengeTranscript accepted minor=1 transcript")
	}
}

func FuzzDecodeAgentMessageV11(f *testing.F) {
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: validTokenRequest()},
	}))
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 1, AcceptsKeepalive: true},
		},
	}))
	f.Add([]byte{0x32, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeAgentMessageForVersion(data, 1)
		if len(data) > MaxControlMessageBytes && !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("oversized message bypassed limit: %v", err)
		}
		if err != nil {
			return
		}
		if err := ValidateAgentMessageForVersion(msg, 1); err != nil {
			t.Fatalf("decoded 1.1 AgentMessage failed validation: %v", err)
		}
		reencoded, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("re-encode failed: %v", err)
		}
		msg2, err := DecodeAgentMessageForVersion(reencoded, 1)
		if err != nil {
			t.Fatalf("re-encoded 1.1 AgentMessage failed decode: %v", err)
		}
		if err := ValidateAgentMessageForVersion(msg2, 1); err != nil {
			t.Fatalf("re-encoded 1.1 AgentMessage failed validation: %v", err)
		}
	})
}

func FuzzDecodeControllerMessageV11(f *testing.F) {
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: validTokenResponse()},
	}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: validStrictSnapshot(1, validRelayMap())},
	}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: validDelta(1, validRelayMap())},
	}))
	f.Add([]byte{0x3a, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeControllerMessageForVersion(data, 1)
		if len(data) > MaxControlMessageBytes && !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("oversized message bypassed limit: %v", err)
		}
		if err != nil {
			return
		}
		if err := ValidateControllerMessageForVersion(msg, 1); err != nil {
			t.Fatalf("decoded 1.1 ControllerMessage failed validation: %v", err)
		}
		reencoded, err := proto.Marshal(msg)
		if err != nil {
			t.Fatalf("re-encode failed: %v", err)
		}
		msg2, err := DecodeControllerMessageForVersion(reencoded, 1)
		if err != nil {
			t.Fatalf("re-encoded 1.1 ControllerMessage failed decode: %v", err)
		}
		if err := ValidateControllerMessageForVersion(msg2, 1); err != nil {
			t.Fatalf("re-encoded 1.1 ControllerMessage failed validation: %v", err)
		}
	})
}
