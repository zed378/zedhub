package controlproto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
)

// AB-04: the reserved envelope still has a wire decoder and must refuse excess input.
func FuzzDecodeControlEnvelope(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x01})
	f.Add([]byte{0x0a, 0xff})
	for _, size := range []int{MaxControlMessageBytes - 1, MaxControlMessageBytes, MaxControlMessageBytes + 1} {
		f.Add(make([]byte, size))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := DecodeControlEnvelope(data)
		if len(data) > MaxControlMessageBytes && !errors.Is(err, ErrMessageTooLarge) {
			t.Fatal("control envelope size bound bypassed")
		}
		if err != nil {
			return
		}
		encoded, err := proto.Marshal(env)
		if err != nil {
			t.Fatal("accepted envelope cannot encode")
		}
		back, err := DecodeControlEnvelope(encoded)
		if err != nil || !proto.Equal(env, back) {
			t.Fatal("control envelope changed on round trip")
		}
	})
}

// AB-04, ADR-054: exercise the raw compatibility parser independently of UUID validation.
func FuzzParseChallengeTranscriptRaw(f *testing.F) {
	for _, width := range []int{1, MaxTranscriptContextIDBytes} {
		seed, err := BuildChallengeTranscriptRaw(ChallengeTranscriptParams{
			ControllerID:  strings.Repeat("c", width),
			NetworkID:     strings.Repeat("n", width),
			NodeID:        strings.Repeat("d", width),
			Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			SelectedMajor: 1,
		})
		if err != nil {
			f.Fatal("cannot build synthetic raw transcript seed")
		}
		f.Add(seed)
	}
	f.Add([]byte{})
	f.Add(make([]byte, MaxChallengeTranscriptBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := ParseChallengeTranscriptRaw(data)
		if len(data) > MaxChallengeTranscriptBytes && !errors.Is(err, ErrMessageTooLarge) {
			t.Fatal("raw transcript size bound bypassed")
		}
		if err != nil {
			return
		}
		back, err := BuildChallengeTranscriptRaw(parsed)
		if err != nil || !bytes.Equal(data, back) {
			t.Fatal("raw transcript changed on round trip")
		}
	})
}

// AB-04, ADR-046: fragmented gRPC buffers must preserve decoder bounds and validation.
func FuzzBoundedCodec(f *testing.F) {
	filter := validPolicy()
	f.Add(mustMarshal(f, filter))
	f.Add(mustMarshal(f, filter.InboundRules[0]))
	f.Add(mustMarshal(f, filter.InboundRules[0].DestinationPorts[0]))
	for _, env := range []*controlv1.NetmapEnvelope{policySnapshot(), policyDelta()} {
		f.Add(mustMarshal(f, env))
		f.Add(mustMarshal(f, wrappedPolicy(env)))
	}
	// Synthetic public fields and a non-issued credential exercise the complete
	// enrollment wire shape without storing a usable key (AB-04/AB-21).
	enroll, err := proto.Marshal(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Enroll{
		Enroll: &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        bytes.Repeat([]byte{0x11}, AttemptIDSize),
				MachinePublicKey: bytes.Repeat([]byte{0x22}, Ed25519PublicKeySize),
				Signature:        bytes.Repeat([]byte{0x33}, Ed25519SignatureSize),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        testNetworkUUID, SelectedMajor: 1,
			},
			PreauthKey:    []byte("zhpa_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))),
			NodePublicKey: bytes.Repeat([]byte{0x44}, WireGuardPublicKeySize),
			ClientOpId:    []byte("synthetic-fuzz-operation"),
		},
	}})
	if err != nil {
		f.Fatal("cannot encode synthetic enrollment seed")
	}
	if _, err := DecodeAgentMessage(enroll); err != nil {
		f.Fatal("synthetic enrollment seed failed validation")
	}
	f.Add(enroll)
	for _, state := range []controlv1.EnrollPendingState{
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN,
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL,
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED,
	} {
		f.Add(mustMarshal(f, &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_EnrollPending{
			EnrollPending: &controlv1.EnrollPending{State: state},
		}}))
	}
	f.Add(mustMarshal(f, &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RotateNodeKey{
		RotateNodeKey: &controlv1.RotateNodeKeyRequest{
			NewNodePublicKey:  bytes.Repeat([]byte{0x66}, WireGuardPublicKeySize),
			NewDiscoPublicKey: bytes.Repeat([]byte{0x77}, WireGuardPublicKeySize),
		},
	}}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
		RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{Self: &controlv1.SelfNode{NodeId: testNetworkUUID}},
	}}))
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x04, 0x08, 0x01, 0x10, 0x01})
	f.Add([]byte{0x22, 0x00}) // Enrollment request without its mandatory proof.
	f.Add([]byte{0x5a, 0x00})
	for _, size := range []int{MaxSerializedDeltaBytes, MaxSerializedDeltaBytes + 1, MaxControlMessageBytes, MaxControlMessageBytes + 1} {
		f.Add(make([]byte, size))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		mid := len(data) / 2
		buffers := mem.BufferSlice{mem.SliceBuffer(data[:mid]), mem.SliceBuffer(data[mid:])}
		var agent controlv1.AgentMessage
		var controller controlv1.ControllerMessage
		var netmap controlv1.NetmapEnvelope
		var reserved controlv1.ControlEnvelope
		for _, target := range []proto.Message{&agent, &controller, &netmap, &reserved,
			&controlv1.PolicyFilter{}, &controlv1.PolicyRule{}, &controlv1.PortRange{},
			&controlv1.NetmapSnapshot{}, &controlv1.NetmapDelta{},
		} {
			err := (BoundedCodec{}).Unmarshal(buffers, target)
			if len(data) > MaxControlMessageBytes && !errors.Is(err, ErrMessageTooLarge) {
				t.Fatal("codec size bound bypassed")
			}
			if err != nil {
				continue
			}
			encoded, err := (BoundedCodec{}).Marshal(target)
			if err != nil {
				t.Fatal("accepted codec message cannot encode")
			}
			back := target.ProtoReflect().New().Interface()
			err = (BoundedCodec{}).Unmarshal(encoded, back)
			encoded.Free()
			if err != nil || !proto.Equal(target, back) {
				t.Fatal("codec message changed on round trip")
			}
		}
	})
}

func FuzzDecodePolicyFilter(f *testing.F) {
	filter := validPolicy()
	f.Add([]byte{})
	f.Add(mustMarshal(f, filter))
	f.Add(mustMarshal(f, filter.InboundRules[0]))
	f.Add(mustMarshal(f, filter.InboundRules[0].DestinationPorts[0]))
	f.Add(mustMarshal(f, &controlv1.PolicyFilter{OutboundRules: make([]*controlv1.PolicyRule, 257)}))
	f.Add([]byte{0x78, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, tc := range []struct {
			kind wireKind
			msg  proto.Message
		}{
			{kindPolicyFilter, &controlv1.PolicyFilter{}},
			{kindPolicyRule, &controlv1.PolicyRule{}},
			{kindPortRange, &controlv1.PortRange{}},
		} {
			if err := prescanMessageForVersion(data, tc.kind, true, 2); err != nil {
				continue
			}
			if err := boundedUnmarshal.Unmarshal(data, tc.msg); err != nil {
				continue
			}
			var candidate *controlv1.PolicyFilter
			switch m := tc.msg.(type) {
			case *controlv1.PolicyFilter:
				candidate = m
			case *controlv1.PolicyRule:
				candidate = &controlv1.PolicyFilter{InboundRules: []*controlv1.PolicyRule{m}}
			case *controlv1.PortRange:
				candidate = &controlv1.PolicyFilter{OutboundRules: []*controlv1.PolicyRule{policyRule(policyV4, policyTCP, m)}}
			}
			if err := ValidatePolicyFilter(candidate, nil, testNodeUUID); err != nil {
				continue
			}
			env := policyDelta()
			env.GetDelta().PolicyFilterUpdate = candidate
			if proto.Size(env) > MaxSerializedDeltaBytes {
				continue
			}
			back, err := DecodeNetmapEnvelopeForVersion(mustMarshal(t, env), 2)
			if err != nil || !proto.Equal(env, back) {
				t.Fatal("accepted filter failed delta round trip")
			}
		}
	})
}
