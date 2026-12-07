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
		for _, target := range []proto.Message{&agent, &controller, &netmap, &reserved} {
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
