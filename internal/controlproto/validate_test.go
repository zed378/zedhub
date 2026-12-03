package controlproto

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	testNetworkUUID = "11111111-1111-4111-8111-111111111111"
	testNodeUUID    = "22222222-2222-4222-8222-222222222222"
	testPeerUUID    = "33333333-3333-4333-8333-333333333333"
	testGrantUUID   = "44444444-4444-4444-8444-444444444444"
)

func TestNegotiateVersionADR083(t *testing.T) {
	valid := []*controlv1.VersionHelloRequest{
		{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 3},
		{MinimumMajor: 1, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 1},
	}
	for _, req := range valid {
		ver, err := NegotiateVersion(req)
		if err != nil {
			t.Fatalf("NegotiateVersion(%+v) failed: %v", req, err)
		}
		if ver.Major != 1 || ver.Minor != 0 {
			t.Fatalf("NegotiateVersion(%+v) = %+v, want 1.0", req, ver)
		}
	}

	invalid := []*controlv1.VersionHelloRequest{
		nil,
		{MinimumMajor: 0, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, // zero min major
		{MinimumMajor: 0, MaximumMajor: 0, MinimumMinor: 0, MaximumMinor: 0}, // zero-major
		{MinimumMajor: 2, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0}, // inverted major
		{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 2, MaximumMinor: 1}, // inverted minor
		{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 1, MaximumMinor: 2}, // excludes 1.0
		{MinimumMajor: 2, MaximumMajor: 3, MinimumMinor: 0, MaximumMinor: 0}, // excludes 1.0
	}
	for _, req := range invalid {
		if _, err := NegotiateVersion(req); !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("NegotiateVersion(%+v) err = %v, want ErrUnsupportedVersion", req, err)
		}
	}
}

func TestValidateCanonicalUUID(t *testing.T) {
	if err := ValidateCanonicalUUID(testNetworkUUID); err != nil {
		t.Fatalf("valid UUID rejected: %v", err)
	}
	bad := []string{
		"",
		"11111111-1111-4111-8111-11111111111",    // too short
		"11111111-1111-4111-8111-1111111111111",  // too long
		"11111111-1111-4111-8111-11111111111A",   // uppercase rejected
		"11111111111141118111111111111111",       // missing hyphens
		" 11111111-1111-4111-8111-111111111111",  // leading space
		"11111111-1111-4111-8111-111111111111\n", // trailing newline
		"11111111-1111-4111-8111-11111111111g",   // non-hex
	}
	for _, s := range bad {
		if err := ValidateCanonicalUUID(s); err == nil {
			t.Fatalf("accepted invalid UUID %q", s)
		}
	}
}

func TestDecodeAgentMessageBoundsAndUnknownFields(t *testing.T) {
	// Empty and unknown-only wrappers must fail closed (ADR-067, AB-04).
	if _, err := DecodeAgentMessage(nil); err == nil {
		t.Fatal("nil payload accepted")
	}
	emptyRaw, _ := proto.Marshal(&controlv1.AgentMessage{})
	if _, err := DecodeAgentMessage(emptyRaw); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("empty wrapper err = %v, want ErrMalformedMessage", err)
	}

	var unknownOnly []byte
	unknownOnly = protowire.AppendTag(unknownOnly, 99, protowire.BytesType)
	unknownOnly = protowire.AppendString(unknownOnly, "unexpected-tag-field")
	if _, err := DecodeAgentMessage(unknownOnly); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown-only wrapper err = %v, want ErrMalformedMessage", err)
	}

	// Oversized payload > 1 MiB must fail before unmarshal.
	oversized := make([]byte, MaxControlMessageBytes+1)
	if _, err := DecodeAgentMessage(oversized); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized wrapper err = %v, want ErrMessageTooLarge", err)
	}

	// Valid hello round-trips cleanly.
	helloMsg := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{
				MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0,
			},
		},
	}
	helloBytes, err := proto.Marshal(helloMsg)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeAgentMessage(helloBytes)
	if err != nil {
		t.Fatalf("DecodeAgentMessage(hello) failed: %v", err)
	}
	if decoded.GetHello().GetMinimumMajor() != 1 {
		t.Fatalf("unexpected decoded hello: %+v", decoded)
	}

	// Trailing unknown field attached to valid hello must be rejected.
	withUnknown := append(bytes.Clone(helloBytes), unknownOnly...)
	if _, err := DecodeAgentMessage(withUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("message with unknown field err = %v, want ErrMalformedMessage", err)
	}
}

func TestDecodeEnrollRequestValidation(t *testing.T) {
	key, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	validEnroll := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Enroll{
			Enroll: &controlv1.EnrollRequest{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId:        bytes.Repeat([]byte{0x11}, AttemptIDSize),
					MachinePublicKey: bytes.Repeat([]byte{0x22}, Ed25519PublicKeySize),
					Signature:        bytes.Repeat([]byte{0x33}, Ed25519SignatureSize),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        testNetworkUUID,
					SelectedMajor:    1,
					SelectedMinor:    0,
				},
				PreauthKey:    []byte(key.WireValue()),
				NodePublicKey: bytes.Repeat([]byte{0x44}, WireGuardPublicKeySize),
				ClientOpId:    []byte("op-1"),
			},
		},
	}
	raw, err := proto.Marshal(validEnroll)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAgentMessage(raw); err != nil {
		t.Fatalf("valid enroll rejected: %v", err)
	}

	// Non-empty node_id in ENROLL proof must fail (ADR-054).
	badNodeID := proto.Clone(validEnroll).(*controlv1.AgentMessage)
	badNodeID.GetEnroll().GetProof().NodeId = testNodeUUID
	rawBadNode, _ := proto.Marshal(badNodeID)
	if _, err := DecodeAgentMessage(rawBadNode); err == nil {
		t.Fatal("ENROLL with non-empty node_id accepted")
	}

	// Oversized preauth_key > 128 bytes must fail (ADR-072).
	badKey := proto.Clone(validEnroll).(*controlv1.AgentMessage)
	badKey.GetEnroll().PreauthKey = []byte("zhpa_" + strings.Repeat("A", 130))
	rawBadKey, _ := proto.Marshal(badKey)
	if _, err := DecodeAgentMessage(rawBadKey); err == nil {
		t.Fatal("oversized preauth_key accepted")
	}

	// Non-canonical preauth_key must fail without normalization (ADR-072).
	badKeyForm := proto.Clone(validEnroll).(*controlv1.AgentMessage)
	badKeyForm.GetEnroll().PreauthKey = []byte(key.WireValue() + "=")
	rawBadForm, _ := proto.Marshal(badKeyForm)
	if _, err := DecodeAgentMessage(rawBadForm); err == nil {
		t.Fatal("padded preauth_key accepted")
	}
}

func TestDecodeNetmapEnvelopeBounds(t *testing.T) {
	snap := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       testNetworkUUID,
		RecipientNodeId: testNodeUUID,
		HistoryEpoch:    1,
		Seq:             1,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:         testNodeUUID,
					NetworkId:      testNetworkUUID,
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:  bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
					Addresses:      []string{"100.64.0.1/32"},
				},
			},
		},
	}
	for i := 0; i < MaxPeersPerView; i++ {
		snap.GetSnapshot().Peers = append(snap.GetSnapshot().Peers, &controlv1.PeerView{
			NodeId:         testPeerUUID,
			NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
			AllowedIps:     []string{"100.64.0.2/32"},
			LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		})
	}
	raw49, err := proto.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeNetmapEnvelope(raw49); err != nil {
		t.Fatalf("49 peers rejected: %v", err)
	}

	// 50 peers (> 49 initial value) must be rejected at wire pre-scan before allocation!
	snap.GetSnapshot().Peers = append(snap.GetSnapshot().Peers, &controlv1.PeerView{
		NodeId:         testPeerUUID,
		NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:     []string{"100.64.0.3/32"},
		LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
	})
	raw50, _ := proto.Marshal(snap)
	if _, err := DecodeNetmapEnvelope(raw50); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 peers err = %v, want ErrCollectionLimit", err)
	}

	// Delta > 256 KiB must fail with ErrDeltaTooLarge.
	delta := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       testNetworkUUID,
		RecipientNodeId: testNodeUUID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  2,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				UpsertPeers: []*controlv1.PeerView{
					{
						NodeId:         testPeerUUID,
						NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
						AllowedIps:     []string{"100.64.0.2/32"},
						LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					},
				},
			},
		},
	}
	// Construct a raw delta exceeding 256 KiB via repeated endpoints within a single peer.
	var rawHugeDelta []byte
	rawHugeDelta, _ = proto.Marshal(delta)
	// Pad a valid-length endpoint entry? No, a delta with > 256 KiB serialized length:
	oversizeDeltaBytes := make([]byte, MaxSerializedDeltaBytes+1)
	copy(oversizeDeltaBytes, rawHugeDelta)
	// Even faster: build an envelope with a 262,145-byte delta field directly via protowire.
	var wireDelta []byte
	wireDelta = protowire.AppendTag(wireDelta, 11, protowire.BytesType)
	wireDelta = protowire.AppendBytes(wireDelta, make([]byte, MaxSerializedDeltaBytes+1))
	if _, err := DecodeNetmapEnvelope(wireDelta); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("oversize delta err = %v, want ErrDeltaTooLarge", err)
	}
	_ = oversizeDeltaBytes
}

func FuzzDecodeAgentMessage(f *testing.F) {
	helloRaw, _ := proto.Marshal(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	f.Add(helloRaw)
	f.Add([]byte{})
	f.Add([]byte{0x08, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeAgentMessage(data)
		if err != nil {
			return
		}
		if err := ValidateAgentMessage(msg); err != nil {
			t.Fatalf("decoded AgentMessage failed ValidateAgentMessage: %v", err)
		}
	})
}

func FuzzDecodeControllerMessage(f *testing.F) {
	helloRaw, _ := proto.Marshal(&controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Hello{
			Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 0},
		},
	})
	f.Add(helloRaw)
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeControllerMessage(data)
		if err != nil {
			return
		}
		if err := ValidateControllerMessage(msg); err != nil {
			t.Fatalf("decoded ControllerMessage failed ValidateControllerMessage: %v", err)
		}
	})
}

func FuzzDecodeNetmapEnvelope(f *testing.F) {
	snapRaw, _ := proto.Marshal(&controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       testNetworkUUID,
		RecipientNodeId: testNodeUUID,
		HistoryEpoch:    1,
		Seq:             1,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:         testNodeUUID,
					NetworkId:      testNetworkUUID,
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:  bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
					Addresses:      []string{"100.64.0.1/32"},
				},
			},
		},
	})
	f.Add(snapRaw)
	f.Add([]byte{})
	f.Add([]byte{0x5a, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := DecodeNetmapEnvelope(data)
		if err != nil {
			return
		}
		if err := ValidateNetmapEnvelope(env); err != nil {
			t.Fatalf("decoded NetmapEnvelope failed ValidateNetmapEnvelope: %v", err)
		}
	})
}

func FuzzValidateCanonicalUUID(f *testing.F) {
	f.Add(testNetworkUUID)
	f.Add(strings.ToUpper(testNetworkUUID))
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		err := ValidateCanonicalUUID(s)
		if err == nil && len(s) != CanonicalUUIDLength {
			t.Fatalf("accepted UUID with wrong length %d", len(s))
		}
	})
}
