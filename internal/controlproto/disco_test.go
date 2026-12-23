package controlproto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func testValidDiscoKey(t testing.TB, fill byte) []byte {
	t.Helper()
	// Synthetic non-low-order 32-byte value with bit 255 cleared (canonical).
	if fill == 0 {
		fill = 0x42
	}
	return bytes.Repeat([]byte{fill & 0x7f}, DiscoPublicKeySize)
}

func testLowOrderVectors(t testing.TB) []struct {
	name string
	raw  []byte
} {
	t.Helper()
	decode := func(parts ...string) []byte {
		b, err := hex.DecodeString(strings.Join(parts, ""))
		if err != nil || len(b) != DiscoPublicKeySize {
			t.Fatalf("bad synthetic vector length=%d err=%v", len(b), err)
		}
		return b
	}
	pMinus1 := bytes.Repeat([]byte{0xff}, DiscoPublicKeySize)
	pMinus1[0] = 0xec
	pMinus1[31] = 0x7f

	p := bytes.Clone(pMinus1)
	p[0] = 0xed

	pPlus1 := bytes.Clone(pMinus1)
	pPlus1[0] = 0xee

	one := make([]byte, DiscoPublicKeySize)
	one[0] = 0x01

	u3 := decode(
		"e0eb7a7c3b41b8ae", "1656e3faf19fc46a",
		"da098deb9c32b1fd", "866205165f49b800",
	)
	u4 := decode(
		"5f9c95bca3508c24", "b1d0b1559c83ef5b",
		"04445cc4581c8e86", "d8224eddd09f1157",
	)

	canonical := []struct {
		name string
		raw  []byte
	}{
		{"zero", make([]byte, DiscoPublicKeySize)},
		{"one", one},
		{"rfc7748_order8_u3", u3},
		{"rfc7748_order8_u4", u4},
		{"p_minus_1", pMinus1},
		{"p_noncanonical_zero", p},
		{"p_plus_1_noncanonical_one", pPlus1},
	}

	out := make([]struct {
		name string
		raw  []byte
	}, 0, len(canonical)*2)
	for _, c := range canonical {
		out = append(out, c)
		withHigh := bytes.Clone(c.raw)
		withHigh[DiscoPublicKeySize-1] |= 0x80
		out = append(out, struct {
			name string
			raw  []byte
		}{name: c.name + "_highbit", raw: withHigh})
	}
	return out
}

func TestValidateDiscoPublicKey_RejectsZeroAndLowOrder(t *testing.T) {
	// Generated X25519 public key must pass.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDiscoPublicKey(priv.PublicKey().Bytes()); err != nil {
		t.Fatalf("valid generated X25519 key rejected: %v", err)
	}

	// A set bit 255 is a second encoding of the same key, so it must fail.
	syn := testValidDiscoKey(t, 0x42)
	if err := ValidateDiscoPublicKey(syn); err != nil {
		t.Fatalf("valid synthetic key rejected: %v", err)
	}
	synHigh := bytes.Clone(syn)
	synHigh[DiscoPublicKeySize-1] |= 0x80
	if err := ValidateDiscoPublicKey(synHigh); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("key with bit 255 set err = %v, want ErrInvalidField", err)
	}

	// Length errors.
	for _, length := range []int{0, 1, 31, 33, 64} {
		buf := bytes.Repeat([]byte{0x42}, length)
		if err := ValidateDiscoPublicKey(buf); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("length %d err = %v, want ErrInvalidField", length, err)
		}
	}

	// Every low-order / non-canonical point (and its high-bit variant) must fail
	// both ValidateDiscoPublicKey and stdlib X25519 ECDH (OD-P202-7, ADR-173).
	for _, tc := range testLowOrderVectors(t) {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateDiscoPublicKey(tc.raw); !errors.Is(err, ErrInvalidField) {
				t.Fatalf("ValidateDiscoPublicKey(%s) err = %v, want ErrInvalidField", tc.name, err)
			}
			pub, err := ecdh.X25519().NewPublicKey(tc.raw)
			if err != nil {
				t.Fatalf("NewPublicKey(%s): %v", tc.name, err)
			}
			if _, err := priv.ECDH(pub); err == nil {
				t.Fatalf("ECDH unexpectedly accepted vector %s", tc.name)
			}
		})
	}
}

func TestEnrollRequest_DiscoPublicKeyValidation(t *testing.T) {
	key, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	makeEnroll := func(minor uint32, discoKey []byte) *controlv1.EnrollRequest {
		return &controlv1.EnrollRequest{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        bytes.Repeat([]byte{0x11}, AttemptIDSize),
				MachinePublicKey: bytes.Repeat([]byte{0x22}, Ed25519PublicKeySize),
				Signature:        bytes.Repeat([]byte{0x33}, Ed25519SignatureSize),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        testNetworkUUID,
				SelectedMajor:    1,
				SelectedMinor:    minor,
			},
			PreauthKey:     []byte(key.WireValue()),
			NodePublicKey:  bytes.Repeat([]byte{0x44}, WireGuardPublicKeySize),
			DiscoPublicKey: discoKey,
			ClientOpId:     []byte("op-disco"),
		}
	}

	for _, minor := range []uint32{0, 1} {
		// Absent (0 bytes) and valid 32-byte keys are accepted.
		if err := ValidateEnrollRequestForVersion(makeEnroll(minor, nil), minor); err != nil {
			t.Fatalf("minor %d empty disco key rejected: %v", minor, err)
		}
		if err := ValidateEnrollRequestForVersion(makeEnroll(minor, testValidDiscoKey(t, 0x42)), minor); err != nil {
			t.Fatalf("minor %d valid disco key rejected: %v", minor, err)
		}
		// Wrong length, zero, and low-order keys are refused (OD-P202-7, ADR-173).
		if err := ValidateEnrollRequestForVersion(makeEnroll(minor, bytes.Repeat([]byte{0x42}, 31)), minor); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("minor %d 31-byte disco key err = %v, want ErrInvalidField", minor, err)
		}
		for _, tc := range testLowOrderVectors(t) {
			if err := ValidateEnrollRequestForVersion(makeEnroll(minor, tc.raw), minor); !errors.Is(err, ErrInvalidField) {
				t.Fatalf("minor %d enroll accepted %s: %v", minor, tc.name, err)
			}
		}
	}
}

func testEnvelopeWithPeerDisco(minor uint32, peers []*controlv1.PeerView) *controlv1.NetmapEnvelope {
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
					Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
					NodeKeyExpiresUnixS: 1780000000,
				},
				Peers: peers,
			},
		},
	}
}

func TestCompat_DiscoFieldsRefusedOn10(t *testing.T) {
	validKey := testValidDiscoKey(t, 0x42)

	// 1. PeerView.disco_public_key refused on 1.0 (wire + direct validator) and accepted on 1.1.
	peerWithKey := &controlv1.PeerView{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		DiscoPublicKey:      validKey,
	}
	env10 := testEnvelopeWithPeerDisco(0, []*controlv1.PeerView{peerWithKey})
	raw10 := mustMarshal(t, env10)
	if _, err := DecodeNetmapEnvelopeForVersion(raw10, 0); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("1.0 DecodeNetmapEnvelope accepted PeerView.disco_public_key: %v", err)
	}
	if err := ValidateNetmapEnvelopeForVersion(env10, 0); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("1.0 ValidateNetmapEnvelope accepted PeerView.disco_public_key: %v", err)
	}
	if err := ValidateStrictP1NetmapEnvelopeForVersion(env10, 0); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("1.0 ValidateStrictP1NetmapEnvelope accepted PeerView.disco_public_key: %v", err)
	}

	// Empty PeerView.disco_public_key explicitly encoded on wire (field 8, len 0) must still fail on 1.0.
	var emptyDiscoPeer []byte
	emptyDiscoPeer = protowire.AppendTag(emptyDiscoPeer, 1, protowire.BytesType)
	emptyDiscoPeer = protowire.AppendString(emptyDiscoPeer, testPeerUUID)
	emptyDiscoPeer = protowire.AppendTag(emptyDiscoPeer, 2, protowire.BytesType)
	emptyDiscoPeer = protowire.AppendBytes(emptyDiscoPeer, bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize))
	emptyDiscoPeer = protowire.AppendTag(emptyDiscoPeer, 3, protowire.BytesType)
	emptyDiscoPeer = protowire.AppendString(emptyDiscoPeer, "100.64.0.2/32")
	emptyDiscoPeer = protowire.AppendTag(emptyDiscoPeer, 5, protowire.VarintType)
	emptyDiscoPeer = protowire.AppendVarint(emptyDiscoPeer, 2)
	emptyDiscoPeer = protowire.AppendTag(emptyDiscoPeer, 8, protowire.BytesType)
	emptyDiscoPeer = protowire.AppendBytes(emptyDiscoPeer, nil)
	if err := prescanMessageForVersion(emptyDiscoPeer, kindPeerView, false, 0); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("1.0 prescan accepted explicit empty PeerView.disco_public_key: %v", err)
	}
	if err := prescanMessageForVersion(emptyDiscoPeer, kindPeerView, false, 1); err != nil {
		t.Fatalf("1.1 prescan rejected explicit empty PeerView.disco_public_key: %v", err)
	}

	env11 := testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{peerWithKey})
	raw11 := mustMarshal(t, env11)
	if _, err := DecodeNetmapEnvelopeForVersion(raw11, 1); err != nil {
		t.Fatalf("1.1 DecodeNetmapEnvelope rejected valid PeerView.disco_public_key: %v", err)
	}
	if err := ValidateStrictP1NetmapEnvelopeForVersion(env11, 1); err != nil {
		t.Fatalf("1.1 ValidateStrictP1NetmapEnvelope rejected valid PeerView.disco_public_key: %v", err)
	}

	// 2. AgentMessage new arms refused on 1.0 and accepted on 1.1.
	agentArms := []struct {
		name string
		msg  *controlv1.AgentMessage
	}{
		{
			name: "set_disco_key",
			msg: &controlv1.AgentMessage{
				Payload: &controlv1.AgentMessage_SetDiscoKey{
					SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: validKey},
				},
			},
		},
		{
			name: "call_me_maybe_request",
			msg: &controlv1.AgentMessage{
				Payload: &controlv1.AgentMessage_CallMeMaybeRequest{
					CallMeMaybeRequest: &controlv1.CallMeMaybeRequest{TargetNodeId: testPeerUUID},
				},
			},
		},
	}
	for _, tc := range agentArms {
		t.Run("agent_"+tc.name, func(t *testing.T) {
			raw := mustMarshal(t, tc.msg)
			if _, err := DecodeAgentMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("1.0 DecodeAgentMessage accepted %s: %v", tc.name, err)
			}
			if err := ValidateAgentMessageForVersion(tc.msg, 0); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("1.0 ValidateAgentMessage accepted %s: %v", tc.name, err)
			}
			if _, err := DecodeAgentMessageForVersion(raw, 1); err != nil {
				t.Fatalf("1.1 DecodeAgentMessage rejected %s: %v", tc.name, err)
			}
			var out controlv1.AgentMessage
			if err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, &out); err != nil {
				t.Fatalf("BoundedCodec.Unmarshal(%s) failed: %v", tc.name, err)
			}
		})
	}

	// 3. ControllerMessage new arms refused on 1.0 and accepted on 1.1.
	ctrlArms := []struct {
		name string
		msg  *controlv1.ControllerMessage
	}{
		{
			name: "set_disco_key_response",
			msg: &controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_SetDiscoKeyResponse{
					SetDiscoKeyResponse: &controlv1.SetDiscoKeyResponse{},
				},
			},
		},
		{
			name: "call_me_maybe_response",
			msg: &controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_CallMeMaybeResponse{
					CallMeMaybeResponse: &controlv1.CallMeMaybeResponse{},
				},
			},
		},
		{
			name: "call_me_maybe_hint",
			msg: &controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_CallMeMaybeHint{
					CallMeMaybeHint: &controlv1.CallMeMaybeHint{SourceNodeId: testPeerUUID},
				},
			},
		},
	}
	for _, tc := range ctrlArms {
		t.Run("ctrl_"+tc.name, func(t *testing.T) {
			raw := mustMarshal(t, tc.msg)
			if _, err := DecodeControllerMessageForVersion(raw, 0); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("1.0 DecodeControllerMessage accepted %s: %v", tc.name, err)
			}
			if err := ValidateControllerMessageForVersion(tc.msg, 0); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("1.0 ValidateControllerMessage accepted %s: %v", tc.name, err)
			}
			if _, err := DecodeControllerMessageForVersion(raw, 1); err != nil {
				t.Fatalf("1.1 DecodeControllerMessage rejected %s: %v", tc.name, err)
			}
			var out controlv1.ControllerMessage
			if err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, &out); err != nil {
				t.Fatalf("BoundedCodec.Unmarshal(%s) failed: %v", tc.name, err)
			}
		})
	}
}

func TestPeerView_DuplicateAndInvalidDiscoKeysRefused(t *testing.T) {
	const peer2UUID = "55555555-5555-4555-8555-555555555555"
	validKey := testValidDiscoKey(t, 0x42)

	// Invalid / low-order / wrong-length PeerView disco key refused on 1.1.
	badPeer := &controlv1.PeerView{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		DiscoPublicKey:      bytes.Repeat([]byte{0x42}, 31),
	}
	if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{badPeer}), 1); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("31-byte PeerView disco key err = %v, want ErrInvalidField", err)
	}
	for _, tc := range testLowOrderVectors(t) {
		p := proto.Clone(badPeer).(*controlv1.PeerView)
		p.DiscoPublicKey = tc.raw
		if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p}), 1); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("PeerView accepted %s: %v", tc.name, err)
		}
	}

	// Two peers with identical non-empty disco key refused in both snapshot and delta.
	p1 := &controlv1.PeerView{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		DiscoPublicKey:      validKey,
	}
	p2 := &controlv1.PeerView{
		NodeId:              peer2UUID,
		NodePublicKey:       bytes.Repeat([]byte{0x03}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.3/32", "fd12::3/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		DiscoPublicKey:      bytes.Clone(validKey),
	}
	if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p1, p2}), 1); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("snapshot with duplicate peer disco keys err = %v, want ErrInvalidField", err)
	}

	deltaDup := &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   1,
		NetworkId:       testNetworkUUID,
		RecipientNodeId: testNodeUUID,
		HistoryEpoch:    1,
		Seq:             2,
		BaseSeq:         1,
		PolicyRevision:  2,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{
				UpsertPeers: []*controlv1.PeerView{p1, p2},
			},
		},
	}
	if err := ValidateNetmapEnvelopeForVersion(deltaDup, 1); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("delta with duplicate peer disco keys err = %v, want ErrInvalidField", err)
	}

	// Two peers with empty disco keys are allowed.
	p1Empty := proto.Clone(p1).(*controlv1.PeerView)
	p1Empty.DiscoPublicKey = nil
	p2Empty := proto.Clone(p2).(*controlv1.PeerView)
	p2Empty.DiscoPublicKey = nil
	if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p1Empty, p2Empty}), 1); err != nil {
		t.Fatalf("snapshot with two empty peer disco keys rejected: %v", err)
	}

	// Two peers with distinct valid disco keys are allowed.
	p2Distinct := proto.Clone(p2).(*controlv1.PeerView)
	p2Distinct.DiscoPublicKey = testValidDiscoKey(t, 0x43)
	if err := ValidateNetmapEnvelopeForVersion(testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{p1, p2Distinct}), 1); err != nil {
		t.Fatalf("snapshot with distinct peer disco keys rejected: %v", err)
	}
}

func TestSetDiscoKeyAndCallMeMaybeValidatorsAndWireBounds(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	validKey := testValidDiscoKey(t, 0x42)

	// SetDiscoKeyRequest requires exactly 32 valid bytes.
	if err := ValidateSetDiscoKeyRequest(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil SetDiscoKeyRequest err = %v, want ErrMalformedMessage", err)
	}
	if err := ValidateSetDiscoKeyRequest(&controlv1.SetDiscoKeyRequest{}); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("empty SetDiscoKeyRequest err = %v, want ErrInvalidField", err)
	}
	for _, tc := range testLowOrderVectors(t) {
		if err := ValidateSetDiscoKeyRequest(&controlv1.SetDiscoKeyRequest{DiscoPublicKey: tc.raw}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("SetDiscoKeyRequest accepted %s: %v", tc.name, err)
		}
	}
	badSetUnknown := &controlv1.SetDiscoKeyRequest{DiscoPublicKey: validKey}
	badSetUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateSetDiscoKeyRequest(badSetUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field SetDiscoKeyRequest err = %v, want ErrMalformedMessage", err)
	}

	// Oversized field 1 inside SetDiscoKeyRequest refused at prescan.
	var overSet []byte
	overSet = protowire.AppendTag(overSet, 1, protowire.BytesType)
	overSet = protowire.AppendBytes(overSet, bytes.Repeat([]byte{0x42}, DiscoPublicKeySize+1))
	var wrappedOverSet []byte
	wrappedOverSet = protowire.AppendTag(wrappedOverSet, 7, protowire.BytesType)
	wrappedOverSet = protowire.AppendBytes(wrappedOverSet, overSet)
	if _, err := DecodeAgentMessageForVersion(wrappedOverSet, 1); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized SetDiscoKeyRequest field err = %v, want ErrMessageTooLarge", err)
	}

	// Duplicate singular 32-byte field 1 exceeds AgentMessage wrapper bound (64 B).
	var dupSet32 []byte
	dupSet32 = protowire.AppendTag(dupSet32, 1, protowire.BytesType)
	dupSet32 = protowire.AppendBytes(dupSet32, validKey)
	dupSet32 = protowire.AppendTag(dupSet32, 1, protowire.BytesType)
	dupSet32 = protowire.AppendBytes(dupSet32, testValidDiscoKey(t, 0x43))
	var wrappedDupSet32 []byte
	wrappedDupSet32 = protowire.AppendTag(wrappedDupSet32, 7, protowire.BytesType)
	wrappedDupSet32 = protowire.AppendBytes(wrappedDupSet32, dupSet32)
	if _, err := DecodeAgentMessageForVersion(wrappedDupSet32, 1); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("duplicate 32-byte SetDiscoKeyRequest.disco_public_key err = %v, want ErrMessageTooLarge", err)
	}

	// Duplicate singular short field 1 inside wrapper bound fails maxCount=1 at prescan.
	var dupSetShort []byte
	dupSetShort = protowire.AppendTag(dupSetShort, 1, protowire.BytesType)
	dupSetShort = protowire.AppendBytes(dupSetShort, []byte{0x42})
	dupSetShort = protowire.AppendTag(dupSetShort, 1, protowire.BytesType)
	dupSetShort = protowire.AppendBytes(dupSetShort, []byte{0x43})
	var wrappedDupSetShort []byte
	wrappedDupSetShort = protowire.AppendTag(wrappedDupSetShort, 7, protowire.BytesType)
	wrappedDupSetShort = protowire.AppendBytes(wrappedDupSetShort, dupSetShort)
	if _, err := DecodeAgentMessageForVersion(wrappedDupSetShort, 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("duplicate short SetDiscoKeyRequest.disco_public_key err = %v, want ErrMalformedMessage", err)
	}

	// Both SetDiscoKeyResponse answers survive the wire; CallMeMaybeResponse is empty.
	for _, accepted := range []bool{false, true} {
		raw, err := proto.Marshal(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetDiscoKeyResponse{
			SetDiscoKeyResponse: &controlv1.SetDiscoKeyResponse{Accepted: accepted},
		}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeControllerMessageForVersion(raw, 1)
		if err != nil || got.GetSetDiscoKeyResponse().GetAccepted() != accepted {
			t.Fatalf("accepted=%v decoded as %v, err %v", accepted, got, err)
		}
	}
	if err := ValidateSetDiscoKeyResponse(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil SetDiscoKeyResponse err = %v", err)
	}
	if err := ValidateCallMeMaybeResponse(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil CallMeMaybeResponse err = %v", err)
	}
	if _, err := DecodeControllerMessageForVersion([]byte{0x42, 0x02, 0x10, 0x01}, 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown SetDiscoKeyResponse field accepted: %v", err)
	}
	if _, err := DecodeControllerMessageForVersion([]byte{0x4a, 0x02, 0x08, 0x01}, 1); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("non-empty CallMeMaybeResponse accepted: %v", err)
	}

	// CallMeMaybeRequest and CallMeMaybeHint require canonical lowercase UUIDs.
	badUUIDs := []string{
		"",
		"33333333-3333-4333-8333-33333333333A",
		testPeerUUID[:35],
		testPeerUUID + "a",
		"not-a-uuid",
		" " + testPeerUUID,
	}
	for _, id := range badUUIDs {
		if err := ValidateCallMeMaybeRequest(&controlv1.CallMeMaybeRequest{TargetNodeId: id}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("CallMeMaybeRequest accepted %q: %v", id, err)
		}
		if err := ValidateCallMeMaybeHint(&controlv1.CallMeMaybeHint{SourceNodeId: id}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("CallMeMaybeHint accepted %q: %v", id, err)
		}
	}
	// Oversized CallMeMaybeRequest target_node_id and extra unknown field on Hint.
	var overCMM []byte
	overCMM = protowire.AppendTag(overCMM, 1, protowire.BytesType)
	overCMM = protowire.AppendString(overCMM, strings.Repeat("a", CanonicalUUIDLength+1))
	var wrappedOverCMM []byte
	wrappedOverCMM = protowire.AppendTag(wrappedOverCMM, 8, protowire.BytesType)
	wrappedOverCMM = protowire.AppendBytes(wrappedOverCMM, overCMM)
	if _, err := DecodeAgentMessageForVersion(wrappedOverCMM, 1); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized CallMeMaybeRequest field err = %v, want ErrMessageTooLarge", err)
	}

	hintUnknown := &controlv1.CallMeMaybeHint{SourceNodeId: testPeerUUID}
	hintUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateCallMeMaybeHint(hintUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field CallMeMaybeHint err = %v, want ErrMalformedMessage", err)
	}
}

func FuzzDecodeSetDiscoKeyRequest(f *testing.F) {
	validMsg := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_SetDiscoKey{
			SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: testValidDiscoKey(f, 0x42)},
		},
	}
	f.Add(mustMarshal(f, validMsg))
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_SetDiscoKey{
			SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: make([]byte, DiscoPublicKeySize)},
		},
	}))
	f.Add([]byte{0x3a, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if msg, err := DecodeAgentMessageForVersion(data, 0); err == nil {
			if msg.GetSetDiscoKey() != nil {
				t.Fatal("1.0 accepted set_disco_key")
			}
		}
		msg, err := DecodeAgentMessageForVersion(data, 1)
		if err != nil {
			return
		}
		if err := ValidateAgentMessageForVersion(msg, 1); err != nil {
			t.Fatalf("decoded 1.1 AgentMessage failed validation: %v", err)
		}
		if sdk := msg.GetSetDiscoKey(); sdk != nil {
			if err := ValidateDiscoPublicKey(sdk.GetDiscoPublicKey()); err != nil {
				t.Fatalf("decoded SetDiscoKeyRequest held invalid disco key: %v", err)
			}
		}
	})
}

func FuzzDecodeCallMeMaybe(f *testing.F) {
	reqRaw := mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_CallMeMaybeRequest{
			CallMeMaybeRequest: &controlv1.CallMeMaybeRequest{TargetNodeId: testPeerUUID},
		},
	})
	respRaw := mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_CallMeMaybeResponse{
			CallMeMaybeResponse: &controlv1.CallMeMaybeResponse{},
		},
	})
	hintRaw := mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_CallMeMaybeHint{
			CallMeMaybeHint: &controlv1.CallMeMaybeHint{SourceNodeId: testPeerUUID},
		},
	})
	f.Add(byte(0), reqRaw)
	f.Add(byte(1), respRaw)
	f.Add(byte(2), hintRaw)
	f.Add(byte(0), []byte{})
	f.Add(byte(1), []byte{0x4a, 0x02, 0x08, 0x01})
	f.Add(byte(2), []byte{0x52, 0x00})
	f.Fuzz(func(t *testing.T, arm byte, data []byte) {
		switch arm % 3 {
		case 0:
			if msg0, err := DecodeAgentMessageForVersion(data, 0); err == nil && msg0.GetCallMeMaybeRequest() != nil {
				t.Fatal("1.0 accepted call_me_maybe_request")
			}
			msg, err := DecodeAgentMessageForVersion(data, 1)
			if err != nil {
				return
			}
			if cmm := msg.GetCallMeMaybeRequest(); cmm != nil {
				if err := ValidateCanonicalUUID(cmm.GetTargetNodeId()); err != nil {
					t.Fatalf("accepted invalid target_node_id: %v", err)
				}
			}
		case 1, 2:
			if msg0, err := DecodeControllerMessageForVersion(data, 0); err == nil {
				if msg0.GetCallMeMaybeResponse() != nil || msg0.GetCallMeMaybeHint() != nil {
					t.Fatal("1.0 accepted call_me_maybe controller message")
				}
			}
			msg, err := DecodeControllerMessageForVersion(data, 1)
			if err != nil {
				return
			}
			if hint := msg.GetCallMeMaybeHint(); hint != nil {
				if err := ValidateCanonicalUUID(hint.GetSourceNodeId()); err != nil {
					t.Fatalf("accepted invalid source_node_id: %v", err)
				}
			}
		}
	})
}

func FuzzDecodePeerView(f *testing.F) {
	peerWithKey := &controlv1.PeerView{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
		DiscoPublicKey:      testValidDiscoKey(f, 0x42),
	}
	f.Add(mustMarshal(f, testEnvelopeWithPeerDisco(1, []*controlv1.PeerView{peerWithKey})))
	f.Add(mustMarshal(f, testEnvelopeWithPeerDisco(0, []*controlv1.PeerView{{
		NodeId:              testPeerUUID,
		NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
		AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodeKeyExpiresUnixS: 1780000000,
	}})))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		env0, err0 := DecodeNetmapEnvelopeForVersion(data, 0)
		if err0 == nil {
			for _, p := range env0.GetSnapshot().GetPeers() {
				if len(p.GetDiscoPublicKey()) != 0 {
					t.Fatal("1.0 decoded PeerView.disco_public_key")
				}
			}
		}
		env1, err1 := DecodeNetmapEnvelopeForVersion(data, 1)
		if err1 != nil {
			return
		}
		if err := ValidateNetmapEnvelopeForVersion(env1, 1); err != nil {
			t.Fatalf("decoded 1.1 envelope failed validation: %v", err)
		}
	})
}
