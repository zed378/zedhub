package controlproto

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	testNetworkUUID = "11111111-1111-4111-8111-111111111111"
	testNodeUUID    = "22222222-2222-4222-8222-222222222222"
	testPeerUUID    = "33333333-3333-4333-8333-333333333333"
	testGrantUUID   = "44444444-4444-4444-8444-444444444444"
)

// AB-04: fixture encoding failures must not turn negative tests into tests of
// empty input or silently remove valid seeds from a parser's fuzz corpus.
func mustMarshal(t testing.TB, msg proto.Message) []byte {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal("cannot marshal synthetic protocol fixture")
	}
	return raw
}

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
	emptyRaw := mustMarshal(t, &controlv1.AgentMessage{})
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
	rawBadNode := mustMarshal(t, badNodeID)
	if _, err := DecodeAgentMessage(rawBadNode); err == nil {
		t.Fatal("ENROLL with non-empty node_id accepted")
	}

	// Oversized preauth_key > 128 bytes must fail (ADR-072).
	badKey := proto.Clone(validEnroll).(*controlv1.AgentMessage)
	badKey.GetEnroll().PreauthKey = []byte("zhpa_" + strings.Repeat("A", 130))
	rawBadKey := mustMarshal(t, badKey)
	if _, err := DecodeAgentMessage(rawBadKey); err == nil {
		t.Fatal("oversized preauth_key accepted")
	}

	// Non-canonical preauth_key must fail without normalization (ADR-072).
	badKeyForm := proto.Clone(validEnroll).(*controlv1.AgentMessage)
	badKeyForm.GetEnroll().PreauthKey = []byte(key.WireValue() + "=")
	rawBadForm := mustMarshal(t, badKeyForm)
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
	raw50 := mustMarshal(t, snap)
	if _, err := DecodeNetmapEnvelope(raw50); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("50 peers err = %v, want ErrCollectionLimit", err)
	}

	// Oversized delta > 256 KiB must fail with ErrDeltaTooLarge.
	var wireDelta []byte
	wireDelta = protowire.AppendTag(wireDelta, 11, protowire.BytesType)
	wireDelta = protowire.AppendBytes(wireDelta, make([]byte, MaxSerializedDeltaBytes+1))
	if _, err := DecodeNetmapEnvelope(wireDelta); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("oversize delta err = %v, want ErrDeltaTooLarge", err)
	}
}

func TestADR090_StrictNetmapBoundsAndRepeatedFields(t *testing.T) {
	// Repeated singular field on wire must be rejected by prescan.
	var dupSeq []byte
	dupSeq = protowire.AppendTag(dupSeq, 1, protowire.VarintType)
	dupSeq = protowire.AppendVarint(dupSeq, 1)
	dupSeq = protowire.AppendTag(dupSeq, 1, protowire.VarintType)
	dupSeq = protowire.AppendVarint(dupSeq, 1)
	if _, err := DecodeNetmapEnvelope(dupSeq); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("repeated singular wire field err = %v, want ErrMalformedMessage", err)
	}

	// Valid strict P1 snapshot passes ValidateStrictP1NetmapEnvelope.
	validStrict := &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     0,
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
			},
		},
	}
	if err := ValidateStrictP1NetmapEnvelope(validStrict); err != nil {
		t.Fatalf("valid strict P1 envelope rejected: %v", err)
	}

	// Reject > 1 endpoint, zone ID endpoint, and 0 port endpoint.
	badEP := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
	badEP.GetSnapshot().Peers[0].Endpoints = []string{"198.51.100.2:51820", "198.51.100.3:51820"}
	if err := ValidateStrictP1NetmapEnvelope(badEP); !errors.Is(err, ErrCollectionLimit) {
		t.Fatalf("2 endpoints err = %v, want ErrCollectionLimit", err)
	}
	for _, ep := range []string{"[fe80::1%eth0]:51820", "198.51.100.2:0", "0.0.0.0:51820", "not-an-endpoint"} {
		bad := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
		bad.GetSnapshot().Peers[0].Endpoints = []string{ep}
		if err := ValidateStrictP1NetmapEnvelope(bad); err == nil {
			t.Fatalf("accepted invalid endpoint %q", ep)
		}
	}

	// Reject missing IPv6 (non-dual-stack) in strict P1 mode.
	singleStack := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
	singleStack.GetSnapshot().Self.Addresses = []string{"100.64.0.1/32"}
	if err := ValidateStrictP1NetmapEnvelope(singleStack); err == nil {
		t.Fatal("accepted single-stack self in strict P1 mode")
	}

	// Reject duplicate peer or duplicate grant or lease > 24h or lease > not_after - 5m.
	dupPeer := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
	dupPeer.GetSnapshot().Peers = append(dupPeer.GetSnapshot().Peers, proto.Clone(dupPeer.GetSnapshot().Peers[0]).(*controlv1.PeerView))
	if err := ValidateStrictP1NetmapEnvelope(dupPeer); err == nil {
		t.Fatal("accepted duplicate peer in strict P1 mode")
	}

	overLease := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
	overLease.LeaseExpiresUnixS = overLease.LeaseIssuedUnixS + 24*60*60 + 1
	overLease.GetSnapshot().Self.NodeKeyExpiresUnixS = overLease.LeaseExpiresUnixS + 600
	if err := ValidateStrictP1NetmapEnvelope(overLease); err == nil {
		t.Fatal("accepted > 24h snapshot lease")
	}

	overKey := proto.Clone(validStrict).(*controlv1.NetmapEnvelope)
	overKey.LeaseExpiresUnixS = overKey.GetSnapshot().GetSelf().GetNodeKeyExpiresUnixS() - 299
	if err := ValidateStrictP1NetmapEnvelope(overKey); err == nil {
		t.Fatal("accepted snapshot lease within 5m of node key expiry")
	}
}

func FuzzDecodeAgentMessage(f *testing.F) {
	helloRaw := mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	})
	f.Add(helloRaw)
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_SetDiscoKey{
			SetDiscoKey: &controlv1.SetDiscoKeyRequest{DiscoPublicKey: bytes.Repeat([]byte{0x42}, DiscoPublicKeySize)},
		},
	}))
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_CallMeMaybeRequest{
			CallMeMaybeRequest: &controlv1.CallMeMaybeRequest{TargetNodeId: testPeerUUID},
		},
	}))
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
	f.Add(mustMarshal(f, wrappedPolicy(policySnapshot())))
	f.Add(mustMarshal(f, wrappedPolicy(policyDelta())))
	helloRaw := mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Hello{
			Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 0},
		},
	})
	f.Add(helloRaw)
	keepaliveRaw := mustMarshal(f, &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}})
	f.Add(keepaliveRaw)
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_SetDiscoKeyResponse{
			SetDiscoKeyResponse: &controlv1.SetDiscoKeyResponse{},
		},
	}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_CallMeMaybeResponse{
			CallMeMaybeResponse: &controlv1.CallMeMaybeResponse{},
		},
	}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_CallMeMaybeHint{
			CallMeMaybeHint: &controlv1.CallMeMaybeHint{SourceNodeId: testPeerUUID},
		},
	}))
	f.Add([]byte{0x32, 0x00, 0x2a, 0x00}) // Keepalive and netmap oneof arms together.
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x00})
	f.Add(append([]byte{0x7a, 0x80, 0x80, 0x40}, make([]byte, 1<<20)...)) // Oversized unknown field.
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, minor := range []uint32{0, 1, 2} {
			msg, err := DecodeControllerMessageForVersion(data, minor)
			if err == nil && ValidateControllerMessageForVersion(msg, minor) != nil {
				t.Fatal("decoded controller message failed validation")
			}
		}
	})
}

func FuzzDecodeSubscribeNetmapRequest(f *testing.F) {
	valid := mustMarshal(f, &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0, AcceptsKeepalive: true})
	f.Add(valid)
	f.Add([]byte{0x28, 0x01}) // accepts_keepalive=true with default version.
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x01}) // Unknown field.
	f.Add(make([]byte, MaxControlMessageBytes+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeSubscribeNetmapRequest(data)
		if len(data) > MaxControlMessageBytes && !errors.Is(err, ErrMessageTooLarge) {
			t.Fatal("subscribe request size bound bypassed")
		}
		if err == nil {
			if err := ValidateSubscribeNetmapRequest(req); err != nil {
				t.Fatalf("decoded SubscribeNetmapRequest failed validation: %v", err)
			}
		}
	})
}

func TestKeepaliveAndSubscribeWireBounds(t *testing.T) {
	raw, err := proto.Marshal(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeControllerMessage(raw); err != nil {
		t.Fatalf("valid empty keepalive rejected: %v", err)
	}
	// Field 1 inside Keepalive is unknown and must be rejected by the pre-scan.
	if _, err := DecodeControllerMessage([]byte{0x32, 0x02, 0x08, 0x01}); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown keepalive field accepted: %v", err)
	}
	if _, err := DecodeControllerMessage(append([]byte{0x32, 0x00}, make([]byte, MaxControlMessageBytes)...)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("oversized controller message accepted: %v", err)
	}
	sub, err := proto.Marshal(&controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, AcceptsKeepalive: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSubscribeNetmapRequest(sub)
	if err != nil || !got.AcceptsKeepalive {
		t.Fatalf("keepalive opt-in failed decode: req=%v err=%v", got, err)
	}
}

// AB-04, ADR-139: malformed keepalives must fail at both decoder entry points;
// a fuzz seed alone does not assert rejection of these particular wire forms.
func TestAB04KeepaliveRejectsMalformedWire(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"duplicate_keepalive", []byte{0x32, 0x00, 0x32, 0x00}},
		{"keepalive_then_hello", []byte{0x32, 0x00, 0x0a, 0x02, 0x08, 0x01}},
		{"hello_then_keepalive", []byte{0x0a, 0x02, 0x08, 0x01, 0x32, 0x00}},
		{"unknown_payload_field", []byte{0x32, 0x02, 0x08, 0x01}},
		{"truncated_length", []byte{0x32, 0x80}},
		{"truncated_payload", []byte{0x32, 0x02, 0x08}},
		{"wrong_wire_type", []byte{0x30, 0x00}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg, err := DecodeControllerMessage(tc.raw); !errors.Is(err, ErrMalformedMessage) || msg != nil {
				t.Fatal("malformed keepalive exposed a decoded controller message")
			}
			var target controlv1.ControllerMessage
			buffers := mem.BufferSlice{mem.SliceBuffer(tc.raw[:1]), mem.SliceBuffer(tc.raw[1:])}
			if err := (BoundedCodec{}).Unmarshal(buffers, &target); !errors.Is(err, ErrMalformedMessage) {
				t.Fatalf("codec accepted malformed keepalive: %v", err)
			}
			if target.Payload != nil {
				t.Fatal("malformed keepalive populated codec target")
			}
		})
	}
}

func FuzzDecodeNetmapEnvelope(f *testing.F) {
	f.Add(mustMarshal(f, policySnapshot()))
	f.Add(mustMarshal(f, policyDelta()))
	snapRaw := mustMarshal(f, &controlv1.NetmapEnvelope{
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
	f.Add(mustMarshal(f, &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   1,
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
				Peers: []*controlv1.PeerView{
					{
						NodeId:         testPeerUUID,
						NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
						AllowedIps:     []string{"100.64.0.2/32"},
						LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						DiscoPublicKey: bytes.Repeat([]byte{0x42}, DiscoPublicKeySize),
					},
				},
			},
		},
	}))
	f.Add([]byte{})
	f.Add([]byte{0x5a, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, minor := range []uint32{0, 1, 2} {
			env, err := DecodeNetmapEnvelopeForVersion(data, minor)
			if err == nil && ValidateNetmapEnvelopeForVersion(env, minor) != nil {
				t.Fatal("decoded envelope failed validation")
			}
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

func TestValidateHostAddressSetAndEndpointBoundaries(t *testing.T) {
	if err := validateHostAddressSet(nil, false); err == nil {
		t.Fatal("accepted empty address slice")
	}
	for _, bad := range [][]string{
		{"0.0.0.0/32"},
		{"::/128"},
		{"224.0.0.1/32"},
		{"ff02::1/128"},
		{"::ffff:100.64.0.1/128"},
		{"100.64.0.0/24"},
		{"0.0.0.0/0"},
		{"::/0"},
		{"fd12::/64"},
		{"fe80::1%eth0/128"},
		{"100.64.0.1/32", "100.64.0.2/32"},
		{"fd12::1/128", "fd12::2/128"},
		{""},
		{strings.Repeat("1", MaxCIDRStringBytes+1)},
	} {
		if err := validateHostAddressSet(bad, false); err == nil {
			t.Fatalf("validateHostAddressSet(%v) unexpectedly succeeded", bad)
		}
	}
	if err := validateHostAddressSet([]string{"100.64.0.1/32", "fd12::1/128"}, true); err != nil {
		t.Fatalf("valid dual-stack host set rejected: %v", err)
	}

	for _, badEP := range []string{
		"",
		"198.51.100.2:0",
		"0.0.0.0:51820",
		"[::]:51820",
		"224.0.0.1:51820",
		"[ff02::1]:51820",
		"[::ffff:198.51.100.2]:51820",
		"[fe80::1%eth0]:51820",
		"example.com:51820",
	} {
		if err := ValidateEndpoint(badEP); err == nil {
			t.Fatalf("ValidateEndpoint(%q) unexpectedly succeeded", badEP)
		}
	}
	for _, goodEP := range []string{"198.51.100.2:51820", "[2001:db8::1]:51820"} {
		if err := ValidateEndpoint(goodEP); err != nil {
			t.Fatalf("ValidateEndpoint(%q) failed: %v", goodEP, err)
		}
	}
}

func TestValidateStrictP1NetmapEnvelopeBoundaries(t *testing.T) {
	base := func() *controlv1.NetmapEnvelope {
		return &controlv1.NetmapEnvelope{
			ProtocolMajor:     1,
			ProtocolMinor:     0,
			NetworkId:         testNetworkUUID,
			RecipientNodeId:   testNodeUUID,
			HistoryEpoch:      1,
			Seq:               1,
			BaseSeq:           0,
			PolicyRevision:    1,
			LeaseIssuedUnixS:  1000,
			LeaseExpiresUnixS: 2000,
			Payload: &controlv1.NetmapEnvelope_Snapshot{
				Snapshot: &controlv1.NetmapSnapshot{
					Self: &controlv1.SelfNode{
						NodeId:              testNodeUUID,
						NetworkId:           testNetworkUUID,
						LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
						NodePublicKey:       bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
						Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
						NodeKeyExpiresUnixS: 5000,
					},
					Peers: []*controlv1.PeerView{
						{
							NodeId:              testPeerUUID,
							NodePublicKey:       bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
							AllowedIps:          []string{"100.64.0.2/32", "fd12::2/128"},
							LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
							NodeKeyExpiresUnixS: 5000,
						},
					},
					InboundGrants: []*controlv1.InboundEchoGrant{
						{
							GrantId:      testGrantUUID,
							SourceNodeId: testPeerUUID,
							SourceIps:    []string{"100.64.0.2/32", "fd12::2/128"},
						},
					},
				},
			},
		}
	}

	// Int64 underflow guard on NodeKeyExpiresUnixS (AB-04, AB-13).
	for _, exp := range []int64{math.MinInt64, -1, 0, 300} {
		env := base()
		env.GetSnapshot().GetSelf().NodeKeyExpiresUnixS = exp
		if err := ValidateStrictP1NetmapEnvelope(env); err == nil {
			t.Fatalf("accepted NodeKeyExpiresUnixS=%d", exp)
		}
	}

	// Snapshot with PolicyRevision=0, self in peers, non-active peer, absent grant peer, or mismatched grant IPs.
	zeroRev := base()
	zeroRev.PolicyRevision = 0
	if err := ValidateStrictP1NetmapEnvelope(zeroRev); err == nil {
		t.Fatal("accepted PolicyRevision=0")
	}

	selfInPeers := base()
	selfInPeers.GetSnapshot().Peers[0].NodeId = testNodeUUID
	if err := ValidateStrictP1NetmapEnvelope(selfInPeers); err == nil {
		t.Fatal("accepted self inside peers")
	}

	inactivePeer := base()
	inactivePeer.GetSnapshot().Peers[0].LifecycleState = controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
	if err := ValidateStrictP1NetmapEnvelope(inactivePeer); err == nil {
		t.Fatal("accepted non-ACTIVE peer in P1")
	}

	absentGrantPeer := base()
	absentGrantPeer.GetSnapshot().InboundGrants[0].SourceNodeId = "55555555-5555-4555-8555-555555555555"
	if err := ValidateStrictP1NetmapEnvelope(absentGrantPeer); err == nil {
		t.Fatal("accepted grant referencing absent peer")
	}

	mismatchGrantIP := base()
	mismatchGrantIP.GetSnapshot().InboundGrants[0].SourceIps = []string{"100.64.0.99/32", "fd12::2/128"}
	if err := ValidateStrictP1NetmapEnvelope(mismatchGrantIP); err == nil {
		t.Fatal("accepted grant with source_ips mismatching peer allowed_ips")
	}

	// Delta validation boundaries.
	deltaBase := func() *controlv1.NetmapEnvelope {
		return &controlv1.NetmapEnvelope{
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
					RemovePeerIds: []string{testPeerUUID},
					FilterUpdate:  &controlv1.InboundFilterUpdate{ReplaceAll: true},
				},
			},
		}
	}
	if err := ValidateStrictP1NetmapEnvelope(deltaBase()); err != nil {
		t.Fatalf("valid strict delta rejected: %v", err)
	}

	maxBaseSeq := deltaBase()
	maxBaseSeq.BaseSeq = math.MaxUint64
	maxBaseSeq.Seq = 1
	if err := ValidateStrictP1NetmapEnvelope(maxBaseSeq); err == nil {
		t.Fatal("accepted BaseSeq=MaxUint64")
	}

	deltaLease := deltaBase()
	deltaLease.LeaseIssuedUnixS = 1000
	if err := ValidateStrictP1NetmapEnvelope(deltaLease); err == nil {
		t.Fatal("accepted delta with lease timestamp")
	}

	noReplaceAll := deltaBase()
	noReplaceAll.GetDelta().GetFilterUpdate().ReplaceAll = false
	if err := ValidateStrictP1NetmapEnvelope(noReplaceAll); err == nil {
		t.Fatal("accepted delta with replace_all=false")
	}

	overlapUpsertRemove := deltaBase()
	overlapUpsertRemove.GetDelta().UpsertPeers = []*controlv1.PeerView{
		{
			NodeId:         testPeerUUID,
			NodePublicKey:  bytes.Repeat([]byte{0x02}, WireGuardPublicKeySize),
			AllowedIps:     []string{"100.64.0.2/32", "fd12::2/128"},
			LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		},
	}
	if err := ValidateStrictP1NetmapEnvelope(overlapUpsertRemove); err == nil {
		t.Fatal("accepted delta with peer in both upsert and remove")
	}
}

func TestBoundedCodecMarshalUnmarshalAndBounds(t *testing.T) {
	codec := BoundedCodec{}
	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:     1,
		ProtocolMinor:     0,
		NetworkId:         testNetworkUUID,
		RecipientNodeId:   testNodeUUID,
		HistoryEpoch:      1,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    1,
		LeaseIssuedUnixS:  1000,
		LeaseExpiresUnixS: 2000,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:              testNodeUUID,
					NetworkId:           testNetworkUUID,
					LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:       bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
					Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
					NodeKeyExpiresUnixS: 5000,
				},
			},
		},
	}
	msg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: env},
	}
	bufs, err := codec.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal valid netmap: %v", err)
	}
	var out controlv1.ControllerMessage
	if err := codec.Unmarshal(bufs, &out); err != nil {
		t.Fatalf("Unmarshal valid netmap: %v", err)
	}
	raw := bufs.Materialize()
	for cut := 1; cut < len(raw); cut++ {
		got, err := DecodeControllerMessage(raw[:cut])
		if got != nil || !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("netmap cut at %d/%d: message present=%t, err=%v", cut, len(raw), got != nil, err)
		}
	}

	// Reject >256 KiB NetmapDelta inside ControllerMessage.
	var overDelta []byte
	overDelta = protowire.AppendTag(overDelta, 11, protowire.BytesType)
	overDelta = protowire.AppendBytes(overDelta, make([]byte, MaxSerializedDeltaBytes+1))
	var wrapped []byte
	wrapped = protowire.AppendTag(wrapped, 5, protowire.BytesType)
	wrapped = protowire.AppendBytes(wrapped, overDelta)
	var outOver controlv1.ControllerMessage
	if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(wrapped)}, &outOver); !errors.Is(err, ErrDeltaTooLarge) {
		t.Fatalf("Unmarshal oversized wrapped delta err = %v, want ErrDeltaTooLarge", err)
	}
}

func TestValidateVersionHelloResponseRejectsInvalidOffer(t *testing.T) {
	validResp := &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: 0}

	invalidOfferZeroMajor := &controlv1.VersionHelloRequest{
		MinimumMajor: 0,
		MaximumMajor: 1,
		MinimumMinor: 0,
		MaximumMinor: 0,
	}
	if _, err := ValidateVersionHelloResponse(invalidOfferZeroMajor, validResp); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("zero minimum_major offer err = %v, want ErrUnsupportedVersion", err)
	}

	offerWithUnknown := &controlv1.VersionHelloRequest{
		MinimumMajor: 1,
		MaximumMajor: 1,
		MinimumMinor: 0,
		MaximumMinor: 0,
	}
	offerWithUnknown.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	if _, err := ValidateVersionHelloResponse(offerWithUnknown, validResp); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field on offer err = %v, want ErrMalformedMessage", err)
	}
}

func TestDecodeIntoResetsTargetOnValidationFailure(t *testing.T) {
	badAgentRaw := mustMarshal(t, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{
				MinimumMajor: 2,
				MaximumMajor: 2,
			},
		},
	})
	var agentTarget controlv1.AgentMessage
	if err := DecodeAgentMessageInto(badAgentRaw, &agentTarget); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("DecodeAgentMessageInto unsupported hello err = %v, want ErrUnsupportedVersion", err)
	}
	if agentTarget.GetPayload() != nil {
		t.Fatal("DecodeAgentMessageInto left rejected payload populated in target")
	}

	badCtrlRaw := mustMarshal(t, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Hello{
			Hello: &controlv1.VersionHelloResponse{
				SelectedMajor: 2,
				SelectedMinor: 0,
			},
		},
	})
	var ctrlTarget controlv1.ControllerMessage
	if err := DecodeControllerMessageInto(badCtrlRaw, &ctrlTarget); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("DecodeControllerMessageInto unsupported hello err = %v, want ErrUnsupportedVersion", err)
	}
	if ctrlTarget.GetPayload() != nil {
		t.Fatal("DecodeControllerMessageInto left rejected payload populated in target")
	}

	var codecTarget controlv1.ControllerMessage
	if err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(badCtrlRaw)}, &codecTarget); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("BoundedCodec.Unmarshal unsupported hello err = %v, want ErrUnsupportedVersion", err)
	}
	if codecTarget.GetPayload() != nil {
		t.Fatal("BoundedCodec.Unmarshal left rejected payload populated in target")
	}

	badEnvRaw := mustMarshal(t, &controlv1.NetmapEnvelope{
		ProtocolMajor:     2,
		ProtocolMinor:     0,
		NetworkId:         testNetworkUUID,
		RecipientNodeId:   testNodeUUID,
		HistoryEpoch:      1,
		Seq:               1,
		PolicyRevision:    1,
		LeaseIssuedUnixS:  1000,
		LeaseExpiresUnixS: 2000,
	})
	var envTarget controlv1.NetmapEnvelope
	if err := DecodeNetmapEnvelopeInto(badEnvRaw, &envTarget); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("DecodeNetmapEnvelopeInto unsupported version err = %v, want ErrUnsupportedVersion", err)
	}
	if envTarget.GetProtocolMajor() != 0 || envTarget.GetNetworkId() != "" {
		t.Fatal("DecodeNetmapEnvelopeInto left rejected fields populated in target")
	}
}

func TestPrescanRejectsRepeatedSingularControlFields(t *testing.T) {
	// Duplicate singular selected_major (field 1) inside VersionHelloResponse.
	var dupResp []byte
	dupResp = protowire.AppendTag(dupResp, 1, protowire.VarintType)
	dupResp = protowire.AppendVarint(dupResp, 2)
	dupResp = protowire.AppendTag(dupResp, 1, protowire.VarintType)
	dupResp = protowire.AppendVarint(dupResp, 1)
	dupResp = protowire.AppendTag(dupResp, 2, protowire.VarintType)
	dupResp = protowire.AppendVarint(dupResp, 0)
	var ctrlDupResp []byte
	ctrlDupResp = protowire.AppendTag(ctrlDupResp, 1, protowire.BytesType)
	ctrlDupResp = protowire.AppendBytes(ctrlDupResp, dupResp)
	if _, err := DecodeControllerMessage(ctrlDupResp); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("duplicate VersionHelloResponse.selected_major err = %v, want ErrMalformedMessage", err)
	}

	// Duplicate singular accepts_keepalive (field 5) inside SubscribeNetmapRequest.
	var dupSub []byte
	dupSub = protowire.AppendTag(dupSub, 1, protowire.VarintType)
	dupSub = protowire.AppendVarint(dupSub, 1)
	dupSub = protowire.AppendTag(dupSub, 2, protowire.VarintType)
	dupSub = protowire.AppendVarint(dupSub, 0)
	dupSub = protowire.AppendTag(dupSub, 5, protowire.VarintType)
	dupSub = protowire.AppendVarint(dupSub, 0)
	dupSub = protowire.AppendTag(dupSub, 5, protowire.VarintType)
	dupSub = protowire.AppendVarint(dupSub, 1)
	var agentDupSub []byte
	agentDupSub = protowire.AppendTag(agentDupSub, 5, protowire.BytesType)
	agentDupSub = protowire.AppendBytes(agentDupSub, dupSub)
	if _, err := DecodeAgentMessage(agentDupSub); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("duplicate SubscribeNetmapRequest.accepts_keepalive err = %v, want ErrMalformedMessage", err)
	}

	// Duplicate singular preauth_key (field 2) inside EnrollRequest.
	validProof := mustMarshal(t, &controlv1.ProveMachineChallengeRequest{
		AttemptId:        bytes.Repeat([]byte{0x01}, AttemptIDSize),
		MachinePublicKey: bytes.Repeat([]byte{0x02}, Ed25519PublicKeySize),
		Signature:        bytes.Repeat([]byte{0x03}, Ed25519SignatureSize),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkId:        testNetworkUUID,
		SelectedMajor:    1,
		SelectedMinor:    0,
	})
	var dupEnroll []byte
	dupEnroll = protowire.AppendTag(dupEnroll, 1, protowire.BytesType)
	dupEnroll = protowire.AppendBytes(dupEnroll, validProof)
	dupEnroll = protowire.AppendTag(dupEnroll, 2, protowire.BytesType)
	dupEnroll = protowire.AppendBytes(dupEnroll, []byte("zhpa_bad_first_key"))
	dupEnroll = protowire.AppendTag(dupEnroll, 2, protowire.BytesType)
	dupEnroll = protowire.AppendBytes(dupEnroll, []byte("zhpa_valid_second_key"))
	var agentDupEnroll []byte
	agentDupEnroll = protowire.AppendTag(agentDupEnroll, 4, protowire.BytesType)
	agentDupEnroll = protowire.AppendBytes(agentDupEnroll, dupEnroll)
	if _, err := DecodeAgentMessage(agentDupEnroll); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("duplicate EnrollRequest.preauth_key err = %v, want ErrMalformedMessage", err)
	}
}

func TestDirectValidatorsRejectUnknownFields(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)

	self := &controlv1.SelfNode{
		NodeId:              testNodeUUID,
		NetworkId:           testNetworkUUID,
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodePublicKey:       bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
		Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
		NodeKeyExpiresUnixS: 5000,
	}
	self.ProtoReflect().SetUnknown(unknown)
	if err := ValidateSelfNode(self); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("ValidateSelfNode unknown field err = %v, want ErrMalformedMessage", err)
	}

	snap := &controlv1.NetmapSnapshot{
		Self: &controlv1.SelfNode{
			NodeId:              testNodeUUID,
			NetworkId:           testNetworkUUID,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodePublicKey:       bytes.Repeat([]byte{0x01}, WireGuardPublicKeySize),
			Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
			NodeKeyExpiresUnixS: 5000,
		},
	}
	snap.ProtoReflect().SetUnknown(unknown)
	if err := ValidateStrictP1Snapshot(snap, testNetworkUUID, testNodeUUID); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("ValidateStrictP1Snapshot unknown field err = %v, want ErrMalformedMessage", err)
	}

	issueReq := &controlv1.IssueMachineChallengeRequest{
		MachinePublicKey: bytes.Repeat([]byte{0x02}, Ed25519PublicKeySize),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkId:        testNetworkUUID,
	}
	issueReq.ProtoReflect().SetUnknown(unknown)
	if err := ValidateIssueMachineChallengeRequest(issueReq); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("ValidateIssueMachineChallengeRequest unknown field err = %v, want ErrMalformedMessage", err)
	}

	ch := &controlv1.MachineChallenge{
		Nonce:               bytes.Repeat([]byte{0x01}, NonceSize),
		AttemptId:           bytes.Repeat([]byte{0x02}, AttemptIDSize),
		ControllerBootEpoch: bytes.Repeat([]byte{0x03}, BootEpochSize),
		ControllerId:        "ctrl-1",
		SelectedMajor:       1,
		SelectedMinor:       0,
	}
	ch.ProtoReflect().SetUnknown(unknown)
	if err := ValidateMachineChallenge(ch); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("ValidateMachineChallenge unknown field err = %v, want ErrMalformedMessage", err)
	}
}
