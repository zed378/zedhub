package controlproto

import (
	"bytes"
	"errors"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func testRotateRequest(t testing.TB) *controlv1.RotateNodeKeyRequest {
	t.Helper()
	return &controlv1.RotateNodeKeyRequest{
		NewNodePublicKey:  testValidDiscoKey(t, 0x41),
		NewDiscoPublicKey: testValidDiscoKey(t, 0x42),
	}
}

func testRotateSelfNode(t testing.TB) *controlv1.SelfNode {
	t.Helper()
	return &controlv1.SelfNode{
		NodeId:              testNodeUUID,
		NetworkId:           testNetworkUUID,
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodePublicKey:       testValidDiscoKey(t, 0x41),
		Addresses:           []string{"100.64.0.1/32", "fd12::1/128"},
		NodeKeyExpiresUnixS: 1780000000,
	}
}

func TestRotateNodeKey_RoundTripAndVersionGate(t *testing.T) {
	codec := BoundedCodec{}
	reqMsg := &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RotateNodeKey{
			RotateNodeKey: testRotateRequest(t),
		},
	}
	respMsg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
			RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{
				Self: testRotateSelfNode(t),
			},
		},
	}

	reqBufs, err := codec.Marshal(reqMsg)
	if err != nil {
		t.Fatalf("BoundedCodec.Marshal(rotate request): %v", err)
	}
	var gotReq controlv1.AgentMessage
	if err := codec.Unmarshal(reqBufs, &gotReq); err != nil {
		t.Fatalf("BoundedCodec.Unmarshal(rotate request): %v", err)
	}
	if !proto.Equal(&gotReq, reqMsg) {
		t.Fatalf("rotate request round trip mismatch: got %v, want %v", &gotReq, reqMsg)
	}
	reqRaw := reqBufs.Materialize()
	if _, err := DecodeAgentMessageForVersion(reqRaw, 3); err != nil {
		t.Fatalf("1.3 DecodeAgentMessage rejected rotate request: %v", err)
	}

	respBufs, err := codec.Marshal(respMsg)
	if err != nil {
		t.Fatalf("BoundedCodec.Marshal(rotate response): %v", err)
	}
	var gotResp controlv1.ControllerMessage
	if err := codec.Unmarshal(respBufs, &gotResp); err != nil {
		t.Fatalf("BoundedCodec.Unmarshal(rotate response): %v", err)
	}
	if !proto.Equal(&gotResp, respMsg) {
		t.Fatalf("rotate response round trip mismatch: got %v, want %v", &gotResp, respMsg)
	}
	respRaw := respBufs.Materialize()
	if _, err := DecodeControllerMessageForVersion(respRaw, 3); err != nil {
		t.Fatalf("1.3 DecodeControllerMessage rejected rotate response: %v", err)
	}

	// ADR-208: RotateNodeKey requires protocol 1.3 in both directions.
	for _, minor := range []uint32{0, 1, 2} {
		if _, err := DecodeAgentMessageForVersion(reqRaw, minor); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("1.%d DecodeAgentMessage accepted rotate request: %v", minor, err)
		}
		if err := ValidateAgentMessageForVersion(reqMsg, minor); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("1.%d ValidateAgentMessage accepted rotate request: %v", minor, err)
		}
		if _, err := DecodeControllerMessageForVersion(respRaw, minor); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("1.%d DecodeControllerMessage accepted rotate response: %v", minor, err)
		}
		if err := ValidateControllerMessageForVersion(respMsg, minor); !errors.Is(err, ErrMalformedMessage) {
			t.Fatalf("1.%d ValidateControllerMessage accepted rotate response: %v", minor, err)
		}
	}
}

func TestRotateNodeKey_ValidationAndWireBounds(t *testing.T) {
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	validNode := testValidDiscoKey(t, 0x41)
	validDisco := testValidDiscoKey(t, 0x42)

	if err := ValidateRotateNodeKeyRequest(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil request err = %v, want ErrMalformedMessage", err)
	}
	reqUnknown := testRotateRequest(t)
	reqUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRotateNodeKeyRequest(reqUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field request err = %v, want ErrMalformedMessage", err)
	}

	// Equal node and disco keys must be refused.
	sameKey := &controlv1.RotateNodeKeyRequest{
		NewNodePublicKey:  bytes.Clone(validNode),
		NewDiscoPublicKey: bytes.Clone(validNode),
	}
	if err := ValidateRotateNodeKeyRequest(sameKey); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("equal keys err = %v, want ErrInvalidField", err)
	}

	// Empty, 31-byte, and 33-byte keys are rejected for both fields.
	for _, length := range []int{0, 31, 33} {
		bad := bytes.Repeat([]byte{0x43}, length)
		if err := ValidateRotateNodeKeyRequest(&controlv1.RotateNodeKeyRequest{
			NewNodePublicKey:  bad,
			NewDiscoPublicKey: validDisco,
		}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("node key length %d err = %v, want ErrInvalidField", length, err)
		}
		if err := ValidateRotateNodeKeyRequest(&controlv1.RotateNodeKeyRequest{
			NewNodePublicKey:  validNode,
			NewDiscoPublicKey: bad,
		}); !errors.Is(err, ErrInvalidField) {
			t.Fatalf("disco key length %d err = %v, want ErrInvalidField", length, err)
		}
	}

	// Oversized 33-byte keys must also fail at wire prescan before allocation.
	for _, fieldNum := range []protowire.Number{1, 2} {
		var inner []byte
		if fieldNum == 1 {
			inner = protowire.AppendBytes(protowire.AppendTag(inner, 1, protowire.BytesType), bytes.Repeat([]byte{0x41}, WireGuardPublicKeySize+1))
			inner = protowire.AppendBytes(protowire.AppendTag(inner, 2, protowire.BytesType), validDisco)
		} else {
			inner = protowire.AppendBytes(protowire.AppendTag(inner, 1, protowire.BytesType), validNode)
			inner = protowire.AppendBytes(protowire.AppendTag(inner, 2, protowire.BytesType), bytes.Repeat([]byte{0x42}, DiscoPublicKeySize+1))
		}
		wrapped := protowire.AppendBytes(protowire.AppendTag(nil, 11, protowire.BytesType), inner)
		if _, err := DecodeAgentMessageForVersion(wrapped, 3); !errors.Is(err, ErrMessageTooLarge) {
			t.Fatalf("oversized rotate field %d err = %v, want ErrMessageTooLarge", fieldNum, err)
		}
	}

	// Low-order / non-canonical points are refused in both key slots.
	for _, tc := range testLowOrderVectors(t) {
		t.Run("node_"+tc.name, func(t *testing.T) {
			if err := ValidateRotateNodeKeyRequest(&controlv1.RotateNodeKeyRequest{
				NewNodePublicKey:  tc.raw,
				NewDiscoPublicKey: validDisco,
			}); !errors.Is(err, ErrInvalidField) {
				t.Fatalf("node key %s err = %v, want ErrInvalidField", tc.name, err)
			}
		})
		t.Run("disco_"+tc.name, func(t *testing.T) {
			if err := ValidateRotateNodeKeyRequest(&controlv1.RotateNodeKeyRequest{
				NewNodePublicKey:  validNode,
				NewDiscoPublicKey: tc.raw,
			}); !errors.Is(err, ErrInvalidField) {
				t.Fatalf("disco key %s err = %v, want ErrInvalidField", tc.name, err)
			}
		})
	}

	// Response checks: nil, missing self, and unknown fields.
	if err := ValidateRotateNodeKeyResponse(nil); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("nil response err = %v, want ErrMalformedMessage", err)
	}
	if err := ValidateRotateNodeKeyResponse(&controlv1.RotateNodeKeyResponse{}); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("missing self response err = %v, want ErrMalformedMessage", err)
	}
	respUnknown := &controlv1.RotateNodeKeyResponse{Self: testRotateSelfNode(t)}
	respUnknown.ProtoReflect().SetUnknown(unknown)
	if err := ValidateRotateNodeKeyResponse(respUnknown); !errors.Is(err, ErrMalformedMessage) {
		t.Fatalf("unknown field response err = %v, want ErrMalformedMessage", err)
	}

	// BoundedCodec must reject malformed wire frames directly.
	var target controlv1.AgentMessage
	badRaw := protowire.AppendBytes(protowire.AppendTag(nil, 11, protowire.BytesType), nil)
	if err := (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(badRaw)}, &target); !errors.Is(err, ErrInvalidField) {
		t.Fatalf("BoundedCodec accepted empty rotate payload: %v", err)
	}
}

func FuzzDecodeRotateNodeKey(f *testing.F) {
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RotateNodeKey{
			RotateNodeKey: testRotateRequest(f),
		},
	}))
	f.Add(mustMarshal(f, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RotateNodeKey{
			RotateNodeKey: &controlv1.RotateNodeKeyRequest{
				NewNodePublicKey:  make([]byte, WireGuardPublicKeySize),
				NewDiscoPublicKey: make([]byte, DiscoPublicKeySize),
			},
		},
	}))
	f.Add(mustMarshal(f, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_RotateNodeKeyResponse{
			RotateNodeKeyResponse: &controlv1.RotateNodeKeyResponse{
				Self: testRotateSelfNode(f),
			},
		},
	}))
	f.Add([]byte{0x5a, 0x00})
	f.Add([]byte{0x72, 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, minor := range []uint32{0, 1, 2} {
			if msg, err := DecodeAgentMessageForVersion(data, minor); err == nil && msg.GetRotateNodeKey() != nil {
				t.Fatalf("1.%d accepted rotate_node_key", minor)
			}
			if msg, err := DecodeControllerMessageForVersion(data, minor); err == nil && msg.GetRotateNodeKeyResponse() != nil {
				t.Fatalf("1.%d accepted rotate_node_key_response", minor)
			}
		}
		if msg, err := DecodeAgentMessageForVersion(data, 3); err == nil {
			if err := ValidateAgentMessageForVersion(msg, 3); err != nil {
				t.Fatalf("decoded 1.3 AgentMessage failed validation: %v", err)
			}
			if rot := msg.GetRotateNodeKey(); rot != nil {
				if err := ValidateRotateNodeKeyRequest(rot); err != nil {
					t.Fatalf("decoded RotateNodeKeyRequest failed validation: %v", err)
				}
				if bytes.Equal(rot.GetNewNodePublicKey(), rot.GetNewDiscoPublicKey()) {
					t.Fatal("decoded RotateNodeKeyRequest had equal node and disco keys")
				}
			}
		}
		if msg, err := DecodeControllerMessageForVersion(data, 3); err == nil {
			if err := ValidateControllerMessageForVersion(msg, 3); err != nil {
				t.Fatalf("decoded 1.3 ControllerMessage failed validation: %v", err)
			}
			if resp := msg.GetRotateNodeKeyResponse(); resp != nil {
				if err := ValidateSelfNode(resp.GetSelf()); err != nil {
					t.Fatalf("decoded RotateNodeKeyResponse held invalid self: %v", err)
				}
			}
		}
	})
}
