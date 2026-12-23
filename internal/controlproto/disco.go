package controlproto

import (
	"fmt"

	"github.com/zed378/zedhub/internal/disco"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

// ValidateDiscoPublicKey requires a canonical 32-byte X25519 public key and
// refuses low-order points (OD-P202-7, ADR-173). The rule lives in the disco
// package so the controller never distributes a key an agent would refuse.
func ValidateDiscoPublicKey(key []byte) error {
	if err := disco.ValidatePublicKey(key); err != nil {
		return fmt.Errorf("%w: invalid disco_public_key", ErrInvalidField)
	}
	return nil
}

// ValidateSetDiscoKeyRequest validates a protocol 1.1 SetDiscoKeyRequest
// (ADR-167, ADR-173): no unknown fields and exactly 32 valid X25519 key bytes.
func ValidateSetDiscoKeyRequest(req *controlv1.SetDiscoKeyRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil set_disco_key request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	return ValidateDiscoPublicKey(req.DiscoPublicKey)
}

// ValidateSetDiscoKeyResponse validates a protocol 1.1 SetDiscoKeyResponse. An
// absent accepted field is a refusal, not a malformed message (ADR-173).
func ValidateSetDiscoKeyResponse(resp *controlv1.SetDiscoKeyResponse) error {
	if resp == nil || hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: invalid set_disco_key_response", ErrMalformedMessage)
	}
	return nil
}

// ValidateCallMeMaybeRequest validates a protocol 1.1 CallMeMaybeRequest
// (ADR-167, ADR-175): exact field set and canonical lowercase UUID.
func ValidateCallMeMaybeRequest(req *controlv1.CallMeMaybeRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil call_me_maybe_request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	return ValidateCanonicalUUID(req.TargetNodeId)
}

// ValidateCallMeMaybeResponse validates an empty protocol 1.1 CallMeMaybeResponse.
func ValidateCallMeMaybeResponse(resp *controlv1.CallMeMaybeResponse) error {
	if resp == nil || proto.Size(resp) != 0 || hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: call_me_maybe_response must be empty", ErrMalformedMessage)
	}
	return nil
}

// ValidateCallMeMaybeHint validates a protocol 1.1 CallMeMaybeHint
// (ADR-167, ADR-175): exact field set and canonical lowercase UUID.
func ValidateCallMeMaybeHint(hint *controlv1.CallMeMaybeHint) error {
	if hint == nil {
		return fmt.Errorf("%w: nil call_me_maybe_hint", ErrMalformedMessage)
	}
	if hasUnknownFields(hint.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	return ValidateCanonicalUUID(hint.SourceNodeId)
}
