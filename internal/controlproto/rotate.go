package controlproto

import (
	"bytes"
	"fmt"

	"github.com/zed378/zedhub/internal/disco"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ValidateRotateNodeKeyRequest requires two different, usable X25519 keys
// (ADR-208). Both are always sent: a key change replaces the pair.
func ValidateRotateNodeKeyRequest(req *controlv1.RotateNodeKeyRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil rotate_node_key request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := disco.ValidatePublicKey(req.NewNodePublicKey); err != nil {
		return fmt.Errorf("%w: invalid new_node_public_key", ErrInvalidField)
	}
	if err := ValidateDiscoPublicKey(req.NewDiscoPublicKey); err != nil {
		return err
	}
	if bytes.Equal(req.NewNodePublicKey, req.NewDiscoPublicKey) {
		return fmt.Errorf("%w: node and disco keys must differ", ErrInvalidField)
	}
	return nil
}

// ValidateRotateNodeKeyResponse requires the stored node.
func ValidateRotateNodeKeyResponse(resp *controlv1.RotateNodeKeyResponse) error {
	if resp == nil || resp.Self == nil || hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: invalid rotate_node_key_response", ErrMalformedMessage)
	}
	return ValidateSelfNode(resp.Self)
}
