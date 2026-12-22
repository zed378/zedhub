package relayproto

import (
	"fmt"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var boundedUnmarshal = proto.UnmarshalOptions{
	RecursionLimit: MaxProtoRecursionDepth,
}

// DecodeRelayHello decodes a FetchStateRequest expecting strictly a RelayHello payload.
func DecodeRelayHello(raw []byte) (*relayv1.RelayHello, error) {
	if err := prescanMessage(raw, kindFetchStateRequestHello, MaxHelloMessageBytes); err != nil {
		return nil, err
	}
	var env relayv1.FetchStateRequest
	if err := boundedUnmarshal.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	p, ok := env.Payload.(*relayv1.FetchStateRequest_Hello)
	if !ok || p == nil || p.Hello == nil {
		return nil, fmt.Errorf("%w: expected hello payload", ErrMalformedMessage)
	}
	if err := ValidateRelayHello(p.Hello); err != nil {
		return nil, err
	}
	return p.Hello, nil
}

// DecodeRelayProof decodes a FetchStateRequest expecting strictly a RelayProof payload.
func DecodeRelayProof(raw []byte) (*relayv1.RelayProof, error) {
	if err := prescanMessage(raw, kindFetchStateRequestProof, MaxProofMessageBytes); err != nil {
		return nil, err
	}
	var env relayv1.FetchStateRequest
	if err := boundedUnmarshal.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	p, ok := env.Payload.(*relayv1.FetchStateRequest_Proof)
	if !ok || p == nil || p.Proof == nil {
		return nil, fmt.Errorf("%w: expected proof payload", ErrMalformedMessage)
	}
	if err := ValidateRelayProof(p.Proof); err != nil {
		return nil, err
	}
	return p.Proof, nil
}

// DecodeRelayChallenge decodes a FetchStateResponse expecting strictly a RelayChallenge payload.
func DecodeRelayChallenge(raw []byte) (*relayv1.RelayChallenge, error) {
	if err := prescanMessage(raw, kindFetchStateResponseChallenge, MaxChallengeMessageBytes); err != nil {
		return nil, err
	}
	var env relayv1.FetchStateResponse
	if err := boundedUnmarshal.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	p, ok := env.Payload.(*relayv1.FetchStateResponse_Challenge)
	if !ok || p == nil || p.Challenge == nil {
		return nil, fmt.Errorf("%w: expected challenge payload", ErrMalformedMessage)
	}
	if err := ValidateRelayChallenge(p.Challenge); err != nil {
		return nil, err
	}
	return p.Challenge, nil
}

// DecodeRelayState decodes a FetchStateResponse expecting strictly a RelayState payload.
func DecodeRelayState(raw []byte) (*relayv1.RelayState, error) {
	if err := prescanMessage(raw, kindFetchStateResponseState, MaxStateMessageBytes); err != nil {
		return nil, err
	}
	var env relayv1.FetchStateResponse
	if err := boundedUnmarshal.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	p, ok := env.Payload.(*relayv1.FetchStateResponse_State)
	if !ok || p == nil || p.State == nil {
		return nil, fmt.Errorf("%w: expected state payload", ErrMalformedMessage)
	}
	if err := ValidateRelayState(p.State); err != nil {
		return nil, err
	}
	return p.State, nil
}

// NegotiateVersion picks the highest common feed version between hello and the
// supported range (1.0 only) and refuses disjoint, zero-major, or inverted ranges.
func NegotiateVersion(hello *relayv1.RelayHello) (ProtocolVersion, error) {
	if err := validateVersionRange(hello); err != nil {
		return ProtocolVersion{}, err
	}
	if hello.MinimumMajor > SupportedProtocolMajor || hello.MaximumMajor < SupportedProtocolMajor {
		return ProtocolVersion{}, fmt.Errorf("%w: major %d unsupported by offer", ErrUnsupportedVersion, SupportedProtocolMajor)
	}
	lowMinor := hello.MinimumMinor
	if SupportedProtocolMinorMin > lowMinor {
		lowMinor = SupportedProtocolMinorMin
	}
	highMinor := hello.MaximumMinor
	if SupportedProtocolMinorMax < highMinor {
		highMinor = SupportedProtocolMinorMax
	}
	if lowMinor > highMinor {
		return ProtocolVersion{}, fmt.Errorf("%w: no common minor version", ErrUnsupportedVersion)
	}
	return ProtocolVersion{Major: SupportedProtocolMajor, Minor: highMinor}, nil
}

// ValidateVersionSelection checks the controller's selected version against the
// relay's offered range and the supported feed version (1.0 only).
func ValidateVersionSelection(offered *relayv1.RelayHello, ch *relayv1.RelayChallenge) (ProtocolVersion, error) {
	if err := ValidateRelayHello(offered); err != nil {
		return ProtocolVersion{}, err
	}
	if err := ValidateRelayChallenge(ch); err != nil {
		return ProtocolVersion{}, err
	}
	if ch.SelectedMajor < offered.MinimumMajor || ch.SelectedMajor > offered.MaximumMajor {
		return ProtocolVersion{}, fmt.Errorf("%w: selected major outside offered range", ErrUnsupportedVersion)
	}
	if ch.SelectedMinor < offered.MinimumMinor || ch.SelectedMinor > offered.MaximumMinor {
		return ProtocolVersion{}, fmt.Errorf("%w: selected minor outside offered range", ErrUnsupportedVersion)
	}
	return ProtocolVersion{Major: ch.SelectedMajor, Minor: ch.SelectedMinor}, nil
}

func validateVersionRange(hello *relayv1.RelayHello) error {
	if hello == nil {
		return fmt.Errorf("%w: nil hello", ErrUnsupportedVersion)
	}
	if hello.MinimumMajor == 0 || hello.MaximumMajor == 0 {
		return fmt.Errorf("%w: zero major version", ErrUnsupportedVersion)
	}
	if hello.MinimumMajor > hello.MaximumMajor || hello.MinimumMinor > hello.MaximumMinor {
		return fmt.Errorf("%w: inverted version range", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateRelayHello validates RelayHello identity and version range shape.
func ValidateRelayHello(hello *relayv1.RelayHello) error {
	if hello == nil {
		return fmt.Errorf("%w: nil hello", ErrMalformedMessage)
	}
	if hasUnknownFields(hello.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := controlproto.ValidateCanonicalUUID(hello.RelayId); err != nil {
		return fmt.Errorf("%w: invalid relay_id", ErrInvalidField)
	}
	return validateVersionRange(hello)
}

// ValidateRelayChallenge validates RelayChallenge fixed widths, controller ID, and selected version.
func ValidateRelayChallenge(ch *relayv1.RelayChallenge) error {
	if ch == nil {
		return fmt.Errorf("%w: nil challenge", ErrMalformedMessage)
	}
	if hasUnknownFields(ch.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(ch.Nonce) != NonceSize {
		return fmt.Errorf("%w: invalid nonce length", ErrInvalidField)
	}
	if err := controlproto.ValidateOpaqueID(ch.ControllerId, 1, MaxControllerIDBytes); err != nil {
		return fmt.Errorf("%w: invalid controller_id", ErrInvalidField)
	}
	if ch.SelectedMajor != SupportedProtocolMajor || ch.SelectedMinor < SupportedProtocolMinorMin || ch.SelectedMinor > SupportedProtocolMinorMax {
		return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateRelayProof validates RelayProof signature width and absence of unknown fields.
func ValidateRelayProof(proof *relayv1.RelayProof) error {
	if proof == nil {
		return fmt.Errorf("%w: nil proof", ErrMalformedMessage)
	}
	if hasUnknownFields(proof.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(proof.Signature) != SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrInvalidField)
	}
	return nil
}

// ValidateRelayState checks every bound, key derivation, disjointness rule, and timestamp on RelayState.
func ValidateRelayState(s *relayv1.RelayState) error {
	if s == nil {
		return fmt.Errorf("%w: nil state", ErrInvalidState)
	}
	if hasUnknownFields(s.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if proto.Size(&relayv1.FetchStateResponse{Payload: &relayv1.FetchStateResponse_State{State: s}}) > MaxStateMessageBytes {
		return ErrMessageTooLarge
	}
	if s.Revision == 0 {
		return fmt.Errorf("%w: revision must be non-zero", ErrInvalidState)
	}
	if s.ControllerTimeUnixS <= 0 {
		return fmt.Errorf("%w: controller_time_unix_s must be positive", ErrInvalidState)
	}
	if s.RevokedBeforeUnixS != nil && *s.RevokedBeforeUnixS <= 0 {
		return fmt.Errorf("%w: revoked_before_unix_s must be positive when set", ErrInvalidState)
	}
	if len(s.Keys) > MaxVerificationKeys {
		return fmt.Errorf("%w: verification keys exceed %d", ErrCollectionLimit, MaxVerificationKeys)
	}
	if len(s.CompromisedKeyIds) > MaxCompromisedKeys {
		return fmt.Errorf("%w: compromised_key_ids exceed %d", ErrCollectionLimit, MaxCompromisedKeys)
	}
	if len(s.Blocks) > MaxBlockEntries {
		return fmt.Errorf("%w: blocks exceed %d", ErrCollectionLimit, MaxBlockEntries)
	}

	seenKeys := make(map[[KeyIDSize]byte]struct{}, len(s.Keys))
	for _, k := range s.Keys {
		if err := ValidateRelayVerificationKey(k); err != nil {
			return err
		}
		var kid [KeyIDSize]byte
		copy(kid[:], k.KeyId)
		if _, dup := seenKeys[kid]; dup {
			return fmt.Errorf("%w: duplicate verification key_id", ErrInvalidState)
		}
		seenKeys[kid] = struct{}{}
	}

	seenComp := make(map[[KeyIDSize]byte]struct{}, len(s.CompromisedKeyIds))
	for _, rawID := range s.CompromisedKeyIds {
		if len(rawID) != KeyIDSize {
			return fmt.Errorf("%w: invalid compromised key_id length", ErrInvalidField)
		}
		var kid [KeyIDSize]byte
		copy(kid[:], rawID)
		if kid == ([KeyIDSize]byte{}) {
			return fmt.Errorf("%w: zero compromised key_id", ErrInvalidState)
		}
		if _, dup := seenComp[kid]; dup {
			return fmt.Errorf("%w: duplicate compromised key_id", ErrInvalidState)
		}
		// ADR-166 / section 13.8: a compromised key_id must never also appear in keys.
		if _, active := seenKeys[kid]; active {
			return fmt.Errorf("%w: compromised key_id listed as verification key", ErrInvalidState)
		}
		seenComp[kid] = struct{}{}
	}

	for _, b := range s.Blocks {
		if err := ValidateRelayBlock(b); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRelayVerificationKey validates one verification key entry and its derived key_id.
func ValidateRelayVerificationKey(k *relayv1.RelayVerificationKey) error {
	if k == nil {
		return fmt.Errorf("%w: nil verification key", ErrInvalidState)
	}
	if hasUnknownFields(k.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(k.KeyId) != KeyIDSize {
		return fmt.Errorf("%w: invalid key_id length", ErrInvalidField)
	}
	if len(k.PublicKey) != PublicKeySize {
		return fmt.Errorf("%w: invalid public_key length", ErrInvalidField)
	}
	var kid [KeyIDSize]byte
	var pub [PublicKeySize]byte
	copy(kid[:], k.KeyId)
	copy(pub[:], k.PublicKey)
	if kid == ([KeyIDSize]byte{}) || pub == ([PublicKeySize]byte{}) {
		return fmt.Errorf("%w: zero key_id or public_key", ErrInvalidState)
	}
	if kid != relaytoken.KeyID(pub) {
		return fmt.Errorf("%w: key_id does not match public_key", ErrInvalidState)
	}
	if k.NotAfterUnixS != nil && *k.NotAfterUnixS <= 0 {
		return fmt.Errorf("%w: not_after_unix_s must be positive when set", ErrInvalidState)
	}
	return nil
}

// ValidateRelayBlock validates one node revocation cutoff entry.
func ValidateRelayBlock(b *relayv1.RelayBlock) error {
	if b == nil {
		return fmt.Errorf("%w: nil block entry", ErrInvalidState)
	}
	if hasUnknownFields(b.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := controlproto.ValidateCanonicalUUID(b.NetworkId); err != nil {
		return fmt.Errorf("%w: invalid block network_id", ErrInvalidField)
	}
	if err := controlproto.ValidateCanonicalUUID(b.NodeId); err != nil {
		return fmt.Errorf("%w: invalid block node_id", ErrInvalidField)
	}
	if b.RevokedBeforeUnixS <= 0 {
		return fmt.Errorf("%w: block revoked_before_unix_s must be positive", ErrInvalidState)
	}
	return nil
}

func hasUnknownFields(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	unknown := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		if fd.IsList() {
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				if hasUnknownFields(list.Get(i).Message()) {
					unknown = true
					return false
				}
			}
			return true
		}
		if fd.IsMap() {
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					if hasUnknownFields(mv.Message()) {
						unknown = true
						return false
					}
					return true
				})
			}
			return !unknown
		}
		if hasUnknownFields(v.Message()) {
			unknown = true
			return false
		}
		return true
	})
	return unknown
}
