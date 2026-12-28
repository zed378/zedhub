package controlproto

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"unicode"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var boundedUnmarshal = proto.UnmarshalOptions{
	RecursionLimit: MaxProtoRecursionDepth,
}

func validateMinor(minor uint32) error {
	if minor < MinSupportedProtocolMinor || minor > MaxSupportedProtocolMinor {
		return fmt.Errorf("%w: unsupported protocol minor version", ErrUnsupportedVersion)
	}
	return nil
}

// DecodeAgentMessage validates wire bounds before unmarshaling and checks all
// ADR-046 / ADR-054 / ADR-072 / ADR-083 constraints on a 1.0 stream.
func DecodeAgentMessage(raw []byte) (*controlv1.AgentMessage, error) {
	return DecodeAgentMessageForVersion(raw, SupportedProtocolMinor)
}

// DecodeAgentMessageForVersion validates wire bounds and constraints for the selected minor.
func DecodeAgentMessageForVersion(raw []byte, minor uint32) (*controlv1.AgentMessage, error) {
	var msg controlv1.AgentMessage
	if err := DecodeAgentMessageIntoForVersion(raw, &msg, minor); err != nil {
		return nil, err
	}
	return &msg, nil
}

// DecodeAgentMessageInto validates wire bounds before unmarshaling directly into target on a 1.0 stream.
func DecodeAgentMessageInto(raw []byte, target *controlv1.AgentMessage) error {
	return DecodeAgentMessageIntoForVersion(raw, target, SupportedProtocolMinor)
}

// DecodeAgentMessageIntoForVersion checks wire bounds before decoding into target.
func DecodeAgentMessageIntoForVersion(raw []byte, target *controlv1.AgentMessage, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessageForVersion(raw, kindAgentMessage, false, minor); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if err := ValidateAgentMessageForVersion(target, minor); err != nil {
		proto.Reset(target)
		return err
	}
	return nil
}

// DecodeControllerMessage validates wire bounds before unmarshaling and checks
// all ADR-046 / ADR-054 / ADR-068 / ADR-083 constraints on a 1.0 stream.
func DecodeControllerMessage(raw []byte) (*controlv1.ControllerMessage, error) {
	return DecodeControllerMessageForVersion(raw, SupportedProtocolMinor)
}

// DecodeControllerMessageForVersion validates wire bounds and constraints for the selected minor.
func DecodeControllerMessageForVersion(raw []byte, minor uint32) (*controlv1.ControllerMessage, error) {
	var msg controlv1.ControllerMessage
	if err := DecodeControllerMessageIntoForVersion(raw, &msg, minor); err != nil {
		return nil, err
	}
	return &msg, nil
}

// DecodeControllerMessageInto validates wire bounds before unmarshaling directly into target on a 1.0 stream.
func DecodeControllerMessageInto(raw []byte, target *controlv1.ControllerMessage) error {
	return DecodeControllerMessageIntoForVersion(raw, target, SupportedProtocolMinor)
}

// DecodeControllerMessageIntoForVersion checks wire bounds before decoding into target.
func DecodeControllerMessageIntoForVersion(raw []byte, target *controlv1.ControllerMessage, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessageForVersion(raw, kindControllerMessage, false, minor); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if err := ValidateControllerMessageForVersion(target, minor); err != nil {
		proto.Reset(target)
		return err
	}
	return nil
}

// DecodeNetmapEnvelope validates wire bounds before unmarshaling a 1.0 NetmapEnvelope.
func DecodeNetmapEnvelope(raw []byte) (*controlv1.NetmapEnvelope, error) {
	return DecodeNetmapEnvelopeForVersion(raw, SupportedProtocolMinor)
}

// DecodeNetmapEnvelopeForVersion checks wire bounds and decodes the selected minor.
func DecodeNetmapEnvelopeForVersion(raw []byte, minor uint32) (*controlv1.NetmapEnvelope, error) {
	var env controlv1.NetmapEnvelope
	if err := DecodeNetmapEnvelopeIntoForVersion(raw, &env, minor); err != nil {
		return nil, err
	}
	return &env, nil
}

// DecodeNetmapEnvelopeInto validates wire bounds before unmarshaling directly into target on a 1.0 stream.
func DecodeNetmapEnvelopeInto(raw []byte, target *controlv1.NetmapEnvelope) error {
	return DecodeNetmapEnvelopeIntoForVersion(raw, target, SupportedProtocolMinor)
}

// DecodeNetmapEnvelopeIntoForVersion checks wire bounds before decoding into target.
func DecodeNetmapEnvelopeIntoForVersion(raw []byte, target *controlv1.NetmapEnvelope, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessageForVersion(raw, kindNetmapEnvelope, false, minor); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if err := ValidateNetmapEnvelopeForVersion(target, minor); err != nil {
		proto.Reset(target)
		return err
	}
	return nil
}

// DecodeControlEnvelope validates wire bounds before unmarshaling a ControlEnvelope.
func DecodeControlEnvelope(raw []byte) (*controlv1.ControlEnvelope, error) {
	if err := prescanMessage(raw, kindControlEnvelope, true); err != nil {
		return nil, err
	}
	var env controlv1.ControlEnvelope
	if err := boundedUnmarshal.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	return &env, nil
}

// NegotiateVersion selects the protocol version under ADR-083 (P1 supports 1.0 only).
func NegotiateVersion(req *controlv1.VersionHelloRequest) (ProtocolVersion, error) {
	return NegotiateVersionForVersion(req, SupportedProtocolMinor)
}

// NegotiateVersionForVersion selects the highest mutually supported protocol
// version in 1.0..1.maxMinor (ADR-083, ADR-167, ADR-202).
func NegotiateVersionForVersion(req *controlv1.VersionHelloRequest, maxMinor uint32) (ProtocolVersion, error) {
	if err := ValidateVersionHelloRequestForVersion(req, maxMinor); err != nil {
		return ProtocolVersion{}, err
	}
	selectedMinor := req.MaximumMinor
	if selectedMinor > maxMinor {
		selectedMinor = maxMinor
	}
	return ProtocolVersion{Major: SupportedProtocolMajor, Minor: selectedMinor}, nil
}

// ValidateVersionHelloRequest checks that the version range is well-formed and
// contains P1's sole supported version 1.0 (ADR-083).
func ValidateVersionHelloRequest(req *controlv1.VersionHelloRequest) error {
	return ValidateVersionHelloRequestForVersion(req, SupportedProtocolMinor)
}

// ValidateVersionHelloRequestForVersion checks that req overlaps 1.0..1.maxMinor
// (ADR-083, ADR-167, ADR-202).
func ValidateVersionHelloRequestForVersion(req *controlv1.VersionHelloRequest, maxMinor uint32) error {
	if err := validateMinor(maxMinor); err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("%w: missing hello request", ErrUnsupportedVersion)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if req.MinimumMajor == 0 || req.MaximumMajor == 0 {
		return fmt.Errorf("%w: zero major version", ErrUnsupportedVersion)
	}
	if req.MinimumMajor > req.MaximumMajor || req.MinimumMinor > req.MaximumMinor {
		return fmt.Errorf("%w: inverted version range", ErrUnsupportedVersion)
	}
	if req.MinimumMajor > SupportedProtocolMajor || req.MaximumMajor < SupportedProtocolMajor {
		return fmt.Errorf("%w: major 1 unsupported by offer", ErrUnsupportedVersion)
	}
	if req.MinimumMinor > maxMinor {
		return fmt.Errorf("%w: minor range unsupported by server", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateVersionHelloResponse checks the controller's selected version against
// the agent's offered range and P1's supported version 1.0 (ADR-048, ADR-083).
func ValidateVersionHelloResponse(offered *controlv1.VersionHelloRequest, resp *controlv1.VersionHelloResponse) (ProtocolVersion, error) {
	return ValidateVersionHelloResponseForVersion(offered, resp, SupportedProtocolMinor)
}

// ValidateVersionHelloResponseForVersion checks resp against offered and
// 1.0..1.maxMinor (ADR-048, ADR-083, ADR-167, ADR-202).
func ValidateVersionHelloResponseForVersion(offered *controlv1.VersionHelloRequest, resp *controlv1.VersionHelloResponse, maxMinor uint32) (ProtocolVersion, error) {
	if err := ValidateVersionHelloRequestForVersion(offered, maxMinor); err != nil {
		return ProtocolVersion{}, err
	}
	if resp == nil {
		return ProtocolVersion{}, fmt.Errorf("%w: missing hello response", ErrUnsupportedVersion)
	}
	if hasUnknownFields(resp.ProtoReflect()) {
		return ProtocolVersion{}, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if resp.SelectedMajor != SupportedProtocolMajor || resp.SelectedMinor > maxMinor {
		return ProtocolVersion{}, fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	if resp.SelectedMajor < offered.MinimumMajor || resp.SelectedMajor > offered.MaximumMajor {
		return ProtocolVersion{}, fmt.Errorf("%w: selected major outside offered range", ErrUnsupportedVersion)
	}
	if resp.SelectedMinor < offered.MinimumMinor || resp.SelectedMinor > offered.MaximumMinor {
		return ProtocolVersion{}, fmt.Errorf("%w: selected minor outside offered range", ErrUnsupportedVersion)
	}
	return ProtocolVersion{Major: resp.SelectedMajor, Minor: resp.SelectedMinor}, nil
}

// ValidateAgentMessage checks size, unknown fields, oneof presence, and field rules on a 1.0 stream.
func ValidateAgentMessage(msg *controlv1.AgentMessage) error {
	return ValidateAgentMessageForVersion(msg, SupportedProtocolMinor)
}

// ValidateAgentMessageForVersion checks msg against the selected minor (ADR-167).
func ValidateAgentMessageForVersion(msg *controlv1.AgentMessage, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if msg == nil {
		return fmt.Errorf("%w: nil message", ErrMalformedMessage)
	}
	if proto.Size(msg) > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	if hasUnknownFields(msg.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	switch p := msg.Payload.(type) {
	case *controlv1.AgentMessage_Hello:
		if p == nil {
			return fmt.Errorf("%w: nil hello payload", ErrMalformedMessage)
		}
		return ValidateVersionHelloRequestForVersion(p.Hello, minor)
	case *controlv1.AgentMessage_ChallengeRequest:
		if p == nil {
			return fmt.Errorf("%w: nil challenge payload", ErrMalformedMessage)
		}
		return ValidateIssueMachineChallengeRequest(p.ChallengeRequest)
	case *controlv1.AgentMessage_Proof:
		if p == nil {
			return fmt.Errorf("%w: nil proof payload", ErrMalformedMessage)
		}
		return ValidateProveMachineChallengeRequestForVersion(p.Proof, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_UNSPECIFIED, minor)
	case *controlv1.AgentMessage_Enroll:
		if p == nil {
			return fmt.Errorf("%w: nil enroll payload", ErrMalformedMessage)
		}
		return ValidateEnrollRequestForVersion(p.Enroll, minor)
	case *controlv1.AgentMessage_NetmapRequest:
		if p == nil {
			return fmt.Errorf("%w: nil netmap payload", ErrMalformedMessage)
		}
		return ValidateSubscribeNetmapRequestForVersion(p.NetmapRequest, minor)
	case *controlv1.AgentMessage_RelayTokenRequest:
		if minor < 1 {
			return fmt.Errorf("%w: relay_token_request prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil relay_token_request payload", ErrMalformedMessage)
		}
		return ValidateRelayTokenRequest(p.RelayTokenRequest)
	case *controlv1.AgentMessage_SetDiscoKey:
		if minor < 1 {
			return fmt.Errorf("%w: set_disco_key prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_disco_key payload", ErrMalformedMessage)
		}
		return ValidateSetDiscoKeyRequest(p.SetDiscoKey)
	case *controlv1.AgentMessage_CallMeMaybeRequest:
		if minor < 1 {
			return fmt.Errorf("%w: call_me_maybe_request prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil call_me_maybe_request payload", ErrMalformedMessage)
		}
		return ValidateCallMeMaybeRequest(p.CallMeMaybeRequest)
	case *controlv1.AgentMessage_SetHomeRelay:
		if minor < 1 {
			return fmt.Errorf("%w: set_home_relay prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_home_relay payload", ErrMalformedMessage)
		}
		return ValidateSetHomeRelayRequest(p.SetHomeRelay)
	case *controlv1.AgentMessage_PublishCandidates:
		if minor < 1 {
			return fmt.Errorf("%w: publish_candidates prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil publish_candidates payload", ErrMalformedMessage)
		}
		return ValidatePublishCandidatesRequest(p.PublishCandidates)
	case *controlv1.AgentMessage_RotateNodeKey:
		if minor < 3 {
			return fmt.Errorf("%w: rotate_node_key needs protocol 1.3", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil rotate_node_key payload", ErrMalformedMessage)
		}
		return ValidateRotateNodeKeyRequest(p.RotateNodeKey)
	case *controlv1.AgentMessage_SetAdvertisedRoutes:
		if minor < SubnetRoutesMinor {
			return fmt.Errorf("%w: set_advertised_routes needs protocol 1.5", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_advertised_routes payload", ErrMalformedMessage)
		}
		return ValidateSetAdvertisedRoutesRequest(p.SetAdvertisedRoutes)
	case *controlv1.AgentMessage_SetExitOffer:
		if minor < ExitNodesMinor {
			return fmt.Errorf("%w: set_exit_offer needs protocol 1.6", ErrMalformedMessage)
		}
		if p == nil || p.SetExitOffer == nil || hasUnknownFields(p.SetExitOffer.ProtoReflect()) {
			return fmt.Errorf("%w: invalid set_exit_offer", ErrMalformedMessage)
		}
		return nil
	default:
		return fmt.Errorf("%w: empty or unknown payload", ErrMalformedMessage)
	}
}

// ValidateControllerMessage checks size, unknown fields, oneof presence, and field rules on a 1.0 stream.
func ValidateControllerMessage(msg *controlv1.ControllerMessage) error {
	return ValidateControllerMessageForVersion(msg, SupportedProtocolMinor)
}

// ValidateControllerMessageForVersion checks msg against the selected minor (ADR-167).
func ValidateControllerMessageForVersion(msg *controlv1.ControllerMessage, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if msg == nil {
		return fmt.Errorf("%w: nil message", ErrMalformedMessage)
	}
	size := proto.Size(msg)
	if size > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	if hasUnknownFields(msg.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	switch p := msg.Payload.(type) {
	case *controlv1.ControllerMessage_Hello:
		if p == nil || p.Hello == nil {
			return fmt.Errorf("%w: nil hello", ErrMalformedMessage)
		}
		if p.Hello.SelectedMajor != SupportedProtocolMajor || p.Hello.SelectedMinor != minor {
			return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
		}
		return nil
	case *controlv1.ControllerMessage_Challenge:
		if p == nil {
			return fmt.Errorf("%w: nil challenge payload", ErrMalformedMessage)
		}
		return ValidateMachineChallengeForVersion(p.Challenge, minor)
	case *controlv1.ControllerMessage_ProofResult:
		if p == nil || p.ProofResult == nil {
			return fmt.Errorf("%w: nil proof_result", ErrMalformedMessage)
		}
		return nil
	case *controlv1.ControllerMessage_EnrollResult:
		if p == nil || p.EnrollResult == nil || p.EnrollResult.Self == nil {
			return fmt.Errorf("%w: missing enroll_result self", ErrMalformedMessage)
		}
		return ValidateSelfNode(p.EnrollResult.Self)
	case *controlv1.ControllerMessage_Netmap:
		if p == nil {
			return fmt.Errorf("%w: nil netmap payload", ErrMalformedMessage)
		}
		if p.Netmap != nil && p.Netmap.GetDelta() != nil && size > MaxSerializedDeltaBytes {
			return ErrDeltaTooLarge
		}
		return ValidateNetmapEnvelopeForVersion(p.Netmap, minor)
	case *controlv1.ControllerMessage_Keepalive:
		if p == nil || p.Keepalive == nil || proto.Size(p.Keepalive) != 0 || hasUnknownFields(p.Keepalive.ProtoReflect()) {
			return fmt.Errorf("%w: keepalive must be empty", ErrMalformedMessage)
		}
		return nil
	case *controlv1.ControllerMessage_RelayTokenResponse:
		if minor < 1 {
			return fmt.Errorf("%w: relay_token_response prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil relay_token_response payload", ErrMalformedMessage)
		}
		return ValidateRelayTokenResponse(p.RelayTokenResponse)
	case *controlv1.ControllerMessage_SetDiscoKeyResponse:
		if minor < 1 {
			return fmt.Errorf("%w: set_disco_key_response prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_disco_key_response payload", ErrMalformedMessage)
		}
		return ValidateSetDiscoKeyResponse(p.SetDiscoKeyResponse)
	case *controlv1.ControllerMessage_CallMeMaybeResponse:
		if minor < 1 {
			return fmt.Errorf("%w: call_me_maybe_response prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil call_me_maybe_response payload", ErrMalformedMessage)
		}
		return ValidateCallMeMaybeResponse(p.CallMeMaybeResponse)
	case *controlv1.ControllerMessage_CallMeMaybeHint:
		if minor < 1 {
			return fmt.Errorf("%w: call_me_maybe_hint prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil call_me_maybe_hint payload", ErrMalformedMessage)
		}
		return ValidateCallMeMaybeHint(p.CallMeMaybeHint)
	case *controlv1.ControllerMessage_SetHomeRelayResponse:
		if minor < 1 {
			return fmt.Errorf("%w: set_home_relay_response prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_home_relay_response payload", ErrMalformedMessage)
		}
		return ValidateSetHomeRelayResponse(p.SetHomeRelayResponse)
	case *controlv1.ControllerMessage_PublishCandidatesResponse:
		if minor < 1 {
			return fmt.Errorf("%w: publish_candidates_response prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil publish_candidates_response payload", ErrMalformedMessage)
		}
		return ValidatePublishCandidatesResponse(p.PublishCandidatesResponse)
	case *controlv1.ControllerMessage_EnrollPending:
		if minor < 3 {
			return fmt.Errorf("%w: enroll_pending needs protocol 1.3", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil enroll_pending payload", ErrMalformedMessage)
		}
		return ValidateEnrollPending(p.EnrollPending)
	case *controlv1.ControllerMessage_RotateNodeKeyResponse:
		if minor < 3 {
			return fmt.Errorf("%w: rotate_node_key_response needs protocol 1.3", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil rotate_node_key_response payload", ErrMalformedMessage)
		}
		return ValidateRotateNodeKeyResponse(p.RotateNodeKeyResponse)
	case *controlv1.ControllerMessage_SetAdvertisedRoutesResponse:
		if minor < SubnetRoutesMinor {
			return fmt.Errorf("%w: set_advertised_routes_response needs protocol 1.5", ErrMalformedMessage)
		}
		if p == nil {
			return fmt.Errorf("%w: nil set_advertised_routes_response payload", ErrMalformedMessage)
		}
		return ValidateSetAdvertisedRoutesResponse(p.SetAdvertisedRoutesResponse)
	case *controlv1.ControllerMessage_SetExitOfferResponse:
		if minor < ExitNodesMinor {
			return fmt.Errorf("%w: set_exit_offer_response needs protocol 1.6", ErrMalformedMessage)
		}
		if p == nil || p.SetExitOfferResponse == nil || hasUnknownFields(p.SetExitOfferResponse.ProtoReflect()) {
			return fmt.Errorf("%w: invalid set_exit_offer_response", ErrMalformedMessage)
		}
		return nil
	default:
		return fmt.Errorf("%w: empty or unknown payload", ErrMalformedMessage)
	}
}

// ValidateIssueMachineChallengeRequest validates challenge issuance inputs (ADR-054, ADR-062).
func ValidateIssueMachineChallengeRequest(req *controlv1.IssueMachineChallengeRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil challenge request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(req.MachinePublicKey) != Ed25519PublicKeySize {
		return fmt.Errorf("%w: invalid machine_public_key length", ErrInvalidField)
	}
	if err := ValidateCanonicalUUID(req.NetworkId); err != nil {
		return err
	}
	switch req.Operation {
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
		return ValidateCanonicalUUID(req.NodeId)
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
		if req.NodeId != "" {
			return fmt.Errorf("%w: node_id must be empty for ENROLL", ErrInvalidField)
		}
		return nil
	default:
		return fmt.Errorf("%w: invalid challenge operation", ErrInvalidField)
	}
}

// ValidateMachineChallenge validates controller challenge fields (ADR-040, ADR-054) on a 1.0 stream.
func ValidateMachineChallenge(ch *controlv1.MachineChallenge) error {
	return ValidateMachineChallengeForVersion(ch, SupportedProtocolMinor)
}

// ValidateMachineChallengeForVersion checks the challenge against the selected minor.
func ValidateMachineChallengeForVersion(ch *controlv1.MachineChallenge, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if ch == nil {
		return fmt.Errorf("%w: nil challenge", ErrMalformedMessage)
	}
	if hasUnknownFields(ch.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(ch.Nonce) != NonceSize {
		return fmt.Errorf("%w: invalid nonce length", ErrInvalidField)
	}
	if len(ch.AttemptId) != AttemptIDSize {
		return fmt.Errorf("%w: invalid attempt_id length", ErrInvalidField)
	}
	if len(ch.ControllerBootEpoch) != BootEpochSize {
		return fmt.Errorf("%w: invalid boot_epoch length", ErrInvalidField)
	}
	if err := ValidateOpaqueID(ch.ControllerId, 1, MaxControllerIDBytes); err != nil {
		return err
	}
	if ch.SelectedMajor != SupportedProtocolMajor || ch.SelectedMinor != minor {
		return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateProveMachineChallengeRequest validates proof fields and optional operation lock on a 1.0 stream.
func ValidateProveMachineChallengeRequest(req *controlv1.ProveMachineChallengeRequest, expectedOp controlv1.MachineChallengeOperation) error {
	return ValidateProveMachineChallengeRequestForVersion(req, expectedOp, SupportedProtocolMinor)
}

// ValidateProveMachineChallengeRequestForVersion checks proof fields for the selected minor.
func ValidateProveMachineChallengeRequestForVersion(req *controlv1.ProveMachineChallengeRequest, expectedOp controlv1.MachineChallengeOperation, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("%w: nil proof", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if len(req.AttemptId) != AttemptIDSize {
		return fmt.Errorf("%w: invalid attempt_id length", ErrInvalidField)
	}
	if len(req.MachinePublicKey) != Ed25519PublicKeySize {
		return fmt.Errorf("%w: invalid machine_public_key length", ErrInvalidField)
	}
	if len(req.Signature) != Ed25519SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrInvalidField)
	}
	if req.SelectedMajor != SupportedProtocolMajor || req.SelectedMinor != minor {
		return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	if err := ValidateCanonicalUUID(req.NetworkId); err != nil {
		return err
	}
	if expectedOp != controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_UNSPECIFIED && req.Operation != expectedOp {
		return fmt.Errorf("%w: operation mismatch", ErrInvalidField)
	}
	switch req.Operation {
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
		return ValidateCanonicalUUID(req.NodeId)
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
		if req.NodeId != "" {
			return fmt.Errorf("%w: node_id must be empty for ENROLL", ErrInvalidField)
		}
		return nil
	default:
		return fmt.Errorf("%w: invalid challenge operation", ErrInvalidField)
	}
}

// ValidateEnrollRequest validates ENROLL proof and ADR-072 / ADR-061 payload bounds on a 1.0 stream.
func ValidateEnrollRequest(req *controlv1.EnrollRequest) error {
	return ValidateEnrollRequestForVersion(req, SupportedProtocolMinor)
}

// ValidateEnrollRequestForVersion checks the ENROLL proof and payload bounds for the selected minor.
func ValidateEnrollRequestForVersion(req *controlv1.EnrollRequest, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("%w: nil enroll request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := ValidateProveMachineChallengeRequestForVersion(req.Proof, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL, minor); err != nil {
		return err
	}
	if len(req.PreauthKey) > MaxPreAuthKeyWireBytes {
		return fmt.Errorf("%w: preauth_key exceeds 128 bytes", ErrInvalidField)
	}
	// ADR-072: strict canonical zhpa_ + base64url check before verifier work.
	// ADR-205: from 1.3 on a request without a key asks for a login.
	login := minor >= 3 && len(req.PreauthKey) == 0
	if req.NewCode && !login {
		return fmt.Errorf("%w: new_code needs protocol 1.3 and no preauth_key", ErrInvalidField)
	}
	if !login {
		if _, err := preauthkey.Parse(string(req.PreauthKey)); err != nil {
			return fmt.Errorf("%w: malformed preauth_key", ErrInvalidField)
		}
	}
	if len(req.NodePublicKey) != WireGuardPublicKeySize {
		return fmt.Errorf("%w: invalid node_public_key length", ErrInvalidField)
	}
	if len(req.DiscoPublicKey) != 0 {
		if err := ValidateDiscoPublicKey(req.DiscoPublicKey); err != nil {
			return err
		}
	}
	if len(req.ClientOpId) < MinClientOpIDBytes || len(req.ClientOpId) > MaxClientOpIDBytes {
		return fmt.Errorf("%w: invalid client_op_id length", ErrInvalidField)
	}
	return nil
}

// ValidateSubscribeNetmapRequest checks version fields on a 1.0 SubscribeNetmapRequest.
func ValidateSubscribeNetmapRequest(req *controlv1.SubscribeNetmapRequest) error {
	return ValidateSubscribeNetmapRequestForVersion(req, SupportedProtocolMinor)
}

// ValidateSubscribeNetmapRequestForVersion checks version fields against the selected minor.
func ValidateSubscribeNetmapRequestForVersion(req *controlv1.SubscribeNetmapRequest, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if req == nil {
		return fmt.Errorf("%w: nil netmap request", ErrMalformedMessage)
	}
	if req.ProtocolMajor != SupportedProtocolMajor || req.ProtocolMinor != minor {
		return fmt.Errorf("%w: unsupported protocol version", ErrUnsupportedVersion)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	return nil
}

// DecodeSubscribeNetmapRequest validates bounded wire input before unmarshaling on a 1.0 stream.
func DecodeSubscribeNetmapRequest(raw []byte) (*controlv1.SubscribeNetmapRequest, error) {
	return DecodeSubscribeNetmapRequestForVersion(raw, SupportedProtocolMinor)
}

// DecodeSubscribeNetmapRequestForVersion validates bounded wire input for the selected minor.
func DecodeSubscribeNetmapRequestForVersion(raw []byte, minor uint32) (*controlv1.SubscribeNetmapRequest, error) {
	if err := validateMinor(minor); err != nil {
		return nil, err
	}
	if err := prescanMessageForVersion(raw, kindSubscribeNetmapRequest, false, minor); err != nil {
		return nil, err
	}
	var req controlv1.SubscribeNetmapRequest
	if err := boundedUnmarshal.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if err := ValidateSubscribeNetmapRequestForVersion(&req, minor); err != nil {
		return nil, err
	}
	return &req, nil
}

// ValidateNetmapEnvelope validates envelope bindings, bounds, and snapshot/delta rules on a 1.0 stream.
func ValidateNetmapEnvelope(env *controlv1.NetmapEnvelope) error {
	return ValidateNetmapEnvelopeForVersion(env, SupportedProtocolMinor)
}

// ValidateNetmapEnvelopeForVersion checks bindings, bounds and payload rules for the selected minor.
func ValidateNetmapEnvelopeForVersion(env *controlv1.NetmapEnvelope, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if env == nil {
		return fmt.Errorf("%w: nil netmap envelope", ErrMalformedMessage)
	}
	size := proto.Size(env)
	if size > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	if hasUnknownFields(env.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if env.ProtocolMajor != SupportedProtocolMajor || env.ProtocolMinor != minor {
		return fmt.Errorf("%w: unsupported protocol version", ErrUnsupportedVersion)
	}
	if err := ValidateCanonicalUUID(env.NetworkId); err != nil {
		return err
	}
	if err := ValidateCanonicalUUID(env.RecipientNodeId); err != nil {
		return err
	}
	if env.Seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidField)
	}
	switch p := env.Payload.(type) {
	case *controlv1.NetmapEnvelope_Snapshot:
		if p == nil {
			return fmt.Errorf("%w: nil snapshot payload", ErrMalformedMessage)
		}
		if env.BaseSeq != 0 {
			return fmt.Errorf("%w: snapshot base_seq must be 0", ErrInvalidField)
		}
		if p.Snapshot == nil {
			return fmt.Errorf("%w: nil snapshot", ErrMalformedMessage)
		}
		return validateNetmapSnapshotForVersion(p.Snapshot, env.NetworkId, env.RecipientNodeId, minor)
	case *controlv1.NetmapEnvelope_Delta:
		if p == nil {
			return fmt.Errorf("%w: nil delta payload", ErrMalformedMessage)
		}
		if size > MaxSerializedDeltaBytes {
			return ErrDeltaTooLarge
		}
		if env.BaseSeq == 0 || env.BaseSeq == math.MaxUint64 || env.Seq != env.BaseSeq+1 {
			return fmt.Errorf("%w: invalid delta sequence", ErrInvalidField)
		}
		if env.LeaseIssuedUnixS != 0 || env.LeaseExpiresUnixS != 0 {
			return fmt.Errorf("%w: delta cannot carry lease metadata", ErrInvalidField)
		}
		if p.Delta == nil {
			return fmt.Errorf("%w: nil delta", ErrMalformedMessage)
		}
		return validateNetmapDeltaForVersion(p.Delta, env.NetworkId, env.RecipientNodeId, minor)
	default:
		return fmt.Errorf("%w: missing netmap payload", ErrMalformedMessage)
	}
}

func validateNetmapSnapshotForVersion(snap *controlv1.NetmapSnapshot, networkID, recipientID string, minor uint32) error {
	if snap == nil || snap.Self == nil {
		return fmt.Errorf("%w: snapshot missing self", ErrInvalidField)
	}
	if snap.PolicyFilter != nil && minor < 2 {
		return fmt.Errorf("%w: policy_filter requires protocol 1.2", ErrMalformedMessage)
	}
	if snap.RelayMap != nil {
		if minor < 1 {
			return fmt.Errorf("%w: relay_map prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if err := ValidateRelayMap(snap.RelayMap); err != nil {
			return err
		}
	}
	if err := ValidateSelfNode(snap.Self); err != nil {
		return err
	}
	if snap.Self.NetworkId != networkID || snap.Self.NodeId != recipientID {
		return fmt.Errorf("%w: self identity mismatch", ErrInvalidField)
	}
	if len(snap.Peers) > MaxPeersPerView {
		return fmt.Errorf("%w: peers exceed %d", ErrCollectionLimit, MaxPeersPerView)
	}
	if err := validatePeerViewSliceForVersion(snap.Peers, minor); err != nil {
		return err
	}
	if err := ValidateDNSFields(snap.Self, snap.Peers, snap.DnsConfig, false, minor); err != nil {
		return err
	}
	if err := ValidateRouteFields(snap.Peers, snap.PolicyFilter, true, minor); err != nil {
		return err
	}
	if err := ValidateExitFields(snap.PolicyFilter, minor); err != nil {
		return err
	}
	if snap.PolicyFilter != nil {
		return validateSnapshotPolicy(snap, recipientID)
	}
	if len(snap.InboundGrants) > MaxInboundGrantsPerView {
		return fmt.Errorf("%w: inbound_grants exceed %d", ErrCollectionLimit, MaxInboundGrantsPerView)
	}
	for _, g := range snap.InboundGrants {
		if err := validateInboundEchoGrant(g); err != nil {
			return err
		}
	}
	return nil
}

func validateNetmapDeltaForVersion(delta *controlv1.NetmapDelta, networkID, recipientID string, minor uint32) error {
	if f := delta.PolicyFilterUpdate; f != nil {
		if minor < 2 {
			return fmt.Errorf("%w: policy_filter_update requires protocol 1.2", ErrMalformedMessage)
		}
		if len(delta.FilterUpdate.GetGrants()) != 0 {
			return fmt.Errorf("%w: policy update cannot include grants", ErrInvalidField)
		}
		if err := ValidatePolicyFilter(f, nil, recipientID); err != nil {
			return err
		}
	}
	if delta.RelayMapUpdate != nil {
		if minor < 1 {
			return fmt.Errorf("%w: relay_map_update prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if err := ValidateRelayMap(delta.RelayMapUpdate); err != nil {
			return err
		}
	}
	if delta.SelfUpdate != nil {
		if err := ValidateSelfNode(delta.SelfUpdate); err != nil {
			return err
		}
		if delta.SelfUpdate.NetworkId != networkID || delta.SelfUpdate.NodeId != recipientID {
			return fmt.Errorf("%w: self_update identity mismatch", ErrInvalidField)
		}
	}
	if len(delta.UpsertPeers) > MaxPeersPerView {
		return fmt.Errorf("%w: upsert_peers exceed %d", ErrCollectionLimit, MaxPeersPerView)
	}
	if err := validatePeerViewSliceForVersion(delta.UpsertPeers, minor); err != nil {
		return err
	}
	if err := ValidateDNSFields(delta.SelfUpdate, delta.UpsertPeers, delta.DnsConfigUpdate, true, minor); err != nil {
		return err
	}
	if err := ValidateRouteFields(delta.UpsertPeers, delta.PolicyFilterUpdate, false, minor); err != nil {
		return err
	}
	if err := ValidateExitFields(delta.PolicyFilterUpdate, minor); err != nil {
		return err
	}
	if len(delta.RemovePeerIds) > MaxPeersPerView {
		return fmt.Errorf("%w: remove_peer_ids exceed %d", ErrCollectionLimit, MaxPeersPerView)
	}
	for _, id := range delta.RemovePeerIds {
		if err := ValidateCanonicalUUID(id); err != nil {
			return err
		}
	}
	if delta.FilterUpdate != nil {
		if !delta.FilterUpdate.ReplaceAll {
			return fmt.Errorf("%w: replace_all must be true", ErrInvalidField)
		}
		if len(delta.FilterUpdate.Grants) > MaxInboundGrantsPerView {
			return fmt.Errorf("%w: filter_update grants exceed %d", ErrCollectionLimit, MaxInboundGrantsPerView)
		}
		for _, g := range delta.FilterUpdate.Grants {
			if err := validateInboundEchoGrant(g); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateSnapshotPolicy(snap *controlv1.NetmapSnapshot, selfID string) error {
	if len(snap.InboundGrants) != 0 {
		return fmt.Errorf("%w: policy filter cannot include grants", ErrInvalidField)
	}
	ids := make(map[string]struct{}, len(snap.Peers))
	for _, peer := range snap.Peers {
		ids[peer.NodeId] = struct{}{}
	}
	if err := ValidatePolicyFilter(snap.PolicyFilter, ids, selfID); err != nil {
		return err
	}
	// ADR-202: unique tuples make two outbound echo rules exactly dual-stack.
	echo := make(map[string]int, len(ids))
	for _, rule := range snap.PolicyFilter.OutboundRules {
		if rule.Protocol == controlv1.RuleProtocol_RULE_PROTOCOL_ECHO {
			echo[rule.PeerNodeId]++
		}
	}
	for _, peer := range snap.Peers {
		if peer.MayInitiateEcho != (echo[peer.NodeId] == 2) {
			return fmt.Errorf("%w: echo flag disagrees with policy", ErrInvalidField)
		}
	}
	return nil
}

// ValidatePolicyFilter checks a present filter against the complete peer set (ADR-029).
// A nil set defers membership checks until the receiver materializes a delta.
func ValidatePolicyFilter(f *controlv1.PolicyFilter, peerIDs map[string]struct{}, selfID string) error {
	if f == nil {
		return fmt.Errorf("%w: nil policy filter", ErrInvalidField)
	}
	if err := ValidateCanonicalUUID(selfID); err != nil {
		return err
	}
	if hasUnknownFields(f.ProtoReflect()) {
		return fmt.Errorf("%w: unknown policy fields", ErrMalformedMessage)
	}
	seen := make(map[string]struct{})
	for _, rules := range [][]*controlv1.PolicyRule{f.InboundRules, f.OutboundRules, f.InboundExitRules, f.OutboundExitRules} {
		if len(rules) > MaxPolicyRulesPerDirection {
			return fmt.Errorf("%w: too many policy rules", ErrCollectionLimit)
		}
		for i, rule := range rules {
			if err := validatePolicyRule(rule, selfID); err != nil {
				return err
			}
			if i > 0 {
				prev := rules[i-1]
				if cmp.Or(
					cmp.Compare(prev.PeerNodeId, rule.PeerNodeId),
					cmp.Compare(prev.Family, rule.Family),
					cmp.Compare(prev.Protocol, rule.Protocol),
				) >= 0 {
					return fmt.Errorf("%w: policy rules not strictly ordered", ErrInvalidField)
				}
			}
			if peerIDs != nil {
				if _, ok := peerIDs[rule.PeerNodeId]; !ok {
					return fmt.Errorf("%w: policy references absent peer", ErrInvalidField)
				}
				seen[rule.PeerNodeId] = struct{}{}
			}
		}
	}
	// A subnet router or its user can be visible through route rules alone.
	for _, rules := range [][]*controlv1.RouteRule{f.InboundRouteRules, f.OutboundRouteRules} {
		for _, rule := range rules {
			if rule.GetPeerNodeId() == selfID {
				return fmt.Errorf("%w: route rule peer cannot be self", ErrInvalidField)
			}
			if _, ok := peerIDs[rule.GetPeerNodeId()]; ok {
				seen[rule.GetPeerNodeId()] = struct{}{}
			}
		}
	}
	if len(seen) != len(peerIDs) {
		return fmt.Errorf("%w: peer without policy rule", ErrInvalidField)
	}
	return nil
}

func validatePolicyRule(rule *controlv1.PolicyRule, selfID string) error {
	if err := ValidateCanonicalUUID(rule.GetPeerNodeId()); err != nil {
		return err
	}
	if rule.PeerNodeId == selfID {
		return fmt.Errorf("%w: policy peer cannot be self", ErrInvalidField)
	}
	if rule.Family != controlv1.AddressFamily_ADDRESS_FAMILY_IPV4 && rule.Family != controlv1.AddressFamily_ADDRESS_FAMILY_IPV6 {
		return fmt.Errorf("%w: invalid policy family", ErrInvalidField)
	}
	return validateRulePorts(rule.Protocol, rule.DestinationPorts)
}

func validateRulePorts(protocol controlv1.RuleProtocol, ports []*controlv1.PortRange) error {
	if len(ports) > MaxPortRangesPerRule {
		return fmt.Errorf("%w: too many policy port ranges", ErrCollectionLimit)
	}
	switch protocol {
	case controlv1.RuleProtocol_RULE_PROTOCOL_ECHO:
		if len(ports) != 0 {
			return fmt.Errorf("%w: echo rule has ports", ErrInvalidField)
		}
	case controlv1.RuleProtocol_RULE_PROTOCOL_TCP, controlv1.RuleProtocol_RULE_PROTOCOL_UDP:
		if len(ports) == 0 {
			return fmt.Errorf("%w: missing policy ports", ErrInvalidField)
		}
	default:
		return fmt.Errorf("%w: invalid policy protocol", ErrInvalidField)
	}
	for i, p := range ports {
		if p == nil || p.FromPort == 0 || p.FromPort > p.ToPort || p.ToPort > math.MaxUint16 {
			return fmt.Errorf("%w: invalid policy port range", ErrInvalidField)
		}
		if i > 0 && p.FromPort <= ports[i-1].ToPort+1 {
			return fmt.Errorf("%w: policy ranges not ordered and separated", ErrInvalidField)
		}
	}
	return nil
}

// ValidateSelfNode validates SelfNode identity, addresses, and lifecycle enum.
func ValidateSelfNode(self *controlv1.SelfNode) error {
	if self == nil {
		return fmt.Errorf("%w: nil self node", ErrInvalidField)
	}
	if hasUnknownFields(self.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := ValidateCanonicalUUID(self.NodeId); err != nil {
		return err
	}
	if err := ValidateCanonicalUUID(self.NetworkId); err != nil {
		return err
	}
	if err := validateLifecycleState(self.LifecycleState); err != nil {
		return err
	}
	if len(self.NodePublicKey) != WireGuardPublicKeySize {
		return fmt.Errorf("%w: invalid node_public_key length", ErrInvalidField)
	}
	if len(self.Addresses) > MaxAddressesPerNode {
		return fmt.Errorf("%w: addresses exceed %d", ErrCollectionLimit, MaxAddressesPerNode)
	}
	if err := validateHostAddressSet(self.Addresses, false); err != nil {
		return err
	}
	return nil
}

func validatePeerViewSliceForVersion(peers []*controlv1.PeerView, minor uint32) error {
	var seenDiscoKeys map[[DiscoPublicKeySize]byte]struct{}
	for _, peer := range peers {
		if err := validatePeerViewForVersion(peer, minor); err != nil {
			return err
		}
		if len(peer.DiscoPublicKey) == DiscoPublicKeySize {
			var k [DiscoPublicKeySize]byte
			copy(k[:], peer.DiscoPublicKey)
			if seenDiscoKeys == nil {
				seenDiscoKeys = make(map[[DiscoPublicKeySize]byte]struct{}, len(peers))
			}
			if _, dup := seenDiscoKeys[k]; dup {
				return fmt.Errorf("%w: duplicate peer disco_public_key", ErrInvalidField)
			}
			seenDiscoKeys[k] = struct{}{}
		}
	}
	return nil
}

func validatePeerViewForVersion(peer *controlv1.PeerView, minor uint32) error {
	if peer == nil {
		return fmt.Errorf("%w: nil peer view", ErrInvalidField)
	}
	if err := ValidateCanonicalUUID(peer.NodeId); err != nil {
		return err
	}
	if len(peer.NodePublicKey) != WireGuardPublicKeySize {
		return fmt.Errorf("%w: invalid peer node_public_key length", ErrInvalidField)
	}
	if err := validateLifecycleState(peer.LifecycleState); err != nil {
		return err
	}
	if len(peer.AllowedIps) > MaxAddressesPerNode {
		return fmt.Errorf("%w: allowed_ips exceed %d", ErrCollectionLimit, MaxAddressesPerNode)
	}
	if err := validateHostAddressSet(peer.AllowedIps, false); err != nil {
		return err
	}
	if len(peer.Endpoints) > MaxEndpointsPerPeer {
		return fmt.Errorf("%w: endpoints exceed %d", ErrCollectionLimit, MaxEndpointsPerPeer)
	}
	for _, ep := range peer.Endpoints {
		if err := ValidateEndpoint(ep); err != nil {
			return err
		}
	}
	if len(peer.DiscoPublicKey) != 0 {
		if minor < 1 {
			return fmt.Errorf("%w: disco_public_key prohibited on protocol 1.0", ErrMalformedMessage)
		}
		if err := ValidateDiscoPublicKey(peer.DiscoPublicKey); err != nil {
			return err
		}
	}
	return ValidatePeerPathFields(peer, minor)
}

func validateInboundEchoGrant(g *controlv1.InboundEchoGrant) error {
	if g == nil {
		return fmt.Errorf("%w: nil grant", ErrInvalidField)
	}
	if err := ValidateOpaqueID(g.GrantId, 1, MaxGrantIDBytes); err != nil {
		return err
	}
	if err := ValidateCanonicalUUID(g.SourceNodeId); err != nil {
		return err
	}
	if len(g.SourceIps) > MaxSourceIPsPerGrant {
		return fmt.Errorf("%w: source_ips exceed %d", ErrCollectionLimit, MaxSourceIPsPerGrant)
	}
	if err := validateHostAddressSet(g.SourceIps, false); err != nil {
		return err
	}
	return nil
}

// ValidateEndpoint validates a P1 numeric UDP endpoint string (`ip:port` or `[ipv6]:port`, ADR-090, ADR-091).
func ValidateEndpoint(ep string) error {
	if err := ValidateOpaqueID(ep, 1, MaxEndpointStringBytes); err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !ap.IsValid() || ap.Port() == 0 {
		return fmt.Errorf("%w: invalid endpoint", ErrInvalidField)
	}
	addr := ap.Addr()
	if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() {
		return fmt.Errorf("%w: invalid endpoint address", ErrInvalidField)
	}
	return nil
}

func validateHostAddressSet(cidrs []string, requireDualStack bool) error {
	if len(cidrs) == 0 || len(cidrs) > MaxAddressesPerNode {
		return fmt.Errorf("%w: P1 requires 1 to %d host addresses", ErrInvalidField, MaxAddressesPerNode)
	}
	var seenV4, seenV6 bool
	for _, cidr := range cidrs {
		if len(cidr) == 0 || len(cidr) > MaxCIDRStringBytes {
			return fmt.Errorf("%w: invalid prefix length", ErrInvalidField)
		}
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil || !pfx.IsValid() || !pfx.IsSingleIP() || pfx.Addr().Zone() != "" ||
			pfx.Addr().Is4In6() || pfx.Addr().IsUnspecified() || pfx.Addr().IsMulticast() {
			return fmt.Errorf("%w: P1 prefix must be a valid unicast host /32 or /128", ErrInvalidField)
		}
		if pfx.Addr().Is4() {
			if seenV4 {
				return fmt.Errorf("%w: duplicate IPv4 host address", ErrInvalidField)
			}
			seenV4 = true
		} else {
			if seenV6 {
				return fmt.Errorf("%w: duplicate IPv6 host address", ErrInvalidField)
			}
			seenV6 = true
		}
	}
	if requireDualStack && (!seenV4 || !seenV6) {
		return fmt.Errorf("%w: P1 requires one IPv4 /32 and one IPv6 /128", ErrInvalidField)
	}
	return nil
}

// ValidateStrictP1NetmapEnvelope enforces strict ADR-090 / ADR-051 / ADR-045 P1
// netmap semantics on top of wire-level ValidateNetmapEnvelope for a 1.0 stream.
func ValidateStrictP1NetmapEnvelope(env *controlv1.NetmapEnvelope) error {
	return ValidateStrictP1NetmapEnvelopeForVersion(env, SupportedProtocolMinor)
}

// ValidateStrictP1NetmapEnvelopeForVersion enforces strict netmap semantics for the selected minor.
func ValidateStrictP1NetmapEnvelopeForVersion(env *controlv1.NetmapEnvelope, minor uint32) error {
	if err := ValidateNetmapEnvelopeForVersion(env, minor); err != nil {
		return err
	}
	if env.GetPolicyRevision() == 0 {
		return fmt.Errorf("%w: policy_revision must be >= 1", ErrInvalidField)
	}
	switch p := env.GetPayload().(type) {
	case *controlv1.NetmapEnvelope_Snapshot:
		if err := ValidateStrictP1SnapshotForVersion(p.Snapshot, env.GetNetworkId(), env.GetRecipientNodeId(), minor); err != nil {
			return err
		}
		issued := env.GetLeaseIssuedUnixS()
		expires := env.GetLeaseExpiresUnixS()
		if issued <= 0 || expires <= issued {
			return fmt.Errorf("%w: invalid snapshot lease window", ErrInvalidField)
		}
		if expires-issued > 24*60*60 {
			return fmt.Errorf("%w: snapshot lease exceeds 24h initial bound", ErrInvalidField)
		}
		// Guard against int64 underflow on extreme negative node-key expiry values (AB-04, AB-13).
		keyExpires := p.Snapshot.GetSelf().GetNodeKeyExpiresUnixS()
		if keyExpires <= 300 || expires > keyExpires-300 {
			return fmt.Errorf("%w: snapshot lease exceeds node-key expiry minus 5m", ErrInvalidField)
		}
		return nil

	case *controlv1.NetmapEnvelope_Delta:
		return validateStrictP1Delta(p.Delta, env.GetNetworkId(), env.GetRecipientNodeId())

	default:
		return fmt.Errorf("%w: missing netmap payload", ErrMalformedMessage)
	}
}

// ValidateStrictP1Snapshot validates a complete materialized P1 NetmapSnapshot (ADR-090) for a 1.0 stream.
func ValidateStrictP1Snapshot(snap *controlv1.NetmapSnapshot, networkID, recipientID string) error {
	return ValidateStrictP1SnapshotForVersion(snap, networkID, recipientID, SupportedProtocolMinor)
}

// ValidateStrictP1SnapshotForVersion checks the materialized view, including policy visibility (ADR-029).
func ValidateStrictP1SnapshotForVersion(snap *controlv1.NetmapSnapshot, networkID, recipientID string, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if snap != nil && hasUnknownFields(snap.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := validateNetmapSnapshotForVersion(snap, networkID, recipientID, minor); err != nil {
		return err
	}
	self := snap.GetSelf()
	if self.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE {
		return fmt.Errorf("%w: self lifecycle_state must be ACTIVE in P1", ErrInvalidField)
	}
	if err := validateHostAddressSet(self.GetAddresses(), true); err != nil {
		return err
	}
	if err := validateUniqueNames(snap); err != nil {
		return err
	}
	peerSet := make(map[string]*controlv1.PeerView, len(snap.GetPeers()))
	for _, peer := range snap.GetPeers() {
		if peer.GetNodeId() == recipientID {
			return fmt.Errorf("%w: peer list cannot include self", ErrInvalidField)
		}
		if _, dup := peerSet[peer.GetNodeId()]; dup {
			return fmt.Errorf("%w: duplicate peer node_id", ErrInvalidField)
		}
		if peer.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE {
			return fmt.Errorf("%w: P1 peer lifecycle_state must be ACTIVE", ErrInvalidField)
		}
		if err := validateHostAddressSet(peer.GetAllowedIps(), true); err != nil {
			return err
		}
		peerSet[peer.GetNodeId()] = peer
	}
	grantIDs := make(map[string]struct{}, len(snap.GetInboundGrants()))
	grantSources := make(map[string]struct{}, len(snap.GetInboundGrants()))
	for _, g := range snap.GetInboundGrants() {
		if g.GetSourceNodeId() == recipientID {
			return fmt.Errorf("%w: inbound grant source cannot be self", ErrInvalidField)
		}
		if _, dup := grantIDs[g.GetGrantId()]; dup {
			return fmt.Errorf("%w: duplicate grant_id", ErrInvalidField)
		}
		if _, dup := grantSources[g.GetSourceNodeId()]; dup {
			return fmt.Errorf("%w: duplicate grant source_node_id", ErrInvalidField)
		}
		if err := validateHostAddressSet(g.GetSourceIps(), true); err != nil {
			return err
		}
		peer, ok := peerSet[g.GetSourceNodeId()]
		if !ok {
			return fmt.Errorf("%w: inbound grant references absent peer", ErrInvalidField)
		}
		if !sameStringSet(g.GetSourceIps(), peer.GetAllowedIps()) {
			return fmt.Errorf("%w: inbound grant source_ips mismatch peer allowed_ips", ErrInvalidField)
		}
		grantIDs[g.GetGrantId()] = struct{}{}
		grantSources[g.GetSourceNodeId()] = struct{}{}
	}
	return nil
}

func validateStrictP1Delta(delta *controlv1.NetmapDelta, _, recipientID string) error {
	if su := delta.GetSelfUpdate(); su != nil {
		if su.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE {
			return fmt.Errorf("%w: self_update lifecycle_state must be ACTIVE in P1", ErrInvalidField)
		}
		if err := validateHostAddressSet(su.GetAddresses(), true); err != nil {
			return err
		}
	}
	upserted := make(map[string]struct{}, len(delta.GetUpsertPeers()))
	for _, peer := range delta.GetUpsertPeers() {
		if peer.GetNodeId() == recipientID {
			return fmt.Errorf("%w: upsert_peers cannot include self", ErrInvalidField)
		}
		if _, dup := upserted[peer.GetNodeId()]; dup {
			return fmt.Errorf("%w: duplicate upsert peer node_id", ErrInvalidField)
		}
		if peer.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE {
			return fmt.Errorf("%w: P1 peer lifecycle_state must be ACTIVE", ErrInvalidField)
		}
		if err := validateHostAddressSet(peer.GetAllowedIps(), true); err != nil {
			return err
		}
		upserted[peer.GetNodeId()] = struct{}{}
	}
	removed := make(map[string]struct{}, len(delta.GetRemovePeerIds()))
	for _, id := range delta.GetRemovePeerIds() {
		if id == recipientID {
			return fmt.Errorf("%w: remove_peer_ids cannot include self", ErrInvalidField)
		}
		if _, dup := removed[id]; dup {
			return fmt.Errorf("%w: duplicate remove_peer_id", ErrInvalidField)
		}
		if _, conflict := upserted[id]; conflict {
			return fmt.Errorf("%w: peer appears in both upsert and remove", ErrInvalidField)
		}
		removed[id] = struct{}{}
	}
	if fu := delta.GetFilterUpdate(); fu != nil {
		grantIDs := make(map[string]struct{}, len(fu.GetGrants()))
		grantSources := make(map[string]struct{}, len(fu.GetGrants()))
		for _, g := range fu.GetGrants() {
			if g.GetSourceNodeId() == recipientID {
				return fmt.Errorf("%w: inbound grant source cannot be self", ErrInvalidField)
			}
			if _, dup := grantIDs[g.GetGrantId()]; dup {
				return fmt.Errorf("%w: duplicate grant_id", ErrInvalidField)
			}
			if _, dup := grantSources[g.GetSourceNodeId()]; dup {
				return fmt.Errorf("%w: duplicate grant source_node_id", ErrInvalidField)
			}
			if err := validateHostAddressSet(g.GetSourceIps(), true); err != nil {
				return err
			}
			grantIDs[g.GetGrantId()] = struct{}{}
			grantSources[g.GetSourceNodeId()] = struct{}{}
		}
	}
	return nil
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		found := false
		for _, y := range b {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func validateLifecycleState(st controlv1.NodeLifecycleState) error {
	if st < controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_PENDING || st > controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED {
		return fmt.Errorf("%w: invalid lifecycle state", ErrInvalidField)
	}
	return nil
}

// ValidateCanonicalUUID enforces the 36-byte lowercase hyphenated RFC 9562 UUID
// text form without normalization (ADR-062).
func ValidateCanonicalUUID(s string) error {
	if len(s) != CanonicalUUIDLength {
		return fmt.Errorf("%w: invalid uuid length", ErrInvalidField)
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return fmt.Errorf("%w: invalid uuid format", ErrInvalidField)
	}
	for i := 0; i < CanonicalUUIDLength; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: uuid must be lowercase hex", ErrInvalidField)
		}
	}
	return nil
}

// ValidateOpaqueID enforces ADR-054 UTF-8 opacity without control characters.
func ValidateOpaqueID(s string, minLen, maxLen int) error {
	if len(s) < minLen || len(s) > maxLen {
		return fmt.Errorf("%w: opaque id length out of bounds", ErrInvalidField)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: invalid UTF-8", ErrInvalidField)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: control characters prohibited", ErrInvalidField)
		}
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
