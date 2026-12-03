package controlproto

import (
	"fmt"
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

// DecodeAgentMessage validates wire bounds before unmarshaling and checks all
// ADR-046 / ADR-054 / ADR-072 / ADR-083 constraints.
func DecodeAgentMessage(raw []byte) (*controlv1.AgentMessage, error) {
	var msg controlv1.AgentMessage
	if err := DecodeAgentMessageInto(raw, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// DecodeAgentMessageInto validates wire bounds before unmarshaling directly into target.
func DecodeAgentMessageInto(raw []byte, target *controlv1.AgentMessage) error {
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessage(raw, kindAgentMessage, false); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	return ValidateAgentMessage(target)
}

// DecodeControllerMessage validates wire bounds before unmarshaling and checks
// all ADR-046 / ADR-054 / ADR-068 / ADR-083 constraints.
func DecodeControllerMessage(raw []byte) (*controlv1.ControllerMessage, error) {
	var msg controlv1.ControllerMessage
	if err := DecodeControllerMessageInto(raw, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// DecodeControllerMessageInto validates wire bounds before unmarshaling directly into target.
func DecodeControllerMessageInto(raw []byte, target *controlv1.ControllerMessage) error {
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessage(raw, kindControllerMessage, false); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	return ValidateControllerMessage(target)
}

// DecodeNetmapEnvelope validates wire bounds before unmarshaling a NetmapEnvelope.
func DecodeNetmapEnvelope(raw []byte) (*controlv1.NetmapEnvelope, error) {
	var env controlv1.NetmapEnvelope
	if err := DecodeNetmapEnvelopeInto(raw, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// DecodeNetmapEnvelopeInto validates wire bounds before unmarshaling directly into target.
func DecodeNetmapEnvelopeInto(raw []byte, target *controlv1.NetmapEnvelope) error {
	if target == nil {
		return fmt.Errorf("%w: nil target", ErrMalformedMessage)
	}
	if err := prescanMessage(raw, kindNetmapEnvelope, false); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	return ValidateNetmapEnvelope(target)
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
	if err := ValidateVersionHelloRequest(req); err != nil {
		return ProtocolVersion{}, err
	}
	return ProtocolVersion{Major: SupportedProtocolMajor, Minor: SupportedProtocolMinor}, nil
}

// ValidateVersionHelloRequest checks that the version range is well-formed and
// contains P1's sole supported version 1.0 (ADR-083).
func ValidateVersionHelloRequest(req *controlv1.VersionHelloRequest) error {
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
	if req.MinimumMinor > SupportedProtocolMinor {
		return fmt.Errorf("%w: minor 0 unsupported by offer", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateVersionHelloResponse checks the controller's selected version against
// the agent's offered range and P1's supported version 1.0 (ADR-048, ADR-083).
func ValidateVersionHelloResponse(offered *controlv1.VersionHelloRequest, resp *controlv1.VersionHelloResponse) (ProtocolVersion, error) {
	if offered == nil || resp == nil {
		return ProtocolVersion{}, fmt.Errorf("%w: missing hello response", ErrUnsupportedVersion)
	}
	if hasUnknownFields(resp.ProtoReflect()) {
		return ProtocolVersion{}, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if resp.SelectedMajor != SupportedProtocolMajor || resp.SelectedMinor != SupportedProtocolMinor {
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

// ValidateAgentMessage checks size, unknown fields, oneof presence, and field rules.
func ValidateAgentMessage(msg *controlv1.AgentMessage) error {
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
		return ValidateVersionHelloRequest(p.Hello)
	case *controlv1.AgentMessage_ChallengeRequest:
		return ValidateIssueMachineChallengeRequest(p.ChallengeRequest)
	case *controlv1.AgentMessage_Proof:
		return ValidateProveMachineChallengeRequest(p.Proof, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_UNSPECIFIED)
	case *controlv1.AgentMessage_Enroll:
		return ValidateEnrollRequest(p.Enroll)
	case *controlv1.AgentMessage_NetmapRequest:
		return ValidateSubscribeNetmapRequest(p.NetmapRequest)
	default:
		return fmt.Errorf("%w: empty or unknown payload", ErrMalformedMessage)
	}
}

// ValidateControllerMessage checks size, unknown fields, oneof presence, and field rules.
func ValidateControllerMessage(msg *controlv1.ControllerMessage) error {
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
		if p.Hello == nil {
			return fmt.Errorf("%w: nil hello", ErrMalformedMessage)
		}
		if p.Hello.SelectedMajor != SupportedProtocolMajor || p.Hello.SelectedMinor != SupportedProtocolMinor {
			return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
		}
		return nil
	case *controlv1.ControllerMessage_Challenge:
		return ValidateMachineChallenge(p.Challenge)
	case *controlv1.ControllerMessage_ProofResult:
		if p.ProofResult == nil {
			return fmt.Errorf("%w: nil proof_result", ErrMalformedMessage)
		}
		return nil
	case *controlv1.ControllerMessage_EnrollResult:
		if p.EnrollResult == nil || p.EnrollResult.Self == nil {
			return fmt.Errorf("%w: missing enroll_result self", ErrMalformedMessage)
		}
		return ValidateSelfNode(p.EnrollResult.Self)
	case *controlv1.ControllerMessage_Netmap:
		if p.Netmap != nil && p.Netmap.GetDelta() != nil && size > MaxSerializedDeltaBytes {
			return ErrDeltaTooLarge
		}
		return ValidateNetmapEnvelope(p.Netmap)
	default:
		return fmt.Errorf("%w: empty or unknown payload", ErrMalformedMessage)
	}
}

// ValidateIssueMachineChallengeRequest validates challenge issuance inputs (ADR-054, ADR-062).
func ValidateIssueMachineChallengeRequest(req *controlv1.IssueMachineChallengeRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil challenge request", ErrMalformedMessage)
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

// ValidateMachineChallenge validates controller challenge fields (ADR-040, ADR-054).
func ValidateMachineChallenge(ch *controlv1.MachineChallenge) error {
	if ch == nil {
		return fmt.Errorf("%w: nil challenge", ErrMalformedMessage)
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
	if ch.SelectedMajor != SupportedProtocolMajor || ch.SelectedMinor != SupportedProtocolMinor {
		return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateProveMachineChallengeRequest validates proof fields and optional operation lock.
func ValidateProveMachineChallengeRequest(req *controlv1.ProveMachineChallengeRequest, expectedOp controlv1.MachineChallengeOperation) error {
	if req == nil {
		return fmt.Errorf("%w: nil proof", ErrMalformedMessage)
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
	if req.SelectedMajor != SupportedProtocolMajor || req.SelectedMinor != SupportedProtocolMinor {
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

// ValidateEnrollRequest validates ENROLL proof and ADR-072 / ADR-061 payload bounds.
func ValidateEnrollRequest(req *controlv1.EnrollRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil enroll request", ErrMalformedMessage)
	}
	if err := ValidateProveMachineChallengeRequest(req.Proof, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL); err != nil {
		return err
	}
	if len(req.PreauthKey) > MaxPreAuthKeyWireBytes {
		return fmt.Errorf("%w: preauth_key exceeds 128 bytes", ErrInvalidField)
	}
	// ADR-072: strict canonical zhpa_ + base64url check before verifier work.
	if _, err := preauthkey.Parse(string(req.PreauthKey)); err != nil {
		return fmt.Errorf("%w: malformed preauth_key", ErrInvalidField)
	}
	if len(req.NodePublicKey) != WireGuardPublicKeySize {
		return fmt.Errorf("%w: invalid node_public_key length", ErrInvalidField)
	}
	if len(req.DiscoPublicKey) != 0 && len(req.DiscoPublicKey) != DiscoPublicKeySize {
		return fmt.Errorf("%w: invalid disco_public_key length", ErrInvalidField)
	}
	if len(req.ClientOpId) < MinClientOpIDBytes || len(req.ClientOpId) > MaxClientOpIDBytes {
		return fmt.Errorf("%w: invalid client_op_id length", ErrInvalidField)
	}
	return nil
}

// ValidateSubscribeNetmapRequest checks version fields on SubscribeNetmapRequest.
func ValidateSubscribeNetmapRequest(req *controlv1.SubscribeNetmapRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil netmap request", ErrMalformedMessage)
	}
	if req.ProtocolMajor != SupportedProtocolMajor || req.ProtocolMinor != SupportedProtocolMinor {
		return fmt.Errorf("%w: unsupported protocol version", ErrUnsupportedVersion)
	}
	return nil
}

// ValidateNetmapEnvelope validates envelope bindings, bounds, and snapshot/delta rules.
func ValidateNetmapEnvelope(env *controlv1.NetmapEnvelope) error {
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
	if env.ProtocolMajor != SupportedProtocolMajor || env.ProtocolMinor != SupportedProtocolMinor {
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
		if env.BaseSeq != 0 {
			return fmt.Errorf("%w: snapshot base_seq must be 0", ErrInvalidField)
		}
		if p.Snapshot == nil {
			return fmt.Errorf("%w: nil snapshot", ErrMalformedMessage)
		}
		return validateNetmapSnapshot(p.Snapshot, env.NetworkId, env.RecipientNodeId)
	case *controlv1.NetmapEnvelope_Delta:
		if size > MaxSerializedDeltaBytes {
			return ErrDeltaTooLarge
		}
		if env.BaseSeq == 0 || env.Seq != env.BaseSeq+1 {
			return fmt.Errorf("%w: invalid delta sequence", ErrInvalidField)
		}
		if env.LeaseIssuedUnixS != 0 || env.LeaseExpiresUnixS != 0 {
			return fmt.Errorf("%w: delta cannot carry lease metadata", ErrInvalidField)
		}
		if p.Delta == nil {
			return fmt.Errorf("%w: nil delta", ErrMalformedMessage)
		}
		return validateNetmapDelta(p.Delta, env.NetworkId, env.RecipientNodeId)
	default:
		return fmt.Errorf("%w: missing netmap payload", ErrMalformedMessage)
	}
}

func validateNetmapSnapshot(snap *controlv1.NetmapSnapshot, networkID, recipientID string) error {
	if snap.Self == nil {
		return fmt.Errorf("%w: snapshot missing self", ErrInvalidField)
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
	for _, peer := range snap.Peers {
		if err := validatePeerView(peer); err != nil {
			return err
		}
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

func validateNetmapDelta(delta *controlv1.NetmapDelta, networkID, recipientID string) error {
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
	for _, peer := range delta.UpsertPeers {
		if err := validatePeerView(peer); err != nil {
			return err
		}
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
			return fmt.Errorf("%w: replace_all must be true in P1", ErrInvalidField)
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

// ValidateSelfNode validates SelfNode identity, addresses, and lifecycle enum.
func ValidateSelfNode(self *controlv1.SelfNode) error {
	if self == nil {
		return fmt.Errorf("%w: nil self node", ErrInvalidField)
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
	for _, cidr := range self.Addresses {
		if err := validateHostPrefix(cidr); err != nil {
			return err
		}
	}
	return nil
}

func validatePeerView(peer *controlv1.PeerView) error {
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
	for _, cidr := range peer.AllowedIps {
		if err := validateHostPrefix(cidr); err != nil {
			return err
		}
	}
	if len(peer.Endpoints) > MaxEndpointsPerPeer {
		return fmt.Errorf("%w: endpoints exceed %d", ErrCollectionLimit, MaxEndpointsPerPeer)
	}
	for _, ep := range peer.Endpoints {
		if err := ValidateOpaqueID(ep, 1, MaxEndpointStringBytes); err != nil {
			return err
		}
		if _, err := netip.ParseAddrPort(ep); err != nil {
			return fmt.Errorf("%w: invalid endpoint", ErrInvalidField)
		}
	}
	return nil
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
	for _, cidr := range g.SourceIps {
		if err := validateHostPrefix(cidr); err != nil {
			return err
		}
	}
	return nil
}

func validateLifecycleState(st controlv1.NodeLifecycleState) error {
	if st < controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_PENDING || st > controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED {
		return fmt.Errorf("%w: invalid lifecycle state", ErrInvalidField)
	}
	return nil
}

func validateHostPrefix(s string) error {
	if len(s) == 0 || len(s) > MaxCIDRStringBytes {
		return fmt.Errorf("%w: invalid prefix length", ErrInvalidField)
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil || !pfx.IsSingleIP() {
		return fmt.Errorf("%w: P1 prefix must be a host /32 or /128", ErrInvalidField)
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
