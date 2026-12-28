package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const defaultClientOpIDBytes = 16

// ErrControllerTooOld reports a negotiated protocol version below 1.3 when a
// login without a pre-auth key is requested (ADR-205, ADR-206).
var ErrControllerTooOld = errors.New("enroll authenticator: controller protocol version is too old for login")

// MachineAuthenticatorConfig configures P1-07 AUTHENTICATE challenge signing for
// an already-enrolled node.
type MachineAuthenticatorConfig struct {
	Identity     *keys.Identity
	ControllerID string
	NetworkID    string
	NodeID       string
}

// AB-21: configuration diagnostics have the same boundary as the authenticator.
func (MachineAuthenticatorConfig) String() string   { return diag.Redacted }
func (MachineAuthenticatorConfig) GoString() string { return diag.Redacted }
func (MachineAuthenticatorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, diag.Redacted)
}
func (MachineAuthenticatorConfig) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }
func (MachineAuthenticatorConfig) LogValue() slog.Value         { return slog.StringValue(diag.Redacted) }

// MachineAuthenticator implements Authenticator for existing active nodes (ADR-054).
type MachineAuthenticator struct {
	identity     *keys.Identity
	controllerID string
	networkID    string
	nodeID       string
}

var _ Authenticator = (*MachineAuthenticator)(nil)

// NewMachineAuthenticator constructs a fail-closed AUTHENTICATE authenticator.
func NewMachineAuthenticator(cfg MachineAuthenticatorConfig) (*MachineAuthenticator, error) {
	if cfg.Identity == nil {
		return nil, errors.New("machine authenticator: identity required")
	}
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, fmt.Errorf("machine authenticator controller_id: %w", err)
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.NetworkID); err != nil {
		return nil, fmt.Errorf("machine authenticator network_id: %w", err)
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.NodeID); err != nil {
		return nil, fmt.Errorf("machine authenticator node_id: %w", err)
	}
	return &MachineAuthenticator{
		identity:     cfg.Identity,
		controllerID: cfg.ControllerID,
		networkID:    cfg.NetworkID,
		nodeID:       cfg.NodeID,
	}, nil
}

// PrepareChallenge constructs an AUTHENTICATE challenge request for the configured node.
func (a *MachineAuthenticator) PrepareChallenge(_ context.Context, _ controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	pub := a.identity.PublicKeys()
	return &controlv1.IssueMachineChallengeRequest{
		MachinePublicKey: append([]byte(nil), pub.Machine[:]...),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkId:        a.networkID,
		NodeId:           a.nodeID,
	}, nil
}

// SignChallenge validates the controller identity and transcript context, then
// signs the raw ADR-054 transcript with the local Ed25519 machine private key.
func (a *MachineAuthenticator) SignChallenge(_ context.Context, selectedVer controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	proof, err := buildSignedChallengeProof(
		a.identity,
		a.controllerID,
		a.networkID,
		a.nodeID,
		controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		selectedVer,
		ch,
	)
	if err != nil {
		return nil, err
	}
	return &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{Proof: proof},
	}, nil
}

// OnAuthenticated verifies that the controller returned a proof result.
func (a *MachineAuthenticator) OnAuthenticated(_ context.Context, authMsg *controlv1.ControllerMessage) error {
	if authMsg == nil || authMsg.GetProofResult() == nil {
		return errors.New("machine authenticator: expected proof_result")
	}
	return nil
}

// String redacts identity material in ordinary formatting (AB-21).
func (MachineAuthenticator) String() string { return diag.Redacted }

// GoString redacts identity material in Go-syntax formatting (AB-21).
func (MachineAuthenticator) GoString() string { return diag.Redacted }

// Format redacts identity material for every fmt verb (AB-21).
func (MachineAuthenticator) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, diag.Redacted)
}

// LogValue redacts identity material in slog (AB-21).
func (MachineAuthenticator) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// EnrollAuthenticatorConfig configures P1-05 pre-auth enrollment and ADR-032 retry.
type EnrollAuthenticatorConfig struct {
	Identity        *keys.Identity
	PreAuthKey      preauthkey.Key
	Login           bool
	NewCode         bool
	ControllerID    string
	NetworkID       string
	ClientOpID      []byte
	IncludeDiscoKey bool
	OnEnrolled      func(*controlv1.SelfNode)
}

// AB-21: configuration diagnostics must not inspect credentials or retry IDs.
func (EnrollAuthenticatorConfig) String() string   { return diag.Redacted }
func (EnrollAuthenticatorConfig) GoString() string { return diag.Redacted }
func (EnrollAuthenticatorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, diag.Redacted)
}
func (EnrollAuthenticatorConfig) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }
func (EnrollAuthenticatorConfig) LogValue() slog.Value         { return slog.StringValue(diag.Redacted) }

// EnrollAuthenticator implements Authenticator for ENROLL and ADR-032 retries.
type EnrollAuthenticator struct {
	identity        *keys.Identity
	credential      preauthkey.Key
	login           bool
	newCode         bool
	controllerID    string
	networkID       string
	clientOpID      []byte
	includeDiscoKey bool
	onEnrolled      func(*controlv1.SelfNode)

	mu   sync.Mutex
	self *controlv1.SelfNode
}

var _ Authenticator = (*EnrollAuthenticator)(nil)

// NewEnrollAuthenticator constructs a fail-closed ENROLL authenticator, retaining
// a stable client_op_id for ADR-032 identity-bound retries across reconnects.
func NewEnrollAuthenticator(cfg EnrollAuthenticatorConfig) (*EnrollAuthenticator, error) {
	if cfg.Identity == nil {
		return nil, errors.New("enroll authenticator: identity required")
	}
	if cfg.NewCode && !cfg.Login {
		return nil, errors.New("enroll authenticator: new_code requires login")
	}
	if cfg.Login && cfg.PreAuthKey.WireValue() != "" {
		return nil, errors.New("enroll authenticator: login forbids pre-auth key")
	}
	if !cfg.Login && cfg.PreAuthKey.WireValue() == "" {
		return nil, errors.New("enroll authenticator: pre-auth key required")
	}
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, fmt.Errorf("enroll authenticator controller_id: %w", err)
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.NetworkID); err != nil {
		return nil, fmt.Errorf("enroll authenticator network_id: %w", err)
	}

	var opID []byte
	if len(cfg.ClientOpID) == 0 {
		opID = make([]byte, defaultClientOpIDBytes)
		if _, err := rand.Read(opID); err != nil {
			return nil, errors.New("enroll authenticator: generate client_op_id")
		}
	} else {
		if len(cfg.ClientOpID) < controlproto.MinClientOpIDBytes || len(cfg.ClientOpID) > controlproto.MaxClientOpIDBytes {
			return nil, fmt.Errorf("enroll authenticator: invalid client_op_id length")
		}
		opID = append([]byte(nil), cfg.ClientOpID...)
	}

	return &EnrollAuthenticator{
		identity:        cfg.Identity,
		credential:      cfg.PreAuthKey,
		login:           cfg.Login,
		newCode:         cfg.NewCode,
		controllerID:    cfg.ControllerID,
		networkID:       cfg.NetworkID,
		clientOpID:      opID,
		includeDiscoKey: cfg.IncludeDiscoKey,
		onEnrolled:      cfg.OnEnrolled,
	}, nil
}

// PrepareChallenge constructs an ENROLL challenge request with an empty node_id (ADR-048).
func (a *EnrollAuthenticator) PrepareChallenge(_ context.Context, _ controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	pub := a.identity.PublicKeys()
	return &controlv1.IssueMachineChallengeRequest{
		MachinePublicKey: append([]byte(nil), pub.Machine[:]...),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		NetworkId:        a.networkID,
		NodeId:           "",
	}, nil
}

// SignChallenge signs the ADR-054 ENROLL transcript (keeping the pre-auth key out
// of the signed transcript) and attaches the enrollment payload (ADR-048).
func (a *EnrollAuthenticator) SignChallenge(_ context.Context, selectedVer controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	proof, err := buildSignedChallengeProof(
		a.identity,
		a.controllerID,
		a.networkID,
		"",
		controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		selectedVer,
		ch,
	)
	if err != nil {
		return nil, err
	}

	pub := a.identity.PublicKeys()
	var discoBytes []byte
	if a.includeDiscoKey {
		discoBytes = append([]byte(nil), pub.Disco[:]...)
	}
	var keyBytes []byte
	if a.login {
		if selectedVer.Minor < 3 {
			return nil, ErrControllerTooOld
		}
	} else {
		wireKey := a.credential.WireValue()
		if wireKey == "" {
			return nil, errors.New("enroll authenticator: pre-auth key missing")
		}
		keyBytes = []byte(wireKey)
	}

	return &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Enroll{
			Enroll: &controlv1.EnrollRequest{
				Proof:          proof,
				PreauthKey:     keyBytes,
				NodePublicKey:  append([]byte(nil), pub.Node[:]...),
				DiscoPublicKey: discoBytes,
				ClientOpId:     append([]byte(nil), a.clientOpID...),
				NewCode:        a.newCode,
			},
		},
	}, nil
}

// OnAuthenticated validates the committed SelfNode returned on ENROLL.
func (a *EnrollAuthenticator) OnAuthenticated(_ context.Context, authMsg *controlv1.ControllerMessage) error {
	if authMsg == nil || authMsg.GetEnrollResult() == nil || authMsg.GetEnrollResult().GetSelf() == nil {
		return errors.New("enroll authenticator: expected enroll_result")
	}
	self := authMsg.GetEnrollResult().GetSelf()
	if err := controlproto.ValidateSelfNode(self); err != nil {
		return fmt.Errorf("enroll authenticator: invalid self node: %w", err)
	}
	pub := a.identity.PublicKeys()
	if self.GetNetworkId() != a.networkID ||
		!bytes.Equal(self.GetNodePublicKey(), pub.Node[:]) ||
		self.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE {
		return errors.New("enroll authenticator: enrolled self identity mismatch")
	}

	cloned := proto.Clone(self).(*controlv1.SelfNode)
	a.mu.Lock()
	a.self = cloned
	a.mu.Unlock()
	if a.onEnrolled != nil {
		a.onEnrolled(proto.Clone(cloned).(*controlv1.SelfNode))
	}
	return nil
}

// EnrolledSelf returns a copy of the committed SelfNode from enrollment, or nil.
func (a *EnrollAuthenticator) EnrolledSelf() *controlv1.SelfNode {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.self == nil {
		return nil
	}
	return proto.Clone(a.self).(*controlv1.SelfNode)
}

// String redacts pre-auth and identity material in ordinary formatting (AB-21).
func (*EnrollAuthenticator) String() string { return diag.Redacted }

// GoString redacts pre-auth and identity material in Go-syntax formatting (AB-21).
func (*EnrollAuthenticator) GoString() string { return diag.Redacted }

// Format redacts pre-auth and identity material for every fmt verb (AB-21).
func (*EnrollAuthenticator) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, diag.Redacted)
}

// LogValue redacts pre-auth and identity material in slog (AB-21).
func (*EnrollAuthenticator) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

func buildSignedChallengeProof(
	identity *keys.Identity,
	expectedControllerID string,
	networkID string,
	nodeID string,
	op controlv1.MachineChallengeOperation,
	selectedVer controlproto.ProtocolVersion,
	ch *controlv1.MachineChallenge,
) (*controlv1.ProveMachineChallengeRequest, error) {
	if err := controlproto.ValidateMachineChallengeForVersion(ch, selectedVer.Minor); err != nil {
		return nil, err
	}
	// ADR-054: byte-for-byte controller_id comparison against configured identity.
	if ch.GetControllerId() != expectedControllerID {
		return nil, errors.New("controller_id mismatch")
	}
	if ch.GetSelectedMajor() != selectedVer.Major || ch.GetSelectedMinor() != selectedVer.Minor {
		return nil, errors.New("challenge version mismatch")
	}

	pub := identity.PublicKeys()
	var nonce [controlproto.NonceSize]byte
	var attemptID [controlproto.AttemptIDSize]byte
	var bootEpoch [controlproto.BootEpochSize]byte
	copy(nonce[:], ch.GetNonce())
	copy(attemptID[:], ch.GetAttemptId())
	copy(bootEpoch[:], ch.GetControllerBootEpoch())

	transcript, err := controlproto.BuildChallengeTranscriptForVersion(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attemptID,
		MachinePubKey: pub.Machine,
		BootEpoch:     bootEpoch,
		ControllerID:  expectedControllerID,
		NetworkID:     networkID,
		NodeID:        nodeID,
		Operation:     op,
		SelectedMajor: selectedVer.Major,
		SelectedMinor: selectedVer.Minor,
	}, selectedVer.Minor)
	if err != nil {
		return nil, err
	}

	sig := identity.SignChallenge(transcript)
	if len(sig) != controlproto.Ed25519SignatureSize {
		return nil, errors.New("failed to sign machine challenge")
	}

	return &controlv1.ProveMachineChallengeRequest{
		AttemptId:        append([]byte(nil), attemptID[:]...),
		MachinePublicKey: append([]byte(nil), pub.Machine[:]...),
		Signature:        sig,
		Operation:        op,
		NetworkId:        networkID,
		NodeId:           nodeID,
		SelectedMajor:    selectedVer.Major,
		SelectedMinor:    selectedVer.Minor,
	}, nil
}
