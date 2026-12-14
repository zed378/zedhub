package challenge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// HandlerConfig wires the P1-07/P1-05 controller challenge and enrollment handler.
type HandlerConfig struct {
	ControllerID string
	Repo         store.Repository
	Pepper       pepper.Secret
	Ledger       *Ledger
	MonoNow      func() time.Time
	WallNow      func() time.Time
	AllocateIPs  store.IPAllocator
	AttemptTTL   time.Duration
}

// HandlerMetrics exposes secret-free verification and enrollment outcome counters (DET-01).
type HandlerMetrics struct {
	AuthSucceeded     uint64
	AuthDeniedState   uint64
	EnrollSucceeded   uint64
	EnrollReplayed    uint64
	EnrollRejected    uint64
	RejectedContext   uint64
	RejectedSignature uint64
}

// Handler implements transport.ChallengeHandler using the ADR-040 volatile
// ledger, ADR-054 direct Ed25519 verification, and ADR-032 atomic enrollment.
type Handler struct {
	ledger      *Ledger
	repo        store.Repository
	pepper      pepper.Secret
	wallNow     func() time.Time
	allocateIPs store.IPAllocator

	authOK     atomic.Uint64
	authState  atomic.Uint64
	enrollOK   atomic.Uint64
	enrollRep  atomic.Uint64
	enrollRej  atomic.Uint64
	rejContext atomic.Uint64
	rejSig     atomic.Uint64
}

var _ transport.ChallengeHandler = (*Handler)(nil)

// NewHandler constructs a fail-closed ChallengeHandler for zedhub-controller.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Repo == nil {
		return nil, errors.New("challenge handler: repository required")
	}
	if _, ok := cfg.Pepper.Bytes(); !ok {
		return nil, errors.New("challenge handler: pepper secret required")
	}
	ledger := cfg.Ledger
	if ledger == nil {
		var err error
		ledger, err = NewLedger(LedgerConfig{
			ControllerID: cfg.ControllerID,
			AttemptTTL:   cfg.AttemptTTL,
			Now:          cfg.MonoNow,
		})
		if err != nil {
			return nil, err
		}
	}
	wallNow := cfg.WallNow
	if wallNow == nil {
		wallNow = func() time.Time { return time.Now().UTC() }
	}
	alloc := cfg.AllocateIPs
	if alloc == nil {
		alloc = ipam.AllocateLowestFree
	}
	return &Handler{
		ledger:      ledger,
		repo:        cfg.Repo,
		pepper:      cfg.Pepper,
		wallNow:     wallNow,
		allocateIPs: alloc,
	}, nil
}

// Ledger returns the handler's volatile attempt ledger.
func (h *Handler) Ledger() *Ledger {
	return h.ledger
}

// Metrics returns secret-free handler verification/enrollment counts.
func (h *Handler) Metrics() HandlerMetrics {
	return HandlerMetrics{
		AuthSucceeded:     h.authOK.Load(),
		AuthDeniedState:   h.authState.Load(),
		EnrollSucceeded:   h.enrollOK.Load(),
		EnrollReplayed:    h.enrollRep.Load(),
		EnrollRejected:    h.enrollRej.Load(),
		RejectedContext:   h.rejContext.Load(),
		RejectedSignature: h.rejSig.Load(),
	}
}

// IssueChallenge admits a challenge into the volatile ledger without touching
// SQLite or disclosing whether machine_public_key is known (ADR-040, ADR-048).
func (h *Handler) IssueChallenge(ctx context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	if err := controlproto.ValidateIssueMachineChallengeRequest(in.Request); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid challenge request")
	}
	if in.SelectedVersion.Major != controlproto.SupportedProtocolMajor || in.SelectedVersion.Minor != controlproto.SupportedProtocolMinor {
		return nil, status.Error(codes.FailedPrecondition, "unsupported protocol version")
	}

	var machinePub [controlproto.Ed25519PublicKeySize]byte
	copy(machinePub[:], in.Request.GetMachinePublicKey())

	if err := ctx.Err(); err != nil {
		return nil, mapStoreErrorToStatus(err, "challenge issuance rejected")
	}
	issued, err := h.ledger.Issue(IssueInput{
		StreamID:        in.StreamID,
		MachinePubKey:   machinePub,
		Operation:       in.Request.GetOperation(),
		NetworkID:       in.Request.GetNetworkId(),
		NodeID:          in.Request.GetNodeId(),
		SelectedVersion: in.SelectedVersion,
		TrustedSource:   in.TrustedSource,
		HasSource:       in.HasSource,
	})
	if err != nil {
		if errors.Is(err, ErrLedgerExhausted) {
			return nil, status.Error(codes.ResourceExhausted, "challenge capacity reached")
		}
		return nil, status.Error(codes.InvalidArgument, "challenge issuance rejected")
	}

	return &controlv1.MachineChallenge{
		Nonce:               append([]byte(nil), issued.Nonce[:]...),
		AttemptId:           append([]byte(nil), issued.AttemptID[:]...),
		ControllerBootEpoch: append([]byte(nil), issued.BootEpoch[:]...),
		ControllerId:        issued.ControllerID,
		SelectedMajor:       issued.SelectedVersion.Major,
		SelectedMinor:       issued.SelectedVersion.Minor,
	}, nil
}

// VerifyAndConsumeProof atomically consumes a pending AUTHENTICATE attempt,
// verifies its direct Ed25519 signature over the ADR-054 transcript through the
// ADR-060 admission gate, and verifies active membership and key expiry.
func (h *Handler) VerifyAndConsumeProof(ctx context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	if err := controlproto.ValidateProveMachineChallengeRequest(in.Proof, controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid challenge proof")
	}
	if in.SelectedVersion.Major != controlproto.SupportedProtocolMajor || in.SelectedVersion.Minor != controlproto.SupportedProtocolMinor {
		return nil, status.Error(codes.FailedPrecondition, "unsupported protocol version")
	}

	claimed, err := h.claimAndVerifyProof(in.StreamID, in.SelectedVersion, in.Proof, admit)
	if err != nil {
		return nil, err
	}

	rec, err := h.repo.GetNodeByMachinePubKey(ctx, claimed.MachinePubKey)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.authState.Add(1)
			return nil, status.Error(codes.Unauthenticated, "unknown machine identity")
		}
		return nil, mapStoreErrorToStatus(err, "membership lookup failed")
	}
	if rec == nil {
		return nil, status.Error(codes.Internal, "membership lookup failed")
	}

	if rec.Node.NetworkID.String() != claimed.NetworkID || rec.Node.NodeID.String() != claimed.NodeID {
		h.authState.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node identity scope mismatch")
	}
	if rec.Node.State != store.NodeStateActive {
		h.authState.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node membership is not active")
	}
	nowUnix := h.wallNow().UTC().Unix()
	if rec.ActiveKey.ExpiresAt <= nowUnix {
		h.authState.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node key expired")
	}

	// ADR-040/ADR-046: a membership read may finish as cancellation or expiry
	// occurs; completing the read must not extend the proof's authority.
	if err := ctx.Err(); err != nil {
		return nil, mapStoreErrorToStatus(err, "membership lookup failed")
	}
	if !h.ledger.now().Before(claimed.Deadline) {
		return nil, status.Error(codes.Unauthenticated, "challenge expired")
	}

	h.authOK.Add(1)
	return &transport.AuthenticatedSession{
		StreamID:        in.StreamID,
		AttemptID:       claimed.AttemptID,
		MachinePubKey:   claimed.MachinePubKey,
		NetworkID:       claimed.NetworkID,
		NodeID:          claimed.NodeID,
		SelectedVersion: claimed.SelectedVersion,
	}, nil
}

// VerifyAndEnroll atomically consumes a pending ENROLL attempt, verifies its
// Ed25519 proof over the empty-node-ID transcript, and executes the ADR-032
// atomic pre-auth redemption or identical retry transaction.
func (h *Handler) VerifyAndEnroll(ctx context.Context, in transport.VerifyEnrollInput, admit transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	if err := controlproto.ValidateEnrollRequest(in.Enroll); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid enrollment request")
	}
	if in.SelectedVersion.Major != controlproto.SupportedProtocolMajor || in.SelectedVersion.Minor != controlproto.SupportedProtocolMinor {
		return nil, status.Error(codes.FailedPrecondition, "unsupported protocol version")
	}

	claimed, err := h.claimAndVerifyProof(in.StreamID, in.SelectedVersion, in.Enroll.GetProof(), admit)
	if err != nil {
		h.enrollRej.Add(1)
		return nil, err
	}

	netID, err := store.ParseID(claimed.NetworkID)
	if err != nil {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.InvalidArgument, "invalid network identifier")
	}
	pepBytes, ok := h.pepper.Bytes()
	if !ok {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.FailedPrecondition, "enrollment verifier unavailable")
	}
	defer clear(pepBytes[:])

	var wgPub [controlproto.WireGuardPublicKeySize]byte
	copy(wgPub[:], in.Enroll.GetNodePublicKey())

	var discoPtr *[controlproto.DiscoPublicKeySize]byte
	if len(in.Enroll.GetDiscoPublicKey()) == controlproto.DiscoPublicKeySize {
		var disco [controlproto.DiscoPublicKeySize]byte
		copy(disco[:], in.Enroll.GetDiscoPublicKey())
		discoPtr = &disco
	}

	tokenCopy := append([]byte(nil), in.Enroll.GetPreauthKey()...)
	defer clear(tokenCopy)

	clientOpCopy := append([]byte(nil), in.Enroll.GetClientOpId()...)
	nowUnix := h.wallNow().UTC().Unix()

	res, err := h.repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     clientOpCopy,
		MachinePubKey:  claimed.MachinePubKey,
		NodePubKey:     wgPub,
		DiscoPubKey:    discoPtr,
		NodeName:       defaultNodeName(claimed.MachinePubKey),
		PresentedToken: tokenCopy,
		Pepper:         pepBytes,
		AllocateIPs:    h.allocateIPs,
		NowUnix:        nowUnix,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit: store.AuditInput{
			Actor:        "agent:machine-key",
			Action:       "node.enroll",
			TargetType:   "node",
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		h.enrollRej.Add(1)
		return nil, mapStoreErrorToStatus(err, "enrollment rejected")
	}

	// ADR-040/ADR-046: a committed enrollment may finish after cancellation or
	// expiry; recover it with a fresh ADR-032 retry rather than grant late authority.
	if err := ctx.Err(); err != nil {
		h.enrollRej.Add(1)
		return nil, mapStoreErrorToStatus(err, "enrollment rejected")
	}
	if !h.ledger.now().Before(claimed.Deadline) {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.Unauthenticated, "challenge expired")
	}
	if res == nil {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.Internal, "enrollment rejected")
	}
	if res.Node.Node.NetworkID != netID || res.Node.Node.MachinePubKey != claimed.MachinePubKey || res.Node.ActiveKey.NodePubKey != wgPub {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node identity scope mismatch")
	}
	if res.Node.Node.State != store.NodeStateActive {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node membership is not active")
	}
	if res.Node.ActiveKey.ExpiresAt <= nowUnix {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.PermissionDenied, "node key expired")
	}

	self := nodeRecordToSelfNode(res.Node)
	if err := controlproto.ValidateSelfNode(self); err != nil {
		h.enrollRej.Add(1)
		return nil, status.Error(codes.Internal, "enrollment rejected")
	}

	if res.Replayed {
		h.enrollRep.Add(1)
	} else {
		h.enrollOK.Add(1)
	}

	return &transport.EnrollAuthResult{
		Session: &transport.AuthenticatedSession{
			StreamID:        in.StreamID,
			AttemptID:       claimed.AttemptID,
			MachinePubKey:   claimed.MachinePubKey,
			NetworkID:       claimed.NetworkID,
			NodeID:          res.Node.Node.NodeID.String(),
			SelectedVersion: claimed.SelectedVersion,
		},
		Self: self,
	}, nil
}

func (h *Handler) claimAndVerifyProof(
	streamID uint64,
	selectedVer controlproto.ProtocolVersion,
	proof *controlv1.ProveMachineChallengeRequest,
	admit transport.ProofAdmissionGate,
) (*ClaimedAttempt, error) {
	var attemptID [controlproto.AttemptIDSize]byte
	copy(attemptID[:], proof.GetAttemptId())

	// Step 1 (ADR-040): atomically claim and consume before admission or Ed25519 work.
	claimed, err := h.ledger.Claim(streamID, attemptID)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid or expired challenge")
	}

	// Step 2 (ADR-060): enforce bounded verifier workers and rate limits after consumption.
	if admit != nil {
		release, admitErr := admit(claimed.MachinePubKey)
		if admitErr != nil {
			if status.Code(admitErr) != codes.OK {
				return nil, admitErr
			}
			return nil, status.Error(codes.ResourceExhausted, "proof verification budget exhausted")
		}
		defer release()
	}

	// Step 3: verify submitted proof context matches the immutable claimed attempt.
	var presentedPub [controlproto.Ed25519PublicKeySize]byte
	copy(presentedPub[:], proof.GetMachinePublicKey())
	if claimed.MachinePubKey != presentedPub ||
		claimed.Operation != proof.GetOperation() ||
		claimed.NetworkID != proof.GetNetworkId() ||
		claimed.NodeID != proof.GetNodeId() ||
		claimed.SelectedVersion != selectedVer ||
		proof.GetSelectedMajor() != selectedVer.Major ||
		proof.GetSelectedMinor() != selectedVer.Minor {
		h.rejContext.Add(1)
		return nil, status.Error(codes.Unauthenticated, "challenge context mismatch")
	}

	// Step 4 (ADR-054): reconstruct canonical transcript and verify raw signature with Ed25519 only.
	transcript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         claimed.Nonce,
		AttemptID:     claimed.AttemptID,
		MachinePubKey: claimed.MachinePubKey,
		BootEpoch:     claimed.BootEpoch,
		ControllerID:  claimed.ControllerID,
		NetworkID:     claimed.NetworkID,
		NodeID:        claimed.NodeID,
		Operation:     claimed.Operation,
		SelectedMajor: claimed.SelectedVersion.Major,
		SelectedMinor: claimed.SelectedVersion.Minor,
	})
	if err != nil {
		h.rejContext.Add(1)
		return nil, status.Error(codes.Unauthenticated, "invalid challenge transcript")
	}
	if !ed25519.Verify(claimed.MachinePubKey[:], transcript, proof.GetSignature()) {
		h.rejSig.Add(1)
		return nil, status.Error(codes.Unauthenticated, "invalid machine signature")
	}

	// Step 5: recheck monotonic acceptance deadline after verification.
	if !h.ledger.now().Before(claimed.Deadline) {
		return nil, status.Error(codes.Unauthenticated, "challenge expired")
	}
	return claimed, nil
}

func defaultNodeName(machinePub [controlproto.Ed25519PublicKeySize]byte) string {
	return fmt.Sprintf("node-%x", machinePub[:6])
}

func nodeRecordToSelfNode(rec store.NodeRecord) *controlv1.SelfNode {
	v4 := netip.AddrFrom4(rec.Allocation.IPv4).String() + "/32"
	v6 := netip.AddrFrom16(rec.Allocation.IPv6).String() + "/128"
	return &controlv1.SelfNode{
		NodeId:              rec.Node.NodeID.String(),
		NetworkId:           rec.Node.NetworkID.String(),
		LifecycleState:      nodeStateToProto(rec.Node.State),
		NodePublicKey:       append([]byte(nil), rec.ActiveKey.NodePubKey[:]...),
		Addresses:           []string{v4, v6},
		NodeKeyExpiresUnixS: rec.ActiveKey.ExpiresAt,
	}
}

func nodeStateToProto(s store.NodeState) controlv1.NodeLifecycleState {
	switch s {
	case store.NodeStateActive:
		return controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE
	case store.NodeStateDisabled:
		return controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_DISABLED
	case store.NodeStateExpired:
		return controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_EXPIRED
	case store.NodeStateRemoved:
		return controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED
	default:
		return controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_UNSPECIFIED
	}
}

func mapStoreErrorToStatus(err error, fallback string) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request deadline exceeded")
	case errors.Is(err, store.ErrInvalidCredential),
		errors.Is(err, store.ErrCredentialExpired),
		errors.Is(err, store.ErrCredentialRevoked),
		errors.Is(err, store.ErrCredentialConsumed):
		return status.Error(codes.Unauthenticated, "enrollment credential rejected")
	case errors.Is(err, store.ErrApprovalUnsupported),
		errors.Is(err, store.ErrInvalidTransition),
		errors.Is(err, store.ErrPoolExhausted),
		errors.Is(err, store.ErrNotFound):
		return status.Error(codes.FailedPrecondition, fallback)
	case errors.Is(err, store.ErrConflict):
		return status.Error(codes.AlreadyExists, "enrollment identity conflict")
	case errors.Is(err, store.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, "invalid enrollment parameters")
	case errors.Is(err, store.ErrBusy):
		return status.Error(codes.Unavailable, "controller storage busy")
	default:
		return status.Error(codes.Internal, fallback)
	}
}
