package store

import "errors"

// Failures of join-request operations (P3-08, ADR-205, ADR-206).
var (
	// ErrMachineKeyUsed refuses a join request whose machine key belongs to a
	// disabled or removed node, or to a node or open request in another network.
	ErrMachineKeyUsed = errors.New("machine key is already in use")
	// ErrJoinRequestLimit bounds open join requests (AB-05).
	ErrJoinRequestLimit = errors.New("too many open join requests")
)

const (
	// JoinCodeLifetimeSeconds is how long a login code stays valid (initial value, ADR-206).
	JoinCodeLifetimeSeconds = int64(10 * 60)
	// JoinApprovalWaitSeconds is how long a request waits for approval (initial value, ADR-206).
	JoinApprovalWaitSeconds = int64(24 * 60 * 60)
	// ClosedJoinRetentionSeconds is how long closed join requests are kept before deletion (initial value).
	ClosedJoinRetentionSeconds = int64(24 * 60 * 60)

	// JoinReplaceIntervalSeconds bounds how often one device replaces its code or
	// its request, because each time writes audit rows (initial value, AB-05).
	JoinReplaceIntervalSeconds = int64(30)

	// Limits of open join requests, initial values (AB-05).
	MaxAwaitingUserPerNetwork     = 16
	MaxAwaitingUserTotal          = 256
	MaxAwaitingApprovalPerNetwork = 50
	MaxSuggestedNameLen           = 64

	// NodeReauthChangeKind is the netmap_outbox change_kind of a re-authentication.
	NodeReauthChangeKind = "node.reauth"
	// NodeKeyRotateChangeKind is the netmap_outbox change_kind of a node key rotation.
	NodeKeyRotateChangeKind = "node.key.rotate"

	// Audit actions of join-request operations.
	AuditActionJoinCreate    = "join_request.create"
	AuditActionJoinConfirm   = "join_request.confirm"
	AuditActionJoinApprove   = "node.approve"
	AuditActionJoinReject    = "node.reject"
	AuditActionJoinExpire    = "join_request.expire"
	AuditActionJoinVoid      = "join_request.void"
	AuditActionNodeReauth    = "node.reauth"
	AuditActionNodeKeyRotate = "node.key.rotate"

	// AuditActorJoinExpiry is the audit actor used when an overdue request expires.
	AuditActorJoinExpiry = "system:join-expiry"
)

// JoinPurpose classifies whether a join request enrolls a new node or re-authenticates one.
type JoinPurpose string

const (
	JoinPurposeEnroll JoinPurpose = "enroll"
	JoinPurposeReauth JoinPurpose = "reauth"
)

// IsValid reports whether p is a known join purpose.
func (p JoinPurpose) IsValid() bool {
	return p == JoinPurposeEnroll || p == JoinPurposeReauth
}

// JoinState is the lifecycle state of a join request.
type JoinState string

const (
	JoinStateAwaitingUser     JoinState = "awaiting_user"
	JoinStateAwaitingApproval JoinState = "awaiting_approval"
	JoinStateClosed           JoinState = "closed"
)

// IsValid reports whether s is a known join-request state.
func (s JoinState) IsValid() bool {
	return s == JoinStateAwaitingUser || s == JoinStateAwaitingApproval || s == JoinStateClosed
}

// JoinOutcome is the terminal outcome of a closed join request.
type JoinOutcome string

const (
	JoinOutcomeApproved JoinOutcome = "approved"
	JoinOutcomeRejected JoinOutcome = "rejected"
	JoinOutcomeExpired  JoinOutcome = "expired"
	JoinOutcomeVoided   JoinOutcome = "voided"
)

// IsValid reports whether o is a known join-request outcome.
func (o JoinOutcome) IsValid() bool {
	switch o {
	case JoinOutcomeApproved, JoinOutcomeRejected, JoinOutcomeExpired, JoinOutcomeVoided:
		return true
	default:
		return false
	}
}

// JoinRequest represents a device waiting to join or re-authenticate (ADR-205, ADR-206).
// For purpose enroll, RequestID is the future node_id. The code hash is never returned.
type JoinRequest struct {
	RequestID         ID
	NetworkID         ID
	Purpose           JoinPurpose
	NodeID            *ID
	MachinePubKey     [32]byte
	NodePubKey        [32]byte
	DiscoPubKey       *[32]byte
	ClientOpID        []byte
	SuggestedName     string
	State             JoinState
	Outcome           *JoinOutcome
	CredentialID      *ID
	ConfirmedByUserID *ID
	CreatedAt         int64
	UpdatedAt         int64
	ExpiresAt         int64
	ClosedAt          *int64
}

// CreateJoinRequestParams opens a login request without a pre-auth key or asks
// for its state. A nil CodeHMAC only asks (ADR-206).
type CreateJoinRequestParams struct {
	RequestID     ID
	NetworkID     ID
	MachinePubKey [32]byte
	NodePubKey    [32]byte
	DiscoPubKey   *[32]byte
	ClientOpID    []byte
	SuggestedName string
	CodeHMAC      *[32]byte
	NowUnix       int64
	Audit         AuditInput
}

// ConfirmJoinRequestParams confirms a login code as a signed-in user.
type ConfirmJoinRequestParams struct {
	CodeHMAC      [32]byte
	MachinePubKey [32]byte
	UserID        ID
	AllocateIPs   IPAllocator
	NowUnix       int64
	Audit         AuditInput
}

// ApproveJoinRequestParams approves an awaiting_approval join request.
type ApproveJoinRequestParams struct {
	NetworkID   ID
	RequestID   ID
	TagIDs      []ID
	AllocateIPs IPAllocator
	NowUnix     int64
	Audit       AuditInput
}

// RejectJoinRequestParams rejects an open join request.
type RejectJoinRequestParams struct {
	NetworkID ID
	RequestID ID
	NowUnix   int64
	Audit     AuditInput
}

// JoinRequestResult returns the updated join request and, when approved, the node record.
type JoinRequestResult struct {
	Request *JoinRequest
	Node    *NodeRecord
}
