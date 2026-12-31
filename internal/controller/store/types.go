package store

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
)

const (
	// ADR-142 initial value; change only by a later ADR after measurement.
	RemovedNodeRetentionSeconds = int64(90 * 24 * 60 * 60)
	// ADR-141 initial value; change only by a later ADR after measurement.
	MaxMaintenanceBatchRows = 1000
	// DefaultPageLimit is the default cursor pagination page size (initial value, 00-API-STANDARDS.md).
	DefaultPageLimit = 50
	// MaxPageLimit is the maximum cursor pagination page size (initial value, 00-API-STANDARDS.md).
	MaxPageLimit = 200
	// DefaultRetryRetentionSeconds is the 30-day initial retention window for enrollment retry bindings (ADR-061).
	DefaultRetryRetentionSeconds = int64(30 * 24 * 60 * 60)
	// DefaultOutboxRetentionSeconds is the 30-day initial retention window for netmap_outbox (ADR-061).
	DefaultOutboxRetentionSeconds = int64(30 * 24 * 60 * 60)
	// MaxSignedRevision is 2^63-1; SQLite INTEGER is signed so policy_revision refuses increments at this value (ADR-061).
	MaxSignedRevision = uint64(math.MaxInt64)
	// MaxClientOpIDLen is the upper bound on client_op_id length in enrollment_retry_bindings (ADR-061).
	MaxClientOpIDLen = 128
	// AuditActionSystemBootstrap is the audit action recorded by one-time controller bootstrap (ADR-071, P1-03).
	AuditActionSystemBootstrap = "system.bootstrap"
	// AuditActionNetworkCreate is the audit action recorded when creating a network (P1-03).
	AuditActionNetworkCreate = "network.create"
	// AuditActionNetworkUpdate is the audit action recorded when updating a network (P1-03).
	AuditActionNetworkUpdate = "network.update"
	// AuditActionNetworkDelete is the audit action recorded when deleting an empty network (P1-03).
	AuditActionNetworkDelete = "network.delete"
)

// NetworkNodeCounts summarizes node counts by lifecycle state for a network (P1-03).
type NetworkNodeCounts struct {
	Total    int64
	Active   int64
	Disabled int64
	Expired  int64
	Removed  int64
}

// Installation represents the one-time controller bootstrap state (ADR-071, P1-03).
type Installation struct {
	InstallationID ID
	BootstrappedAt int64
}

// BootstrapInstallationParams defines inputs for one-time controller bootstrap with an atomic audit event (ADR-071).
type BootstrapInstallationParams struct {
	InstallationID ID
	BootstrappedAt int64
	Audit          AuditInput
}

// NodeState represents canonical node lifecycle states persisted in P1 (ADR-032, ADR-061).
type NodeState string

const (
	NodeStateActive   NodeState = "active"
	NodeStateDisabled NodeState = "disabled"
	NodeStateExpired  NodeState = "expired"
	NodeStateRemoved  NodeState = "removed"
)

// IsValid reports whether s is an accepted P1 SQL node state.
func (s NodeState) IsValid() bool {
	switch s {
	case NodeStateActive, NodeStateDisabled, NodeStateExpired, NodeStateRemoved:
		return true
	default:
		return false
	}
}

// Network represents a persisted Zedhub network tenancy boundary (ADR-010, ADR-051, ADR-061).
type Network struct {
	NetworkID        ID
	Name             string
	IPv4Prefix       string
	IPv6ULAPrefix    string
	RequireApproval  bool
	NodeKeyLifetimeS int64
	PolicyRevision   uint64
	CreatedAt        int64
	UpdatedAt        int64
}

// Node represents a persisted node membership row (ADR-032, ADR-061, ADR-091).
type Node struct {
	NodeID        ID
	NetworkID     ID
	MachinePubKey [32]byte
	State         NodeState
	Name          string
	Endpoint      string
	CreatedAt     int64
	UpdatedAt     int64
	RemovedAt     *int64
	// OwnerUserID is nil for a node without an owner. A node with tags has none (ADR-205).
	OwnerUserID *ID
}

// NodePublicKey represents a node's public-key history row (ADR-006, ADR-061).
type NodePublicKey struct {
	KeyID        ID
	NetworkID    ID
	NodeID       ID
	NodePubKey   [32]byte
	DiscoPubKey  *[32]byte
	CreatedAt    int64
	ExpiresAt    int64
	SupersededAt *int64
}

// AddressAllocation represents a node's permanent P1 IPv4/IPv6 assignment (ADR-031, ADR-061).
type AddressAllocation struct {
	AllocationID ID
	NetworkID    ID
	NodeID       ID
	IPv4         [4]byte
	IPv6         [16]byte
	AllocatedAt  int64
}

// NodeFilter limits a list of nodes. Empty fields match every node.
type NodeFilter struct {
	State   NodeState
	TagID   *ID
	OwnerID *ID
}

// NodeRecord aggregates a node with its current active public key and address allocation.
type NodeRecord struct {
	Node       Node
	ActiveKey  NodePublicKey
	Allocation AddressAllocation
	// TagIDs is sorted.
	TagIDs []ID
}

// PreAuthCredential represents persisted non-secret pre-auth credential verifier state (ADR-061).
type PreAuthCredential struct {
	CredentialID    ID
	NetworkID       ID
	VerifierVersion int
	Salt            [32]byte
	LookupTag       [32]byte
	Verifier        [32]byte
	Reusable        bool
	UseCount        int64
	CreatedAt       int64
	ExpiresAt       int64
	ConsumedAt      *int64
	RevokedAt       *int64
	CreatedBy       string
	// TagIDs is sorted. An enrolled node gets these tags.
	TagIDs []ID
}

// AuditInput supplies caller-provided audit metadata required on every state-changing operation (Hard rule 8).
type AuditInput struct {
	Actor        string
	Action       string
	TargetType   string
	TargetID     *ID
	Outcome      string
	MetadataJSON string
	OccurredAt   int64
}

// Validate checks that required audit fields are present and MetadataJSON is valid JSON.
func (a AuditInput) Validate() error {
	if a.Actor == "" {
		return fmt.Errorf("%w: audit actor is required", ErrInvalidInput)
	}
	if a.Action == "" {
		return fmt.Errorf("%w: audit action is required", ErrInvalidInput)
	}
	if !IsAuditAction(a.Action) {
		return fmt.Errorf("%w: unknown audit action", ErrInvalidInput)
	}
	if a.TargetType == "" {
		return fmt.Errorf("%w: audit target type is required", ErrInvalidInput)
	}
	if a.Outcome == "" {
		return fmt.Errorf("%w: audit outcome is required", ErrInvalidInput)
	}
	meta := a.MetadataJSON
	if meta == "" {
		meta = "{}"
	}
	if !json.Valid([]byte(meta)) {
		return fmt.Errorf("%w: audit metadata must be valid JSON", ErrInvalidInput)
	}
	return nil
}

// AuditEvent represents a persisted audit_events row.
type AuditEvent struct {
	EventID      ID
	NetworkID    *ID
	Actor        string
	Action       string
	TargetType   string
	TargetID     []byte
	Outcome      string
	MetadataJSON string
	OccurredAt   int64
}

// OutboxEvent represents a committed netmap_outbox row (ADR-030, ADR-051).
type OutboxEvent struct {
	CommitPos      int64
	NetworkID      ID
	PolicyRevision uint64
	ScopeNodeID    *ID
	ChangeKind     string
	CommittedAt    int64
}

// EchoGrant represents a persisted P1 directed ICMP/ICMPv6 Echo Request grant (ADR-029, ADR-043, ADR-062).
type EchoGrant struct {
	GrantID      ID
	NetworkID    ID
	SourceNodeID ID
	DestNodeID   ID
	CreatedAt    int64
	CreatedBy    string
}

// PeerSnapshot holds minimal reciprocal peer data compiled from committed state for a recipient node (ADR-029, ADR-062).
type PeerSnapshot struct {
	Node            Node
	ActiveKey       NodePublicKey
	Allocation      AddressAllocation
	MayInitiateEcho bool
	InboundGrantID  *ID
	// What the policy allows from the peer and to it. Empty without a policy.
	Inbound, Outbound []PeerPermission
	// RoutesIn is what the peer reaches behind the recipient, RoutesOut what the
	// recipient reaches behind the peer. Routes are the approved prefixes that
	// RoutesOut uses (ADR-214).
	RoutesIn, RoutesOut []RoutePermission
	Routes              []netip.Prefix
	// ExitsIn lets the peer use the recipient as an exit node, ExitsOut the other
	// way round (ADR-216).
	ExitsIn, ExitsOut []PeerPermission
}

// HasPermission reports whether the recipient may know the peer. Only agents that
// understand routes and exits count them.
func (p *PeerSnapshot) HasPermission(routes, exits bool) bool {
	return p.MayInitiateEcho || p.InboundGrantID != nil || len(p.Inbound) != 0 || len(p.Outbound) != 0 ||
		routes && (len(p.RoutesIn) != 0 || len(p.RoutesOut) != 0) ||
		exits && (len(p.ExitsIn) != 0 || len(p.ExitsOut) != 0)
}

// PeerPermission is one compiled policy rule for a peer (ADR-202).
type PeerPermission struct {
	IPv6     bool
	Protocol string // echo, tcp or udp
	Ports    []PortSpan
}

// RoutePermission is one compiled policy rule for a destination behind a subnet
// router (ADR-214).
type RoutePermission struct {
	Destination netip.Prefix
	Protocol    string // echo, tcp or udp
	Ports       []PortSpan
}

// NetmapContents tells what the netmaps of a node can carry. It follows the
// protocol of its last session (ADR-203, ADR-214, ADR-216).
type NetmapContents struct{ Filter, Routes, Exits bool }

// PortSpan includes both ends.
type PortSpan struct{ From, To uint16 }

// NetmapSnapshotInput holds committed network state and the matching outbox high-water position (ADR-051).
type NetmapSnapshotInput struct {
	Network            Network
	Recipient          NodeRecord
	Peers              []PeerSnapshot
	RelayMap           *RelayMapView
	PolicyRevision     uint64
	HighWaterCommitPos int64
	// PolicyActive means that the permissions of the peers decide, not the echo grants.
	PolicyActive bool
	// DNS is nil while the internal DNS of the network is off (ADR-209).
	DNS *NetworkDNS
	// Sent tells what the last netmap of the recipient could carry (ADR-203).
	Sent NetmapContents
}

// PageRequest specifies cursor pagination bounds (00-API-STANDARDS.md).
type PageRequest struct {
	Limit  int
	Cursor string
}

// NormalizeLimit clamps Limit to [1, MaxPageLimit], defaulting to DefaultPageLimit when <= 0.
func (p PageRequest) NormalizeLimit() int {
	if p.Limit <= 0 {
		return DefaultPageLimit
	}
	if p.Limit > MaxPageLimit {
		return MaxPageLimit
	}
	return p.Limit
}

// Page holds a cursor-paginated slice of items.
type Page[T any] struct {
	Items      []T
	NextCursor string
}

// CreateNetworkParams defines inputs for creating a network with an atomic audit event.
type CreateNetworkParams struct {
	NetworkID        ID
	Name             string
	IPv4Prefix       string
	IPv6ULAPrefix    string
	RequireApproval  bool
	NodeKeyLifetimeS int64
	NowUnix          int64
	Audit            AuditInput
}

// UpdateNetworkParams defines inputs for updating mutable network fields with an atomic audit event.
type UpdateNetworkParams struct {
	NetworkID         ID
	Name              string
	IPv4Prefix        string
	RequireApproval   *bool // nil keeps the stored value.
	NodeKeyLifetimeS  int64
	ExpectedUpdatedAt *int64
	NowUnix           int64
	Audit             AuditInput
}

// DeleteNetworkParams defines inputs for deleting an empty network with an atomic audit event.
type DeleteNetworkParams struct {
	NetworkID ID
	Audit     AuditInput
}

// CreatePreAuthCredentialParams defines inputs for storing a pre-auth verifier and atomic audit event (ADR-061).
type CreatePreAuthCredentialParams struct {
	CredentialID    ID
	NetworkID       ID
	VerifierVersion int
	Salt            [32]byte
	LookupTag       [32]byte
	Verifier        [32]byte
	Reusable        bool
	CreatedAt       int64
	ExpiresAt       int64
	CreatedBy       string
	TagIDs          []ID
	Audit           AuditInput
}

// RevokePreAuthCredentialParams defines inputs for network-scoped revocation with an atomic audit event.
type RevokePreAuthCredentialParams struct {
	NetworkID    ID
	CredentialID ID
	RevokedAt    int64
	Audit        AuditInput
}

// IPAllocator computes the lowest-free IPv4 and IPv6 addresses inside a serialized enrollment transaction
// from the committed allocations currently present in the network (ADR-031, P1-04).
type IPAllocator func(ipv4Prefix, ipv6ULAPrefix string, usedIPv4 [][4]byte, usedIPv6 [][16]byte) ([4]byte, [16]byte, error)

// EnrollNodeParams defines inputs for atomic identity-bound node enrollment (ADR-032, ADR-061).
type EnrollNodeParams struct {
	NetworkID      ID
	ClientOpID     []byte
	MachinePubKey  [32]byte
	NodePubKey     [32]byte
	DiscoPubKey    *[32]byte
	NodeName       string
	PresentedToken []byte
	Pepper         [32]byte
	AllocateIPs    IPAllocator
	StaticIPv4     *[4]byte
	StaticIPv6     *[16]byte
	NowUnix        int64
	RetryRetention int64
	Audit          AuditInput
	// AllowPending says that the agent understands a join request instead of a
	// node (protocol 1.3). Without it a network that needs approval refuses, and
	// a pre-auth key never renews a node (ADR-205).
	AllowPending bool
}

// EnrollResult returns the non-secret committed enrollment outcome (ADR-032).
type EnrollResult struct {
	Node           NodeRecord
	PolicyRevision uint64
	CommitPos      int64
	Replayed       bool
	// Pending is set instead of Node when the network requires approval (ADR-205).
	Pending *JoinRequest
}

// TransitionNodeStateParams defines inputs for an atomic P1 node lifecycle state transition (ADR-032).
type TransitionNodeStateParams struct {
	NetworkID ID
	NodeID    ID
	ToState   NodeState
	NowUnix   int64
	Audit     AuditInput
}

// RenameNodeParams defines inputs for an atomic network-scoped node rename with audit.
type RenameNodeParams struct {
	NetworkID ID
	NodeID    ID
	Name      string
	NowUnix   int64
	Audit     AuditInput
}

// SetNodeEndpointParams defines inputs for setting or clearing a node's P1 numeric UDP endpoint (ADR-091).
type SetNodeEndpointParams struct {
	NetworkID ID
	NodeID    ID
	Endpoint  string
	NowUnix   int64
	Audit     AuditInput
}

// SetNodeDiscoKeyParams defines inputs for the one-time registration of a node's
// disco public key (ADR-173).
type SetNodeDiscoKeyParams struct {
	NetworkID   ID
	NodeID      ID
	DiscoPubKey [32]byte
	NowUnix     int64
	Audit       AuditInput
}

// RotateNodeKeyParams defines inputs for replacing an active node's WireGuard
// key (and optionally its disco key) without extending expiry (ADR-205 point 8).
type RotateNodeKeyParams struct {
	NetworkID     ID
	NodeID        ID
	MachinePubKey [32]byte
	NodePubKey    [32]byte
	DiscoPubKey   *[32]byte
	NowUnix       int64
	Audit         AuditInput
}

// CreateEchoGrantParams defines inputs for creating a directed P1 echo grant (ADR-062).
type CreateEchoGrantParams struct {
	GrantID      ID
	NetworkID    ID
	SourceNodeID ID
	DestNodeID   ID
	CreatedAt    int64
	CreatedBy    string
	Audit        AuditInput
}

// DeleteEchoGrantParams defines inputs for deleting a directed P1 echo grant (ADR-062).
type DeleteEchoGrantParams struct {
	NetworkID    ID
	SourceNodeID ID
	DestNodeID   ID
	NowUnix      int64
	Audit        AuditInput
}

// PruneOutboxParams defines bounded netmap_outbox pruning subject to the live-sequencer barrier (ADR-061).
type PruneOutboxParams struct {
	CutoffUnix           int64
	Limit                int
	HasActiveSequencers  bool
	MinActiveCommitPos   *int64
	ActiveFloorIsUnknown bool
}

// PruneAuditParams defines bounded audit retention pruning recorded as its own audit action (ADR-061).
type PruneAuditParams struct {
	CutoffUnix int64
	Limit      int
	Audit      AuditInput
}
