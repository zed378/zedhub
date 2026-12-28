package store

import (
	"context"
	"net/netip"
	"time"
)

// Repository is the backend-agnostic persistence boundary for zedhub-controller (P1-01, ADR-004).
// All SQL lives exclusively in the storage adapter package behind this interface.
// Every state-changing operation commits its audit event (and, where netmap-visible state changes,
// network policy_revision increment and netmap_outbox row) in the same atomic transaction (Hard rule 8).
type Repository interface {
	AccountRepository

	// NextHistoryEpoch commits a nonzero controller-start epoch (ADR-114).
	NextHistoryEpoch(ctx context.Context) (uint64, error)

	// Installation bootstrap state (ADR-071, P1-03)
	BootstrapInstallation(ctx context.Context, params BootstrapInstallationParams) (*Installation, error)
	GetInstallation(ctx context.Context) (*Installation, error)

	// Networks
	CreateNetwork(ctx context.Context, params CreateNetworkParams) (*Network, error)
	UpdateNetwork(ctx context.Context, params UpdateNetworkParams) (*Network, error)
	DeleteNetwork(ctx context.Context, params DeleteNetworkParams) error
	GetNetwork(ctx context.Context, networkID ID) (*Network, error)
	GetNetworkByName(ctx context.Context, name string) (*Network, error)
	ListNetworks(ctx context.Context, req PageRequest) (*Page[Network], error)
	CountNetworkNodes(ctx context.Context, networkID ID) (NetworkNodeCounts, error)

	// Internal DNS (P3-09, ADR-209). A change writes a netmap event for every
	// network that it touches, without a new policy revision: names give no access.
	GetDNSSettings(ctx context.Context) (*DNSSettings, error)
	UpdateDNSSettings(ctx context.Context, params UpdateDNSSettingsParams) (*DNSSettings, error)
	GetNetworkDNS(ctx context.Context, networkID ID) (*NetworkDNS, error)
	PutNetworkDNS(ctx context.Context, params PutNetworkDNSParams) (*NetworkDNS, error)

	// Pre-auth credentials (ADR-032, ADR-061, ADR-062)
	CreatePreAuthCredential(ctx context.Context, params CreatePreAuthCredentialParams) (*PreAuthCredential, error)
	RevokePreAuthCredential(ctx context.Context, params RevokePreAuthCredentialParams) (*PreAuthCredential, error)
	GetPreAuthCredential(ctx context.Context, networkID, credentialID ID) (*PreAuthCredential, error)
	ListPreAuthCredentials(ctx context.Context, networkID ID, req PageRequest) (*Page[PreAuthCredential], error)

	// Enrollment and nodes (ADR-031, ADR-032, ADR-061)
	EnrollNode(ctx context.Context, params EnrollNodeParams) (*EnrollResult, error)

	// Join requests and approval (P3-08, ADR-205, ADR-206)
	CreateJoinRequest(ctx context.Context, params CreateJoinRequestParams) (*JoinRequestResult, error)
	FindJoinRequestByCode(ctx context.Context, codeHMAC [32]byte, userID ID, nowUnix int64) (*JoinRequest, error)
	ConfirmJoinRequest(ctx context.Context, params ConfirmJoinRequestParams) (*JoinRequestResult, error)
	ApproveJoinRequest(ctx context.Context, params ApproveJoinRequestParams) (*JoinRequestResult, error)
	RejectJoinRequest(ctx context.Context, params RejectJoinRequestParams) (*JoinRequest, error)
	GetJoinRequest(ctx context.Context, networkID, requestID ID) (*JoinRequest, error)
	ListJoinRequests(ctx context.Context, networkID ID, req PageRequest) (*Page[JoinRequest], error)
	MaintainJoinRequests(ctx context.Context, nowUnix int64, limit int) (int64, error)

	GetNode(ctx context.Context, networkID, nodeID ID) (*NodeRecord, error)
	GetNodeByMachinePubKey(ctx context.Context, machinePubKey [32]byte) (*NodeRecord, error)
	ListNodes(ctx context.Context, networkID ID, req PageRequest) (*Page[NodeRecord], error)
	RenameNode(ctx context.Context, params RenameNodeParams) (*NodeRecord, error)
	SetNodeEndpoint(ctx context.Context, params SetNodeEndpointParams) (*NodeRecord, error)
	// SetNodeDiscoKey stores the disco key of an active node that has none and
	// reports whether it changed anything. The same key again is a no-op; any
	// other key, or a key of another node, returns ErrConflict (ADR-173).
	SetNodeDiscoKey(ctx context.Context, params SetNodeDiscoKeyParams) (bool, error)
	// RotateNodeKey replaces the WireGuard key (and disco key) of an active
	// node whose key is still usable, keeping the original expiry (ADR-205 point 8).
	RotateNodeKey(ctx context.Context, params RotateNodeKeyParams) (*NodeRecord, error)
	// SetNodeNetmapContents records what the netmaps of a node can carry (ADR-203, ADR-214).
	SetNodeNetmapContents(ctx context.Context, networkID, nodeID ID, contents NetmapContents, nowUnix int64) error
	FilterNodes(ctx context.Context, networkID ID, filter NodeFilter, page PageRequest) (*Page[NodeRecord], error)
	TransitionNodeState(ctx context.Context, params TransitionNodeStateParams) (*NodeRecord, error)
	// ExpireNodes moves nodes whose key is no longer usable to expired, each in
	// its own transaction, and returns how many (ADR-205).
	ExpireNodes(ctx context.Context, nowUnix int64, limit int) (int64, error)

	// Tags and owners (P3-08, ADR-205)
	CreateTag(ctx context.Context, params CreateTagParams) (*NodeTag, error)
	RenameTag(ctx context.Context, params RenameTagParams) (*NodeTag, error)
	DeleteTag(ctx context.Context, params DeleteTagParams) error
	GetTag(ctx context.Context, networkID, tagID ID) (*NodeTag, error)
	// ListTags returns all tags of a network by name. There are at most MaxTagsPerNetwork.
	ListTags(ctx context.Context, networkID ID) ([]NodeTag, error)
	SetNodeTags(ctx context.Context, params SetNodeTagsParams) (*NodeRecord, error)
	SetNodeOwner(ctx context.Context, params SetNodeOwnerParams) (*NodeRecord, error)

	// Echo grants (ADR-029, ADR-043, ADR-062)
	CreateEchoGrant(ctx context.Context, params CreateEchoGrantParams) (*EchoGrant, error)
	DeleteEchoGrant(ctx context.Context, params DeleteEchoGrantParams) error
	ListEchoGrants(ctx context.Context, networkID ID, req PageRequest) (*Page[EchoGrant], error)

	// Policies (P3-05, ADR-197, ADR-201). A submitted policy that is refused gives
	// a *PolicyRejectedError.
	ReadPolicy(ctx context.Context, networkID ID, nowUnix int64) (*PolicyStatus, error)
	// CheckPolicy answers what PublishPolicy would decide now and changes nothing.
	CheckPolicy(ctx context.Context, networkID ID, document []byte, nowUnix int64) (*PolicyCheck, error)
	PublishPolicy(ctx context.Context, params PublishPolicyParams) (*PolicyStatus, error)
	ListPolicyVersions(ctx context.Context, networkID ID, req PageRequest) (*Page[PolicyVersion], error)

	// Subnet routes (P4-04, ADR-214)
	SetAdvertisedRoutes(ctx context.Context, networkID, nodeID ID, prefixes []netip.Prefix, nowUnix int64) (accepted int, err error)
	ListSubnetRoutes(ctx context.Context, networkID ID, filter SubnetRouteFilter, req PageRequest) (*Page[SubnetRoute], error)
	GetSubnetRoute(ctx context.Context, networkID, routeID ID) (*SubnetRoute, error)
	ApproveSubnetRoute(ctx context.Context, params SubnetRouteActionParams) (*SubnetRoute, error)
	RevokeSubnetRoute(ctx context.Context, params SubnetRouteActionParams) (*SubnetRoute, error)

	// Exit nodes (P4-05, ADR-216). RouteID of the parameters is the exit ID.
	SetExitOffer(ctx context.Context, networkID, nodeID ID, ipv4, ipv6 bool, nowUnix int64) error
	ListExits(ctx context.Context, networkID ID, filter SubnetRouteFilter, req PageRequest) (*Page[ExitRoute], error)
	GetExit(ctx context.Context, networkID, exitID ID) (*ExitRoute, error)
	ApproveExit(ctx context.Context, params SubnetRouteActionParams) (*ExitRoute, error)
	RevokeExit(ctx context.Context, params SubnetRouteActionParams) (*ExitRoute, error)

	// Relays, signing-key metadata, revocations, and token eligibility (P2-04, ADR-136, ADR-164, ADR-166, ADR-168)
	AddRelay(ctx context.Context, params CreateRelayParams) (*Relay, error)
	GetRelay(ctx context.Context, relayID ID) (*Relay, error)
	GetRelayByName(ctx context.Context, name string) (*Relay, error)
	GetActiveRelay(ctx context.Context, relayID ID) (*Relay, error)
	ListRelays(ctx context.Context, req ListRelaysRequest) (*Page[Relay], error)
	ListEnabledRelays(ctx context.Context) (*RelayMapView, error)
	UpdateRelay(ctx context.Context, params UpdateRelayParams) (*Relay, error)
	EnableRelay(ctx context.Context, params RelayStateParams) (*Relay, error)
	DisableRelay(ctx context.Context, params RelayStateParams) (*Relay, error)
	RemoveRelay(ctx context.Context, params RelayStateParams) (*Relay, error)
	InsertPendingRelaySigningKey(ctx context.Context, params CreateRelaySigningKeyParams) (*RelaySigningKey, error)
	GenerateRelaySigningKey(ctx context.Context, params CreateRelaySigningKeyParams) (*RelaySigningKey, error)
	RotateRelaySigningKey(ctx context.Context, params RotateRelaySigningKeyParams) (*RelaySigningKeyRotation, error)
	ListRelaySigningKeys(ctx context.Context, req PageRequest) (*Page[RelaySigningKey], error)
	RetireRelaySigningKey(ctx context.Context, params RetireRelaySigningKeyParams) (*RelaySigningKey, error)
	RetireAndReplaceRelaySigningKey(ctx context.Context, params RetireAndReplaceRelaySigningKeyParams) (*RelaySigningKeyRetireResult, error)
	ReadRelayState(ctx context.Context, nowUnix int64) (*RelayFeedState, error)
	RevokeRelayTokensForNode(ctx context.Context, params RevokeRelayTokensParams) (*RelayRevocation, error)
	ListRelayRevocations(ctx context.Context, nowUnix int64, req PageRequest) (*Page[RelayRevocation], error)
	PruneExpiredRelayRevocations(ctx context.Context, nowUnix int64, limit int) (int64, error)
	LookupRelayTokenEligibility(ctx context.Context, networkID, sourceNodeID, destNodeID ID, nowUnix int64) (*RelayTokenEligibility, error)

	// Netmap snapshot cutover, outbox, and retention (ADR-030, ADR-051, ADR-061, ADR-070)
	ReadNetworkSnapshotForNode(ctx context.Context, networkID, recipientNodeID ID) (*NetmapSnapshotInput, error)
	// ReadNetworkSnapshotForNodeAt filters expired peer keys before bounding rows
	// to the ADR-046 view limit plus one overflow witness (AB-04). The consumer
	// must compile the returned view using the same nowUnix (ADR-045).
	ReadNetworkSnapshotForNodeAt(ctx context.Context, networkID, recipientNodeID ID, nowUnix int64) (*NetmapSnapshotInput, error)
	ListOutboxAfter(ctx context.Context, networkID ID, afterCommitPos int64, limit int) ([]OutboxEvent, error)
	ListOutboxEventsAfter(ctx context.Context, afterCommitPos int64, limit int) ([]OutboxEvent, error)
	LatestOutboxCommitPos(ctx context.Context) (int64, error)
	PruneOutbox(ctx context.Context, params PruneOutboxParams) (int64, error)
	PruneExpiredRetryBindings(ctx context.Context, cutoffUnix int64, limit int) (int64, error)
	PruneAuditEvents(ctx context.Context, params PruneAuditParams) (int64, error)
	// PruneRemovedNodes uses the injected current Unix time and returns detail rows
	// pruned, including dependent rows. Reservations and audits survive (ADR-142).
	PruneRemovedNodes(ctx context.Context, nowUnix int64, limit int) (int64, error)

	// Audit and diagnostics
	ListAuditEvents(ctx context.Context, networkID *ID, req PageRequest) (*Page[AuditEvent], error)
	// QueryAuditEvents answers ErrNotFound for a network whose events the caller
	// of an authorized view may not read, and ErrForbidden for the global scope.
	QueryAuditEvents(ctx context.Context, q AuditQuery) (*Page[AuditEvent], error)
	// Authorized returns a view of the same storage for one API request. Each
	// transaction of the view first checks access against the current session
	// and roles, and does nothing when the check fails (ADR-198).
	Authorized(access Access, now func() time.Time) Repository
	// PruneReplays deletes expired idempotency records.
	PruneReplays(ctx context.Context, nowUnix int64, limit int) (int64, error)
	SchemaVersion(ctx context.Context) (int64, error)
	Ping(ctx context.Context) error
	Close() error
}
