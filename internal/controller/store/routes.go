package store

import "net/netip"

// SubnetRouteState is the lifecycle state of one (network, node, prefix) route (ADR-214).
type SubnetRouteState string

const (
	SubnetRouteAdvertised SubnetRouteState = "advertised"
	SubnetRouteApproved   SubnetRouteState = "approved"
	SubnetRouteWithdrawn  SubnetRouteState = "withdrawn"
	SubnetRouteRevoked    SubnetRouteState = "revoked"
)

// IsValid reports whether s is a defined subnet route state.
func (s SubnetRouteState) IsValid() bool {
	switch s {
	case SubnetRouteAdvertised, SubnetRouteApproved, SubnetRouteWithdrawn, SubnetRouteRevoked:
		return true
	default:
		return false
	}
}

const (
	AuditActionRouteApprove  = "route.approve"
	AuditActionRouteRevoke   = "route.revoke"
	AuditActionRouteWithdraw = "route.withdraw"

	AuditActionExitApprove  = "exit.approve"
	AuditActionExitRevoke   = "exit.revoke"
	AuditActionExitWithdraw = "exit.withdraw"

	// MaxExitsPerNetwork limits the nodes with an approved exit (ADR-216, initial value).
	MaxExitsPerNetwork = 16

	// RouteUpdatedChangeKind is the netmap_outbox change_kind when an approved route or exit changes.
	RouteUpdatedChangeKind = "route.updated"

	// MaxEndedSubnetRoutesPerNode bounds withdrawn and revoked rows kept per node (initial value).
	MaxEndedSubnetRoutesPerNode = 64
)

// SubnetRoute represents a persisted subnet route row.
type SubnetRoute struct {
	RouteID      ID
	NetworkID    ID
	NodeID       ID
	Prefix       netip.Prefix
	State        SubnetRouteState
	AdvertisedAt int64
	UpdatedAt    int64
	ApprovedAt   *int64
	ApprovedBy   *ID
	RevokedAt    *int64
	RevokedBy    *ID
}

// ExitRoute is the offer of a node to be an exit node in one address family. It
// lives like a subnet route, and its prefix is a default route (ADR-216).
type ExitRoute = SubnetRoute

// Family returns 4 for IPv4 prefixes and 6 for IPv6 prefixes.
func (r SubnetRoute) Family() int {
	if r.Prefix.Addr().Is6() {
		return 6
	}
	return 4
}

// RouteWithdrawActor returns the audit actor name for a node withdrawing a route.
func RouteWithdrawActor(nodeID ID) string {
	return "node:" + nodeID.String()
}

// SubnetRouteFilter selects subnet routes within a network. Nil fields match everything.
type SubnetRouteFilter struct {
	State  *SubnetRouteState
	NodeID *ID
}

// SubnetRouteActionParams defines inputs for approving or revoking one subnet route.
type SubnetRouteActionParams struct {
	NetworkID ID
	RouteID   ID
	ActorID   ID
	NowUnix   int64
	Audit     AuditInput
}
