package store

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
)

// Permission names one administrative action group of ADR-026.
type Permission string

const (
	PermNetworkRead   Permission = "network:read"
	PermNetworkCreate Permission = "network:create"
	PermNetworkUpdate Permission = "network:update"
	PermNetworkDelete Permission = "network:delete"
	PermNodeRead      Permission = "node:read"
	// ADR-026 gives a member only part of node:update, so it is split here.
	PermNodeRename    Permission = "node:update/rename"
	PermNodeDisable   Permission = "node:update/disable"
	PermNodeEnable    Permission = "node:update/enable"
	PermNodeExpire    Permission = "node:update/expire"
	PermNodeTag       Permission = "node:tag"
	PermNodeApprove   Permission = "node:approve"
	PermNodeDelete    Permission = "node:delete"
	PermPreAuthRead   Permission = "preauthkey:read"
	PermPreAuthCreate Permission = "preauthkey:create"
	PermPreAuthRevoke Permission = "preauthkey:revoke"
	PermPolicyRead    Permission = "policy:read"
	PermPolicyWrite   Permission = "policy:write"
	PermRouteRead     Permission = "route:read"
	PermRouteApprove  Permission = "route:approve"
	PermUserRead      Permission = "user:read"
	PermUserManage    Permission = "user:manage"
	PermRoleRead      Permission = "role:read"
	PermRoleGrant     Permission = "role:grant"
	PermAuditRead     Permission = "audit:read"
	PermRelayRead     Permission = "relay:read"
	PermRelayManage   Permission = "relay:manage"
	PermSystemRead    Permission = "system:read"
	PermTokenManage   Permission = "token:manage"
)

// permissionRow lists who has a permission besides the owner, who has all of them.
type permissionRow struct {
	roles []Role
	// memberOwn gives a member the permission on nodes they own.
	memberOwn bool
	// anyNetwork makes a role in one network enough for an object without a network.
	anyNetwork bool
}

var (
	adminOnly = []Role{RoleNetworkAdmin}
	staff     = []Role{RoleNetworkAdmin, RoleNetworkAuditor}
	everyone  = []Role{RoleNetworkAdmin, RoleNetworkAuditor, RoleMember}
)

// permissionTable is the accepted table of ADR-026. An entry that is missing is denied.
var permissionTable = map[Permission]permissionRow{
	PermNetworkRead:   {roles: everyone},
	PermNetworkCreate: {},
	PermNetworkUpdate: {roles: adminOnly},
	PermNetworkDelete: {},
	PermNodeRead:      {roles: staff, memberOwn: true},
	PermNodeRename:    {roles: adminOnly, memberOwn: true},
	PermNodeDisable:   {roles: adminOnly, memberOwn: true},
	PermNodeEnable:    {roles: adminOnly},
	PermNodeExpire:    {roles: adminOnly},
	PermNodeTag:       {roles: adminOnly},
	PermNodeApprove:   {roles: adminOnly},
	PermNodeDelete:    {roles: adminOnly, memberOwn: true},
	PermPreAuthRead:   {roles: staff},
	PermPreAuthCreate: {roles: adminOnly},
	PermPreAuthRevoke: {roles: adminOnly},
	PermPolicyRead:    {roles: staff},
	PermPolicyWrite:   {roles: adminOnly},
	PermRouteRead:     {roles: staff},
	PermRouteApprove:  {roles: adminOnly},
	PermUserRead:      {roles: staff},
	PermUserManage:    {},
	PermRoleRead:      {roles: staff},
	PermRoleGrant:     {roles: adminOnly},
	PermAuditRead:     {roles: staff},
	PermRelayRead:     {roles: staff, anyNetwork: true},
	PermRelayManage:   {},
	PermSystemRead:    {},
	// Everyone with a role manages the own tokens. The store shows others to an owner only.
	PermTokenManage: {roles: everyone, anyNetwork: true},
}

// IsValid reports whether p is in the table.
func (p Permission) IsValid() bool {
	_, ok := permissionTable[p]
	return ok
}

// IsOwner reports whether the principal acts as owner everywhere. A token that is
// limited to one network does not, whoever made it.
func (p Principal) IsOwner() bool {
	return p.ownerRole() && (p.Token == nil || p.Token.NetworkID == nil)
}

func (p Principal) ownerRole() bool {
	return slices.ContainsFunc(p.Roles, func(b RoleBinding) bool {
		return b.Role == RoleOwner && b.NetworkID == nil
	})
}

// RolesIn returns the roles bound to one network. An owner holds none by being owner.
func (p Principal) RolesIn(networkID ID) []Role {
	var out []Role
	for _, b := range p.Roles {
		if b.NetworkID != nil && *b.NetworkID == networkID && b.Role != RoleOwner {
			out = append(out, b.Role)
		}
	}
	return out
}

// CanSeeNetwork reports whether the network exists for this principal.
func (p Principal) CanSeeNetwork(networkID ID) bool {
	return p.Token.covers(networkID) && (p.ownerRole() || len(p.RolesIn(networkID)) > 0)
}

// Can decides one permission. A nil networkID means an object outside any
// network. ownNode is true only for a node whose recorded owner is the principal.
// For a token both its scope and the role of its user must allow the action (AB-16).
func (p Principal) Can(perm Permission, networkID *ID, ownNode bool) bool {
	return p.InScope(perm, networkID) && p.roleAllows(perm, networkID, ownNode)
}

// CanSeeNode decides by the role alone, so that a missing scope gives a refusal
// and not the answer of a missing node.
func (p Principal) CanSeeNode(networkID ID, ownNode bool) bool {
	return p.CanSeeNetwork(networkID) && p.roleAllows(PermNodeRead, &networkID, ownNode)
}

func (p Principal) roleAllows(perm Permission, networkID *ID, ownNode bool) bool {
	row, ok := permissionTable[perm]
	if !ok || p.User.State != UserStateActive {
		return false
	}
	if p.ownerRole() {
		return true
	}
	if networkID == nil {
		return row.anyNetwork && slices.ContainsFunc(p.Roles, func(b RoleBinding) bool {
			return b.NetworkID != nil && slices.Contains(row.roles, b.Role)
		})
	}
	for _, r := range p.RolesIn(*networkID) {
		if slices.Contains(row.roles, r) || (r == RoleMember && row.memberOwn && ownNode) {
			return true
		}
	}
	return false
}

// CanGrant is the ceiling for a grant and for its removal (ADR-198): an owner
// may handle every role, a network-admin only auditors and members of the own network.
func (p Principal) CanGrant(g RoleGrant) bool {
	if g.Validate() != nil || !p.Can(PermRoleGrant, g.NetworkID, false) {
		return false
	}
	return p.IsOwner() || g.Role == RoleNetworkAuditor || g.Role == RoleMember
}

// CanAnywhere reports whether a permission holds in at least one network.
func (p Principal) CanAnywhere(perm Permission) bool {
	if p.Token != nil && p.Token.NetworkID != nil {
		return p.Can(perm, p.Token.NetworkID, false)
	}
	return p.Can(perm, nil, false) || slices.ContainsFunc(p.Roles, func(b RoleBinding) bool {
		return b.NetworkID != nil && p.Can(perm, b.NetworkID, false)
	})
}

// Access describes what one API request needs. The store checks it at the start
// of every transaction of the request, so a right that was lost while the
// request waited no longer counts (ADR-198).
type Access struct {
	// SessionHash is the SHA-256 of the session cookie.
	SessionHash [32]byte
	// APIToken replaces the session for a request with an API token.
	Token      *APITokenKey
	Permission Permission
	// Also must hold as well, for the same object.
	Also []Permission
	// NetworkID is the network of the object. Nil means an object outside any
	// network, or a list that Networks limits.
	NetworkID *ID
	// NodeID adds the check that the node is in NetworkID and visible.
	NodeID *ID
	// AnyNetwork is for a list over all networks. The permission must hold in at
	// least one, and the store returns only rows that the caller may see.
	AnyNetwork bool
	// UserID is the account that the request reads or changes. With Grants it is
	// the account that gets the roles; nil then means a new account.
	UserID *ID
	Grants []RoleGrant
	// BindingID names a role binding to remove.
	BindingID *ID
	RelayID   *ID
	// Policy makes IfMatch the tag of the policy of NetworkID.
	Policy bool
	// DNS makes IfMatch the tag of the DNS configuration of NetworkID, or of the
	// installation without one.
	DNS bool
	// TagID names a node tag of NetworkID.
	TagID *ID
	// IfMatch is the tag of the object that a change expects. It belongs to the
	// binding, relay, account, node tag or network above, the first one that is set.
	IfMatch *Tag
	Replay  *Replay
}

// APITokenKey names the token of a request. ID goes into the audit events.
type APITokenKey struct {
	Hash [32]byte
	ID   ID
}

// Tag identifies the content of an object for If-Match. Equal content gives an
// equal tag, so a change that was undone does not refuse a waiting edit.
type Tag [32]byte

func tagOf(kind string, v any) Tag {
	// These types always marshal: they hold only numbers, text and byte arrays.
	body, _ := json.Marshal(v)
	return sha256.Sum256(append([]byte("zedhub/tag/"+kind+"\x00"), body...))
}

// Tag leaves out the policy revision and the change time, which every node change moves.
func (n Network) Tag() Tag {
	n.PolicyRevision, n.UpdatedAt = 0, 0
	return tagOf("network", n)
}

func (r Relay) Tag() Tag       { return tagOf("relay", r) }
func (u User) Tag() Tag        { return tagOf("user", u) }
func (b RoleBinding) Tag() Tag { return tagOf("role-binding", b) }

// Limits of idempotency records, initial values.
const (
	ReplayLifetimeSeconds = int64(24 * 60 * 60)
	MaxReplaysPerUser     = 1000
)

// Replay ties one Idempotency-Key to the change that it makes. The raw key and
// the body are not stored.
type Replay struct {
	Route    [32]byte
	Key      [32]byte
	Body     [32]byte
	TargetID ID
}

// ReplayedError means that the same request was already carried out. The caller
// answers with the object TargetID as it is now.
type ReplayedError struct{ TargetID ID }

func (e *ReplayedError) Error() string { return "the request was already carried out" }
