package store

import (
	"fmt"
	"slices"
	"strings"
)

// Limits of API tokens, all initial values (ADR-213).
const (
	MaxAPITokensPerUser     = 20
	MinAPITokenLifetime     = int64(60 * 60)
	DefaultAPITokenLifetime = int64(90 * 24 * 60 * 60)
	MaxAPITokenLifetime     = int64(365 * 24 * 60 * 60)
	// APITokenTouchSeconds is how exact the time of the last use is.
	APITokenTouchSeconds = int64(60 * 60)
	// APITokenRetentionSeconds keeps an ended token for an investigation.
	APITokenRetentionSeconds = int64(30 * 24 * 60 * 60)
)

const (
	AuditActionTokenCreate = "token.create"
	AuditActionTokenRevoke = "token.revoke"
)

// APITokenRevokeReason is a fixed reason stored with a revoked token. The
// reasons that a token shares with a session have the same text.
type APITokenRevokeReason string

const (
	APITokenRevokeRequest        APITokenRevokeReason = "request"
	APITokenRevokeNetworkDeleted APITokenRevokeReason = "network_deleted"
)

// APIToken is the stored part of a token. It never holds the raw token.
type APIToken struct {
	TokenID ID
	UserID  ID
	Name    string
	Scopes  []string
	// NetworkID limits the token to one network.
	NetworkID     *ID
	CreatedAt     int64
	ExpiresAt     int64
	LastUsedAt    *int64
	RevokedAt     *int64
	RevokedReason string
}

// TokenLimit is what a token takes away from the rights of its user.
type TokenLimit struct {
	TokenID   ID
	Scopes    []string
	NetworkID *ID
}

func (l *TokenLimit) covers(networkID ID) bool {
	return l == nil || l.NetworkID == nil || *l.NetworkID == networkID
}

// CreateAPITokenParams creates a token for the user who proved who they are.
// PasswordHash and Factor are checked as in SetPasswordParams.
type CreateAPITokenParams struct {
	TokenID      ID
	UserID       ID
	TokenHash    [32]byte
	Name         string
	Scopes       []string
	NetworkID    *ID
	ExpiresAt    int64
	PasswordHash string
	Factor       SecondFactor
	NowUnix      int64
	Audit        AuditInput
}

// Validate checks the form. Whether the user holds the scopes is checked in the
// transaction.
func (p CreateAPITokenParams) Validate() error {
	life := p.ExpiresAt - p.NowUnix
	switch {
	case p.TokenID.IsZero() || p.UserID.IsZero() || p.TokenHash == [32]byte{}:
		return fmt.Errorf("%w: token, user and hash are required", ErrInvalidInput)
	case life < MinAPITokenLifetime || life > MaxAPITokenLifetime:
		return fmt.Errorf("%w: token lifetime is out of range", ErrInvalidInput)
	case p.NetworkID != nil && p.NetworkID.IsZero():
		return fmt.Errorf("%w: network_id is not valid", ErrInvalidInput)
	}
	if err := ValidateName(p.Name); err != nil {
		return err
	}
	if err := ValidateScopes(p.Scopes, p.NetworkID != nil); err != nil {
		return err
	}
	return p.Audit.Validate()
}

// RevokeAPITokenParams ends one token.
type RevokeAPITokenParams struct {
	TokenID ID
	NowUnix int64
	Audit   AuditInput
}

// neverDelegated lists what a token can never do. Otherwise a stolen token could
// make itself a successor that outlives it (AB-16).
var neverDelegated = []string{PermTokenManage.Scope(), PermUserManage.Scope(), PermRoleGrant.Scope()}

// outsideNetworks lists scopes for objects that belong to no network. They would
// never work in a token that is limited to one.
var outsideNetworks = []string{PermNetworkCreate.Scope(), PermRelayRead.Scope(), PermRelayManage.Scope(), PermSystemRead.Scope()}

// Scope is the name in ADR-026 that a token uses for the permission.
func (p Permission) Scope() string {
	name, _, _ := strings.Cut(string(p), "/")
	return name
}

// DelegableScopes returns every scope that a token may have, sorted.
func DelegableScopes() []string {
	var out []string
	for p := range permissionTable {
		if s := p.Scope(); !slices.Contains(neverDelegated, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// ValidateScopes accepts one or more different scopes that a token may have.
// oneNetwork is for a token that is limited to one network.
func ValidateScopes(scopes []string, oneNetwork bool) error {
	known := DelegableScopes()
	for i, s := range scopes {
		if !slices.Contains(known, s) || slices.Contains(scopes[:i], s) || (oneNetwork && slices.Contains(outsideNetworks, s)) {
			return fmt.Errorf("%w: token scope is not valid", ErrInvalidInput)
		}
	}
	if len(scopes) == 0 {
		return fmt.Errorf("%w: a token needs a scope", ErrInvalidInput)
	}
	return nil
}

// InScope reports whether the credential of the request covers a permission. A
// browser session covers all of them. A nil networkID means outside any network.
func (p Principal) InScope(perm Permission, networkID *ID) bool {
	if p.Token == nil {
		return true
	}
	inNetwork := p.Token.NetworkID == nil || (networkID != nil && *networkID == *p.Token.NetworkID)
	return inNetwork && slices.Contains(p.Token.Scopes, perm.Scope()) && !slices.Contains(neverDelegated, perm.Scope())
}

// CanDelegate reports whether the user holds a scope now: in the given network,
// or without one somewhere. A right on own nodes is enough, because the token
// stays limited to them too.
func (p Principal) CanDelegate(scope string, networkID *ID) bool {
	if p.Token != nil || slices.Contains(neverDelegated, scope) {
		return false
	}
	for perm := range permissionTable {
		if perm.Scope() != scope {
			continue
		}
		if p.Can(perm, networkID, true) {
			return true
		}
		if networkID == nil && slices.ContainsFunc(p.Roles, func(b RoleBinding) bool {
			return b.NetworkID != nil && p.Can(perm, b.NetworkID, true)
		}) {
			return true
		}
	}
	return false
}
