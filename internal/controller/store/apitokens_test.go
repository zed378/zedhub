package store

import (
	"slices"
	"testing"
)

// The list is written down by hand, so that a new permission does not become
// delegable without a decision.
func TestAB16_DelegableScopes(t *testing.T) {
	want := []string{
		"audit:read", "network:create", "network:delete", "network:read", "network:update", "node:approve", "node:delete",
		"node:read", "node:tag", "node:update", "policy:read", "policy:write", "preauthkey:create", "preauthkey:read",
		"preauthkey:revoke", "relay:manage", "relay:read", "role:read", "route:approve", "route:read", "system:read", "user:read",
	}
	if got := DelegableScopes(); !slices.Equal(got, want) {
		t.Fatalf("scopes = %q", got)
	}
	for _, bad := range [][]string{nil, {}, {""}, {"node:read", "node:read"}, {"node:update/enable"}, {"*"}, {"token:manage"}, {"user:manage"}, {"role:grant"}, {"Node:read"}} {
		if ValidateScopes(bad, false) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if err := ValidateScopes(want, false); err != nil {
		t.Error(err)
	}
	for _, s := range want {
		global := slices.Contains([]string{"network:create", "relay:manage", "relay:read", "system:read"}, s)
		if (ValidateScopes([]string{s}, true) == nil) == global {
			t.Errorf("%s with a network limit: outside networks %t", s, global)
		}
	}
}

// TestAB16_TokenNeverWidens compares every token with its user on every right.
func TestAB16_TokenNeverWidens(t *testing.T) {
	netA, netB := testID(10), testID(11)
	users := map[string]Principal{
		"owner":  principalWith(UserStateActive, RoleGrant{Role: RoleOwner}),
		"admin":  principalWith(UserStateActive, RoleGrant{Role: RoleNetworkAdmin, NetworkID: &netA}, RoleGrant{Role: RoleNetworkAuditor, NetworkID: &netB}),
		"member": principalWith(UserStateActive, RoleGrant{Role: RoleMember, NetworkID: &netA}),
		"none":   principalWith(UserStateActive),
	}
	all := append(DelegableScopes(), neverDelegated...)
	for name, user := range users {
		for _, limit := range []*ID{nil, &netA, &netB} {
			for _, scope := range all {
				token := user
				token.Token = &TokenLimit{Scopes: []string{scope}, NetworkID: limit}
				if token.CanDelegate(scope, limit) {
					t.Errorf("%s: a token makes a token for %s", name, scope)
				}
				for perm := range permissionTable {
					for _, network := range []*ID{nil, &netA, &netB} {
						for _, own := range []bool{false, true} {
							got := token.Can(perm, network, own)
							want := user.Can(perm, network, own) && perm.Scope() == scope && !slices.Contains(neverDelegated, scope) &&
								(limit == nil || (network != nil && *network == *limit))
							if got != want {
								t.Errorf("%s, scope %s, limit %v: %s in %v, own %t = %t", name, scope, limit, perm, network, own, got)
							}
							if got && !user.CanDelegate(scope, limit) {
								t.Errorf("%s: %s works in a token but cannot be delegated", name, scope)
							}
						}
					}
				}
				if limit == nil {
					continue
				}
				other := &netA
				if limit == other {
					other = &netB
				}
				if token.IsOwner() || token.CanSeeNetwork(*other) || token.CanSeeNode(*other, true) || token.Can(PermNodeRead, other, true) {
					t.Errorf("%s: a token of one network acts outside it", name)
				}
			}
		}
	}
	if users["member"].CanDelegate("policy:read", nil) || users["admin"].CanDelegate("node:tag", &netB) || !users["admin"].CanDelegate("policy:read", &netB) ||
		!users["member"].CanDelegate("node:update", &netA) || users["none"].CanDelegate("network:read", nil) {
		t.Error("a user delegates the wrong scopes")
	}
}
