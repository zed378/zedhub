package store

import "testing"

func testID(b byte) ID { var id ID; id[15] = b; return id }

func principalWith(state UserState, grants ...RoleGrant) Principal {
	p := Principal{User: User{UserID: testID(1), State: state}}
	for _, g := range grants {
		p.Roles = append(p.Roles, RoleBinding{Role: g.Role, NetworkID: g.NetworkID})
	}
	return p
}

// TestAB15_RBACPermissionCells states every cell of ADR-026 by hand, so that a
// change of the table cannot also change the expectation.
func TestAB15_RBACPermissionCells(t *testing.T) {
	const yes, own, no = "yes", "own", "no"
	cells := map[Permission][3]string{ // network-admin, network-auditor, member
		"network:read": {yes, yes, yes}, "network:create": {no, no, no},
		"network:update": {yes, no, no}, "network:delete": {no, no, no},
		"node:read": {yes, yes, own}, "node:update/rename": {yes, no, own},
		"node:update/disable": {yes, no, own}, "node:update/enable": {yes, no, no},
		"node:update/expire": {yes, no, no}, "node:tag": {yes, no, no},
		"node:approve": {yes, no, no}, "node:delete": {yes, no, own},
		"preauthkey:read": {yes, yes, no}, "preauthkey:create": {yes, no, no},
		"preauthkey:revoke": {yes, no, no}, "policy:read": {yes, yes, no},
		"policy:write": {yes, no, no}, "route:read": {yes, yes, no},
		"route:approve": {yes, no, no}, "user:read": {yes, yes, no},
		"user:manage": {no, no, no}, "role:read": {yes, yes, no},
		"role:grant": {yes, no, no}, "audit:read": {yes, yes, no},
		"relay:read": {yes, yes, no}, "relay:manage": {no, no, no}, "system:read": {no, no, no},
		"token:manage": {yes, yes, yes},
	}
	if len(cells) != len(permissionTable) {
		t.Fatalf("%d permissions in the test, %d in the table", len(cells), len(permissionTable))
	}
	netA, netB := testID(10), testID(11)
	roles := []Role{RoleNetworkAdmin, RoleNetworkAuditor, RoleMember}
	owner := principalWith(UserStateActive, RoleGrant{Role: RoleOwner})
	for perm, row := range cells {
		if !owner.Can(perm, &netA, false) || !owner.Can(perm, nil, false) {
			t.Errorf("owner lacks %s", perm)
		}
		if principalWith(UserStateDisabled, RoleGrant{Role: RoleOwner}).Can(perm, &netA, true) {
			t.Errorf("a disabled owner has %s", perm)
		}
		if principalWith(UserStateActive).Can(perm, &netA, true) {
			t.Errorf("an account without a role has %s", perm)
		}
		for i, role := range roles {
			p := principalWith(UserStateActive, RoleGrant{Role: role, NetworkID: &netA})
			if got := p.Can(perm, &netA, false); got != (row[i] == yes) {
				t.Errorf("%s %s on a foreign node = %v", role, perm, got)
			}
			if got := p.Can(perm, &netA, true); got != (row[i] != no) {
				t.Errorf("%s %s on an own node = %v", role, perm, got)
			}
			if p.Can(perm, &netB, true) {
				t.Errorf("%s of one network has %s in another", role, perm)
			}
			if got := p.Can(perm, nil, true); got != ((perm == PermRelayRead || perm == PermTokenManage) && row[i] == yes) {
				t.Errorf("%s %s outside a network = %v", role, perm, got)
			}
		}
	}
	if owner.Can("node:unknown", &netA, true) || Permission("").IsValid() {
		t.Error("an unknown permission is allowed")
	}
}

func TestAB15_RBACRolesDoNotMixAcrossNetworks(t *testing.T) {
	netA, netB := testID(10), testID(11)
	p := principalWith(UserStateActive,
		RoleGrant{Role: RoleNetworkAdmin, NetworkID: &netA}, RoleGrant{Role: RoleNetworkAuditor, NetworkID: &netB})
	if !p.Can(PermNetworkUpdate, &netA, false) || p.Can(PermNetworkUpdate, &netB, false) || !p.Can(PermNodeRead, &netB, false) {
		t.Fatal("rights moved between networks")
	}
	if !p.CanAnywhere(PermPreAuthCreate) || p.CanAnywhere(PermNetworkCreate) || principalWith(UserStateActive).CanAnywhere(PermNetworkRead) {
		t.Fatal("CanAnywhere is wrong")
	}
}

func TestAB15_RBACGrantCeiling(t *testing.T) {
	netA, netB := testID(10), testID(11)
	grants := []RoleGrant{
		{Role: RoleOwner}, {Role: RoleNetworkAdmin, NetworkID: &netA},
		{Role: RoleNetworkAuditor, NetworkID: &netA}, {Role: RoleMember, NetworkID: &netA},
		{Role: RoleMember, NetworkID: &netB},
	}
	for _, tc := range []struct {
		name string
		who  Principal
		want [5]bool
	}{
		{"owner", principalWith(UserStateActive, RoleGrant{Role: RoleOwner}), [5]bool{true, true, true, true, true}},
		{"admin of A", principalWith(UserStateActive, grants[1]), [5]bool{false, false, true, true, false}},
		{"auditor of A", principalWith(UserStateActive, grants[2]), [5]bool{}},
		{"member of A", principalWith(UserStateActive, grants[3]), [5]bool{}},
	} {
		for i, g := range grants {
			if got := tc.who.CanGrant(g); got != tc.want[i] {
				t.Errorf("%s grants %s = %v", tc.name, g.Role, got)
			}
		}
		if tc.who.CanGrant(RoleGrant{Role: RoleOwner, NetworkID: &netA}) || tc.who.CanGrant(RoleGrant{Role: RoleMember}) {
			t.Errorf("%s grants a role with a wrong scope", tc.name)
		}
	}
}
