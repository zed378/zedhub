package sqlite_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type person struct {
	id    store.ID
	token byte
}

// signIn gives each person an own session token and a second factor.
func signIn(t *testing.T, s *sqlite.Store, name string, token byte, grants ...store.RoleGrant) person {
	t.Helper()
	p := person{id: addUser(t, s, name, grants...), token: token}
	nonce := enableTOTP(t, s, p.id, token, 100)
	p.login(t, s, nonce, 101)
	return p
}

func (p person) login(t *testing.T, s *sqlite.Store, nonce [24]byte, step int64) {
	t.Helper()
	if _, err := s.CreateSession(context.Background(),
		sessionParams(t, p.id, p.token, store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: step}, t0)); err != nil {
		t.Fatal(err)
	}
}

func clockAt(unix int64) func() time.Time { return func() time.Time { return time.Unix(unix, 0) } }

func (p person) as(s *sqlite.Store, perm store.Permission, a store.Access) store.Repository {
	a.SessionHash, a.Permission = [32]byte{p.token, 0xff}, perm
	return s.Authorized(a, clockAt(t0+1))
}

func wantErr(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) || (want == nil && got != nil) {
		t.Errorf("%s: error %v, want %v", what, got, want)
	}
}

func TestAB15_RBACHiddenObjectsLookMissing(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	missing := mustID(t)
	boss := signIn(t, s, "boss", 1, owner)
	admin := signIn(t, s, "admin", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	auditor := signIn(t, s, "auditor", 3, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA})
	member := signIn(t, s, "member", 4, store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})
	nobody := signIn(t, s, "nobody", 5)

	for _, tc := range []struct {
		name string
		who  person
		perm store.Permission
		net  store.ID
		want error
	}{
		{"owner reads B", boss, store.PermNetworkRead, netB, nil},
		{"owner reads a missing network", boss, store.PermNetworkRead, missing, store.ErrNotFound},
		{"admin reads A", admin, store.PermNetworkRead, netA, nil},
		{"admin reads B", admin, store.PermNetworkRead, netB, store.ErrNotFound},
		{"admin reads a missing network", admin, store.PermNetworkRead, missing, store.ErrNotFound},
		{"auditor updates A", auditor, store.PermNetworkUpdate, netA, store.ErrForbidden},
		{"auditor updates B", auditor, store.PermNetworkUpdate, netB, store.ErrNotFound},
		{"member reads A", member, store.PermNetworkRead, netA, nil},
		{"member lists keys of A", member, store.PermPreAuthRead, netA, store.ErrForbidden},
		{"no role reads A", nobody, store.PermNetworkRead, netA, store.ErrNotFound},
		{"unknown permission", boss, "network:unknown", netA, store.ErrForbidden},
	} {
		_, err := tc.who.as(s, tc.perm, store.Access{NetworkID: &tc.net}).GetNetwork(ctx, tc.net)
		wantErr(t, tc.name, err, tc.want)
	}

	// Outside a network, and lists over several networks.
	_, err := admin.as(s, store.PermNetworkCreate, store.Access{}).ListNetworks(ctx, store.PageRequest{})
	wantErr(t, "admin creates a network", err, store.ErrForbidden)
	_, err = admin.as(s, store.PermNodeRead, store.Access{NodeID: &missing}).ListNetworks(ctx, store.PageRequest{})
	wantErr(t, "a node without a network", err, store.ErrForbidden)

	// A node ID of nothing, in a visible network.
	for _, who := range []person{boss, admin, auditor, member} {
		_, err = who.as(s, store.PermNodeRename, store.Access{NetworkID: &netA, NodeID: &missing}).GetNetwork(ctx, netA)
		wantErr(t, "a missing node", err, store.ErrNotFound)
	}

	// A view cannot be widened, and a dead session ends every right.
	_, err = admin.as(s, store.PermNetworkRead, store.Access{NetworkID: &netA}).
		Authorized(store.Access{SessionHash: [32]byte{boss.token, 0xff}, Permission: store.PermNetworkRead, NetworkID: &netB}, clockAt(t0+1)).GetNetwork(ctx, netB)
	wantErr(t, "a second Authorized", err, store.ErrForbidden)
	_, err = s.Authorized(store.Access{SessionHash: [32]byte{99}, Permission: store.PermNetworkRead, NetworkID: &netA}, clockAt(t0+1)).GetNetwork(ctx, netA)
	wantErr(t, "an unknown session", err, store.ErrUnauthenticated)
	_, err = s.Authorized(store.Access{SessionHash: [32]byte{boss.token, 0xff}, Permission: store.PermNetworkRead, NetworkID: &netA},
		clockAt(t0+store.SessionIdleSeconds+1)).GetNetwork(ctx, netA)
	wantErr(t, "an expired session", err, store.ErrUnauthenticated)
}

func TestAB15_RBACNestedNodeIDs(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	nodeB := mustID(t)
	if _, err := s.RawDBForTesting().ExecContext(ctx, `INSERT INTO nodes (node_id, network_id, machine_pubkey, name, state, created_at, updated_at)
		VALUES (?, ?, ?, 'node-b', 'active', ?, ?)`, nodeB[:], netB[:], make([]byte, 32), t0, t0); err != nil {
		t.Fatal(err)
	}
	boss := signIn(t, s, "boss", 1, owner)
	adminB := signIn(t, s, "admin-b", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netB})
	memberB := signIn(t, s, "member-b", 3, store.RoleGrant{Role: store.RoleMember, NetworkID: &netB})
	auditorB := signIn(t, s, "auditor-b", 4, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netB})

	for _, tc := range []struct {
		name string
		who  person
		net  store.ID
		want error
	}{
		{"owner, right parent", boss, netB, nil},
		{"owner, wrong parent", boss, netA, store.ErrNotFound},
		{"admin, right parent", adminB, netB, nil},
		{"admin, foreign parent", adminB, netA, store.ErrNotFound},
		{"auditor sees the node but may not change it", auditorB, netB, store.ErrForbidden},
		{"member does not see a node of someone else", memberB, netB, store.ErrNotFound},
	} {
		_, err := tc.who.as(s, store.PermNodeDisable, store.Access{NetworkID: &tc.net, NodeID: &nodeB}).GetNetwork(ctx, tc.net)
		wantErr(t, tc.name, err, tc.want)
	}
}

func TestAB15_RBACGrantsInTheTransaction(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	in := func(role store.Role, n *store.ID) store.RoleGrant { return store.RoleGrant{Role: role, NetworkID: n} }
	boss := signIn(t, s, "boss", 1, owner)
	admin := signIn(t, s, "admin", 2, in(store.RoleNetworkAdmin, &netA))
	inA := addUser(t, s, "in-a", in(store.RoleMember, &netA))
	inB := addUser(t, s, "in-b", in(store.RoleMember, &netB))
	stranger := mustID(t)

	grant := func(who person, user store.ID, g store.RoleGrant) error {
		_, err := who.as(s, store.PermRoleGrant, store.Access{NetworkID: g.NetworkID, UserID: &user, Grants: []store.RoleGrant{g}}).
			GrantRole(ctx, store.GrantRoleParams{BindingID: mustID(t), UserID: user, Grant: g, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)})
		return err
	}
	wantErr(t, "admin adds an auditor", grant(admin, inA, in(store.RoleNetworkAuditor, &netA)), nil)
	wantErr(t, "admin adds an admin", grant(admin, inA, in(store.RoleNetworkAdmin, &netA)), store.ErrForbidden)
	wantErr(t, "admin raises itself", grant(admin, admin.id, owner), store.ErrForbidden)
	wantErr(t, "admin grants in B", grant(admin, inB, in(store.RoleMember, &netB)), store.ErrNotFound)
	wantErr(t, "admin brings in a user of B", grant(admin, inB, in(store.RoleMember, &netA)), store.ErrNotFound)
	wantErr(t, "admin names an unknown user", grant(admin, stranger, in(store.RoleMember, &netA)), store.ErrNotFound)
	wantErr(t, "owner brings in a user of B", grant(boss, inB, in(store.RoleMember, &netA)), nil)

	bindingOf := func(user store.ID, role store.Role) store.ID {
		p, err := s.GetPrincipal(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range p.Roles {
			if b.Role == role {
				return b.BindingID
			}
		}
		t.Fatalf("no binding for %s", role)
		return store.ID{}
	}
	revoke := func(who person, id store.ID) error {
		return who.as(s, store.PermRoleGrant, store.Access{BindingID: &id}).
			RevokeRole(ctx, store.RevokeRoleParams{BindingID: id, NowUnix: t0, Audit: auditOf(store.AuditActionRoleRevoke)})
	}
	wantErr(t, "admin removes itself", revoke(admin, bindingOf(admin.id, store.RoleNetworkAdmin)), store.ErrForbidden)
	wantErr(t, "admin removes the owner", revoke(admin, bindingOf(boss.id, store.RoleOwner)), store.ErrNotFound)
	wantErr(t, "admin removes an auditor", revoke(admin, bindingOf(inA, store.RoleNetworkAuditor)), nil)
	wantErr(t, "an unknown binding", revoke(admin, stranger), store.ErrNotFound)
	wantErr(t, "owner removes the last owner", revoke(boss, bindingOf(boss.id, store.RoleOwner)), store.ErrLastOwner)
}

// TestAB15_RBACRevokedWhileQueued changes the roles after the request was
// admitted and before its transaction starts.
func TestAB15_RBACRevokedWhileQueued(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	boss := signIn(t, s, "boss", 1, owner)
	other := signIn(t, s, "other", 2, owner)
	view := other.as(s, store.PermNetworkDelete, store.Access{NetworkID: &netA})
	if _, err := view.GetNetwork(ctx, netA); err != nil {
		t.Fatal(err)
	}
	if _, err := boss.as(s, store.PermUserManage, store.Access{UserID: &other.id}).SetUserState(ctx, store.SetUserStateParams{
		UserID: other.id, State: store.UserStateDisabled, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserDisable),
	}); err != nil {
		t.Fatal(err)
	}
	events := countRows(t, s, `SELECT COUNT(*) FROM audit_events`)
	wantErr(t, "delete after the account was disabled", view.DeleteNetwork(ctx, store.DeleteNetworkParams{
		NetworkID: netA, Audit: store.AuditInput{Actor: "test", Action: "network.delete", TargetType: "network", Outcome: "success", OccurredAt: t0},
	}), store.ErrUnauthenticated)
	if countRows(t, s, `SELECT COUNT(*) FROM networks`) != 1 || countRows(t, s, `SELECT COUNT(*) FROM audit_events`) != events {
		t.Fatal("a refused request changed the database")
	}
}

func TestAB15_RBACReplayRecords(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	boss := signIn(t, s, "boss", 1, owner)
	expires := t0 + 1 + store.ReplayLifetimeSeconds
	create := func(body byte) (store.ID, error) {
		id := mustID(t)
		view := boss.as(s, store.PermPreAuthCreate, store.Access{NetworkID: &netA,
			Replay: &store.Replay{Route: [32]byte{1}, Key: [32]byte{2}, Body: [32]byte{body}, TargetID: id}})
		_, err := view.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID: id, NetworkID: netA, VerifierVersion: store.PreAuthVerifierVersionV1, Salt: id32(id), LookupTag: id32(id), Verifier: id32(id),
			CreatedAt: t0, ExpiresAt: t0 + 60, CreatedBy: "test", Audit: auditOf("preauth_key.create"),
		})
		return id, err
	}
	// A failed change must not use up its key.
	s.SetFaultHookForTesting("commit")
	if _, err := create(1); err == nil {
		t.Fatal("the injected fault did not fire")
	}
	s.SetFaultHookForTesting("")
	first, err := create(1)
	wantErr(t, "the first request", err, nil)
	_, err = create(1)
	var replayed *store.ReplayedError
	if !errors.As(err, &replayed) || replayed.TargetID != first {
		t.Fatalf("the second request: %v", err)
	}
	_, err = create(2)
	wantErr(t, "another body", err, store.ErrReplayMismatch)

	if n, err := s.PruneReplays(ctx, expires-1, 10); err != nil || n != 0 {
		t.Fatalf("pruned %d live records: %v", n, err)
	}
	if n, err := s.PruneReplays(ctx, expires, 10); err != nil || n != 1 {
		t.Fatalf("pruned %d expired records: %v", n, err)
	}
	_, err = create(2)
	wantErr(t, "the key after its lifetime", err, nil)

	if _, err := s.RawDBForTesting().ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO management_replays SELECT ?, randomblob(32), randomblob(32), randomblob(32), randomblob(16), ? FROM n`,
		store.MaxReplaysPerUser, boss.id[:], expires); err != nil {
		t.Fatal(err)
	}
	keys := countRows(t, s, `SELECT COUNT(*) FROM preauth_credentials`)
	_, err = boss.as(s, store.PermNetworkUpdate, store.Access{NetworkID: &netA, Replay: &store.Replay{Route: [32]byte{9}, TargetID: netA}}).
		UpdateNetwork(ctx, store.UpdateNetworkParams{NetworkID: netA, Name: "renamed", IPv4Prefix: "100.64.0.0/16", NodeKeyLifetimeS: 60, NowUnix: t0, Audit: auditOf("network.update")})
	wantErr(t, "a full record table", err, store.ErrReplayCapacity)
	if countRows(t, s, `SELECT COUNT(*) FROM networks WHERE name = 'a'`) != 1 || countRows(t, s, `SELECT COUNT(*) FROM preauth_credentials`) != keys {
		t.Fatal("a refused request changed the database")
	}
}

func id32(id store.ID) (out [32]byte) {
	copy(out[:], id[:])
	return out
}

// TestRBACTagInTheTransaction covers a change that commits between the read of
// the caller and its own write.
func TestRBACTagInTheTransaction(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	boss := signIn(t, s, "boss", 1, owner)
	n, err := s.GetNetwork(ctx, netA)
	if err != nil {
		t.Fatal(err)
	}
	tag := n.Tag()
	rename := func(name string) error {
		_, err := boss.as(s, store.PermNetworkUpdate, store.Access{NetworkID: &netA, IfMatch: &tag}).UpdateNetwork(ctx, store.UpdateNetworkParams{
			NetworkID: netA, Name: name, IPv4Prefix: n.IPv4Prefix, NodeKeyLifetimeS: n.NodeKeyLifetimeS, NowUnix: t0, Audit: auditOf("network.update"),
		})
		return err
	}
	wantErr(t, "the first edit", rename("b"), nil)
	wantErr(t, "the second edit with the same tag", rename("c"), store.ErrPrecondition)
	if n, err := s.GetNetwork(ctx, netA); err != nil || n.Name != "b" {
		t.Fatalf("network = %v, %v", n, err)
	}
}
