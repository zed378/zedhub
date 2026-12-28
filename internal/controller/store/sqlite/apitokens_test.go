package sqlite_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const day = int64(24 * 60 * 60)

func tokenAudit() store.AuditInput {
	return store.AuditInput{Actor: "test", Action: store.AuditActionTokenCreate, TargetType: "api_token", Outcome: "success", OccurredAt: t0}
}

func tokenParams(t *testing.T, user store.ID, tag byte, network *store.ID, scopes ...string) store.CreateAPITokenParams {
	t.Helper()
	return store.CreateAPITokenParams{
		TokenID: mustID(t), UserID: user, TokenHash: [32]byte{tag, 0xaa}, Name: "ci", Scopes: scopes, NetworkID: network,
		ExpiresAt: t0 + 90*day, PasswordHash: hashOne, NowUnix: t0, Audit: tokenAudit(),
	}
}

// makeToken makes a token for a user without a second factor.
func makeToken(t *testing.T, s *sqlite.Store, user store.ID, tag byte, network *store.ID, scopes ...string) store.ID {
	t.Helper()
	p := tokenParams(t, user, tag, network, scopes...)
	if _, err := s.CreateAPIToken(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	return p.TokenID
}

func byToken(s *sqlite.Store, tag byte, id store.ID, perm store.Permission, a store.Access) store.Repository {
	a.Token, a.Permission = &store.APITokenKey{Hash: [32]byte{tag, 0xaa}, ID: id}, perm
	return s.Authorized(a, clockAt(t0+1))
}

func tokenWorks(t *testing.T, s *sqlite.Store, tag byte, now int64) bool {
	t.Helper()
	_, _, err := s.AuthenticateAPIToken(context.Background(), [32]byte{tag, 0xaa}, now)
	if err != nil {
		wantErr(t, "authenticate", err, store.ErrNotFound)
	}
	return err == nil
}

func inNet(role store.Role, id *store.ID) store.RoleGrant {
	return store.RoleGrant{Role: role, NetworkID: id}
}

func TestAB16_TokenIsLimitedToItsMaker(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	missing := mustID(t)
	auditor := addUser(t, s, "auditor", inNet(store.RoleNetworkAuditor, &netA))
	for name, tc := range map[string]struct {
		network *store.ID
		scopes  []string
		want    error
	}{
		"scope of another role":   {nil, []string{"policy:read", "policy:write"}, store.ErrForbidden},
		"global scope":            {nil, []string{"system:read"}, store.ErrForbidden},
		"hidden network":          {&netB, []string{"network:read"}, store.ErrNotFound},
		"missing network":         {&missing, []string{"network:read"}, store.ErrNotFound},
		"never delegated":         {nil, []string{"token:manage"}, store.ErrInvalidInput},
		"relay map with a limit":  {&netA, []string{"relay:read"}, store.ErrInvalidInput},
		"own scopes":              {&netA, []string{"policy:read", "audit:read"}, nil},
		"relay map without limit": {nil, []string{"relay:read"}, nil},
	} {
		p := tokenParams(t, auditor, byte(len(name)), tc.network, tc.scopes...)
		_, err := s.CreateAPIToken(ctx, p)
		wantErr(t, name, err, tc.want)
	}

	// The proof is checked again in the transaction and is used up there.
	boss := addUser(t, s, "boss", owner)
	nonce := enableTOTP(t, s, boss, 9, 100)
	p := tokenParams(t, boss, 100, nil, "network:read")
	_, err := s.CreateAPIToken(ctx, p)
	wantErr(t, "no second factor", err, store.ErrFactorRejected)
	p.Factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 101}
	p.PasswordHash = hashTwo
	_, err = s.CreateAPIToken(ctx, p)
	wantErr(t, "a changed password", err, store.ErrFactorRejected)
	p.PasswordHash = hashOne
	_, err = s.CreateAPIToken(ctx, p)
	wantErr(t, "a good proof", err, nil)
	p.TokenID, p.TokenHash = mustID(t), [32]byte{101}
	_, err = s.CreateAPIToken(ctx, p)
	wantErr(t, "a used code", err, store.ErrFactorRejected)
}

func TestAB16_RoleChangesNeverWidenAToken(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	boss := signIn(t, s, "boss", 1, owner)
	user := addUser(t, s, "auditor", inNet(store.RoleNetworkAuditor, &netA))
	id := makeToken(t, s, user, 7, nil, "network:read", "node:read")
	read := func(net store.ID) error {
		_, err := byToken(s, 7, id, store.PermNetworkRead, store.Access{NetworkID: &net}).GetNetwork(ctx, net)
		return err
	}
	listed := func() int {
		page, err := byToken(s, 7, id, store.PermNetworkRead, store.Access{AnyNetwork: true}).ListNetworks(ctx, store.PageRequest{})
		if err != nil {
			return -1
		}
		return len(page.Items)
	}
	wantErr(t, "A", read(netA), nil)
	wantErr(t, "B", read(netB), store.ErrNotFound)

	// The new role has the same time as the token. It must not count.
	grant := func(g store.RoleGrant) store.ID {
		b := mustID(t)
		if _, err := s.GrantRole(ctx, store.GrantRoleParams{BindingID: b, UserID: user, Grant: g, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)}); err != nil {
			t.Fatal(err)
		}
		return b
	}
	grant(inNet(store.RoleNetworkAuditor, &netB))
	grant(owner)
	wantErr(t, "B after a new role", read(netB), store.ErrNotFound)
	if n := listed(); n != 1 {
		t.Fatalf("the token lists %d networks, want 1", n)
	}

	p, err := s.GetPrincipal(ctx, user)
	if err != nil {
		t.Fatal(err)
	}
	var first store.ID
	for _, b := range p.Roles {
		if b.NetworkID != nil && *b.NetworkID == netA {
			first = b.BindingID
		}
	}
	if err := boss.as(s, store.PermRoleGrant, store.Access{BindingID: &first}).RevokeRole(ctx, store.RevokeRoleParams{BindingID: first, NowUnix: t0, Audit: auditOf(store.AuditActionRoleRevoke)}); err != nil {
		t.Fatal(err)
	}
	grant(inNet(store.RoleNetworkAuditor, &netA))
	wantErr(t, "A after the role was lost and given again", read(netA), store.ErrNotFound)
	if n := listed(); n != -1 {
		t.Fatalf("a token without a role lists %d networks", n)
	}
}

func TestAB16_TokenEndsWithTheAccess(t *testing.T) {
	ctx := context.Background()
	state := func(to store.UserState, action string) func(*sqlite.Store, store.ID, store.ID) error {
		return func(s *sqlite.Store, u, _ store.ID) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: to, NowUnix: t0, Audit: auditOf(action)})
			return err
		}
	}
	for reason, change := range map[string]func(s *sqlite.Store, u, net store.ID) error{
		"password_changed": func(s *sqlite.Store, u, _ store.ID) error {
			return s.SetPassword(ctx, store.SetPasswordParams{UserID: u, PasswordHash: hashTwo, NowUnix: t0, Audit: auditOf(store.AuditActionUserPasswordReset)})
		},
		"totp_changed": func(s *sqlite.Store, u, _ store.ID) error {
			return s.ResetTOTP(ctx, store.UserActionParams{UserID: u, NowUnix: t0, Audit: auditOf(store.AuditActionTOTPReset)})
		},
		"admin_revoke": func(s *sqlite.Store, u, _ store.ID) error {
			_, err := s.RevokeUserSessions(ctx, store.UserActionParams{UserID: u, NowUnix: t0, Audit: auditOf(store.AuditActionSessionRevoke)})
			return err
		},
		"user_disabled": state(store.UserStateDisabled, store.AuditActionUserDisable),
		"user_deleted":  state(store.UserStateDeleted, store.AuditActionUserDelete),
		"network_deleted": func(s *sqlite.Store, _, net store.ID) error {
			return s.DeleteNetwork(ctx, store.DeleteNetworkParams{NetworkID: net,
				Audit: store.AuditInput{Actor: "test", Action: store.AuditActionNetworkDelete, TargetType: "network", Outcome: "success", OccurredAt: t0}})
		},
	} {
		t.Run(reason, func(t *testing.T) {
			s := newAccountStore(t)
			addUser(t, s, "other-owner", owner)
			net := addNetwork(t, s, "net-a", "100.64.0.0/24", "fd00:a::/64")
			u := addUser(t, s, testUser, inNet(store.RoleMember, &net))
			if reason == "network_deleted" {
				// A network with roles cannot be deleted. Only an owner has a token for it then.
				net = addNetwork(t, s, "net-b", "100.65.0.0/24", "fd00:b::/64")
				u = addUser(t, s, "third-owner", owner)
				nonce := enableTOTP(t, s, u, 9, 100)
				for i := range byte(2) {
					p := tokenParams(t, u, i+1, &net, "network:read")
					p.Factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 101 + int64(i)}
					if _, err := s.CreateAPIToken(ctx, p); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				makeToken(t, s, u, 1, &net, "network:read")
				makeToken(t, s, u, 2, &net, "node:read")
			}
			events := func() int { return countRows(t, s, `SELECT COUNT(*) FROM audit_events`) }
			before := events()
			for _, step := range []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultTokenRevoke, sqlite.FaultCommit} {
				s.SetFaultHookForTesting(step)
				if change(s, u, net) == nil {
					t.Fatalf("%s fault was ignored", step)
				}
				s.SetFaultHookForTesting("")
				if !tokenWorks(t, s, 1, t0+1) || !tokenWorks(t, s, 2, t0+1) || events() != before {
					t.Fatalf("%s fault left a partial change", step)
				}
			}
			if err := change(s, u, net); err != nil {
				t.Fatal(err)
			}
			if tokenWorks(t, s, 1, t0+1) || tokenWorks(t, s, 2, t0+1) {
				t.Fatal("a token survived")
			}
			if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE action = 'token.revoke' AND target_type = 'api_token'
				AND network_id IS NULL AND json_extract(metadata_json, '$.reason') = ?`, reason); n != 2 {
				t.Fatalf("%d revocation events, want 2", n)
			}
		})
	}
}

func TestAB16_TokenLifecycle(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tokens.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	net := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	boss := signIn(t, s, "boss", 1, owner)
	member := addUser(t, s, "member", inNet(store.RoleMember, &net))
	other := signIn(t, s, "other", 3, inNet(store.RoleNetworkAuditor, &net))

	// A failure at any step leaves nothing.
	for _, step := range []sqlite.FaultStep{sqlite.FaultTokenBind, sqlite.FaultAuditInsert, sqlite.FaultCommit} {
		s.SetFaultHookForTesting(step)
		if _, err := s.CreateAPIToken(ctx, tokenParams(t, member, 50, nil, "node:read")); err == nil {
			t.Fatalf("%s fault was ignored", step)
		}
		s.SetFaultHookForTesting("")
	}
	if n := countRows(t, s, `SELECT (SELECT COUNT(*) FROM api_tokens) + (SELECT COUNT(*) FROM api_token_bindings)
		+ (SELECT COUNT(*) FROM audit_events WHERE action = 'token.create')`); n != 0 {
		t.Fatalf("a failed creation left %d rows", n)
	}

	var ids []store.ID
	for i := range store.MaxAPITokensPerUser {
		ids = append(ids, makeToken(t, s, member, byte(i+1), nil, "node:read", "network:read"))
	}
	_, err = s.CreateAPIToken(ctx, tokenParams(t, member, 90, nil, "node:read"))
	wantErr(t, "one token too many", err, store.ErrAPITokenLimit)

	// Only the user and an owner see a token.
	manage := store.Access{}
	see := func(who person, id store.ID) error {
		_, err := who.as(s, store.PermTokenManage, manage).GetAPIToken(ctx, id)
		return err
	}
	wantErr(t, "an auditor reads a foreign token", see(other, ids[0]), store.ErrNotFound)
	wantErr(t, "an owner reads it", see(boss, ids[0]), nil)
	revoke := func(r store.Repository, id store.ID) error {
		in := tokenAudit()
		in.Action = store.AuditActionTokenRevoke
		return r.RevokeAPIToken(ctx, store.RevokeAPITokenParams{TokenID: id, NowUnix: t0 + 5, Audit: in})
	}
	wantErr(t, "an auditor revokes it", revoke(other.as(s, store.PermTokenManage, manage), ids[0]), store.ErrNotFound)
	if page, err := other.as(s, store.PermTokenManage, manage).ListAPITokens(ctx, store.PageRequest{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("an auditor lists foreign tokens: %v", err)
	}
	wantErr(t, "a token reads tokens", func() error {
		_, err := byToken(s, 1, ids[0], store.PermTokenManage, manage).ListAPITokens(ctx, store.PageRequest{})
		return err
	}(), store.ErrForbidden)

	seen, req := []store.ID{}, store.PageRequest{Limit: 7}
	for {
		page, err := boss.as(s, store.PermTokenManage, manage).ListAPITokens(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			seen = append(seen, item.TokenID)
		}
		if req.Cursor = page.NextCursor; req.Cursor == "" {
			break
		}
	}
	if len(seen) != len(ids) || len(slices.Compact(slices.Clone(seen))) != len(ids) {
		t.Fatalf("the owner pages through %d tokens", len(seen))
	}

	owners := boss.as(s, store.PermTokenManage, manage)
	wantErr(t, "an owner revokes it", revoke(owners, ids[0]), nil)
	events := countRows(t, s, `SELECT COUNT(*) FROM audit_events`)
	wantErr(t, "again", revoke(owners, ids[0]), nil)
	if countRows(t, s, `SELECT COUNT(*) FROM audit_events`) != events {
		t.Fatal("a second revocation wrote an event")
	}

	// The end of the life counts at its second, and the use is written once an hour.
	end := t0 + 90*day
	if tokenWorks(t, s, 1, t0+5) || !tokenWorks(t, s, 2, end-1) || tokenWorks(t, s, 2, end) {
		t.Fatal("a token lives too long or too short")
	}
	used := func() int64 {
		tok, err := s.GetAPIToken(ctx, ids[1])
		if err != nil {
			t.Fatal(err)
		}
		if tok.LastUsedAt == nil {
			return 0
		}
		return *tok.LastUsedAt
	}
	for _, step := range []struct{ now, want int64 }{{t0 + 1, t0 + 1}, {t0 + 3600, t0 + 1}, {t0 + 3601, t0 + 3601}} {
		if err := s.TouchAPIToken(ctx, ids[1], step.now); err != nil || used() != step.want {
			t.Fatalf("last use %d, want %d (%v)", used(), step.want, err)
		}
	}

	// A revocation survives a restart.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = sqlite.OpenExisting(ctx, sqlite.Config{Path: path}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if tokenWorks(t, s, 1, t0+5) || !tokenWorks(t, s, 2, t0+5) {
		t.Fatal("a restart changed a token")
	}
	for _, step := range []struct{ now, want int64 }{{t0 + 5 + 30*day - 1, 0}, {t0 + 5 + 30*day, 1}, {end + 30*day - 1, 0}, {end + 30*day, int64(len(ids)) - 1}} {
		if n, err := s.PruneAPITokens(ctx, step.now, 0); err != nil || n != step.want {
			t.Fatalf("pruned %d, want %d (%v)", n, step.want, err)
		}
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM api_token_bindings`); n != 0 {
		t.Fatalf("%d role rows of deleted tokens are left", n)
	}
}

func TestAPIToken_ParamsAreChecked(t *testing.T) {
	ctx, s := context.Background(), newAccountStore(t)
	boss := addUser(t, s, "boss", owner)
	for name, edit := range map[string]func(p *store.CreateAPITokenParams){
		"no hash":       func(p *store.CreateAPITokenParams) { p.TokenHash = [32]byte{} },
		"no name":       func(p *store.CreateAPITokenParams) { p.Name = "" },
		"long name":     func(p *store.CreateAPITokenParams) { p.Name = strings.Repeat("a", 65) },
		"control name":  func(p *store.CreateAPITokenParams) { p.Name = "a\nb" },
		"no scope":      func(p *store.CreateAPITokenParams) { p.Scopes = nil },
		"too short":     func(p *store.CreateAPITokenParams) { p.ExpiresAt = p.NowUnix + 3599 },
		"too long":      func(p *store.CreateAPITokenParams) { p.ExpiresAt = p.NowUnix + 365*day + 1 },
		"already ended": func(p *store.CreateAPITokenParams) { p.ExpiresAt = 0 },
		"no actor":      func(p *store.CreateAPITokenParams) { p.Audit.Actor = "" },
	} {
		p := tokenParams(t, boss, 1, nil, "network:read")
		edit(&p)
		_, err := s.CreateAPIToken(ctx, p)
		wantErr(t, name, err, store.ErrInvalidInput)
	}
}
