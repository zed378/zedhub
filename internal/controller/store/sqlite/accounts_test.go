package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const (
	t0       = int64(1_800_000_000)
	hashOne  = "synthetic-verifier-one"
	hashTwo  = "synthetic-verifier-two"
	testUser = "alice"
)

func newAccountStore(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: filepath.Join(t.TempDir(), "accounts.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func auditOf(action string) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: action, TargetType: "user", Outcome: "success", OccurredAt: t0}
}

func addUser(t *testing.T, s *sqlite.Store, name string, grants ...store.RoleGrant) store.ID {
	t.Helper()
	id := mustID(t)
	if _, err := s.CreateUser(context.Background(), store.CreateUserParams{
		UserID: id, Username: name, PasswordHash: hashOne, Grants: grants, NowUnix: t0, Audit: auditOf(store.AuditActionUserCreate),
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func addNetwork(t *testing.T, s *sqlite.Store, name, v4, v6 string) store.ID {
	t.Helper()
	id := mustID(t)
	if _, err := s.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID: id, Name: name, IPv4Prefix: v4, IPv6ULAPrefix: v6, NodeKeyLifetimeS: 3600, NowUnix: t0,
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionNetworkCreate, TargetType: "network", Outcome: "success", OccurredAt: t0},
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

var owner = store.RoleGrant{Role: store.RoleOwner}

func enableTOTP(t *testing.T, s *sqlite.Store, user store.ID, tag byte, step int64) [24]byte {
	t.Helper()
	ctx := context.Background()
	nonce := [24]byte{tag}
	if err := s.StartTOTP(ctx, store.StartTOTPParams{
		UserID: user, Sealed: store.SealedSecret{KeyVersion: 1, Nonce: nonce, Ciphertext: make([]byte, 36)}, NowUnix: t0, Audit: auditOf(store.AuditActionTOTPEnrollStart),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmTOTP(ctx, store.ConfirmTOTPParams{
		UserID: user, Nonce: nonce, Step: step, RecoveryCodes: codes(t, tag), NowUnix: t0, Audit: auditOf(store.AuditActionTOTPEnroll),
	}); err != nil {
		t.Fatal(err)
	}
	return nonce
}

func codes(t *testing.T, tag byte) []store.RecoveryCode {
	t.Helper()
	out := make([]store.RecoveryCode, store.RecoveryCodeCount)
	for i := range out {
		out[i] = store.RecoveryCode{CodeID: mustID(t), Salt: [32]byte{tag, byte(i)}, Verifier: [32]byte{tag, byte(i), 1}}
	}
	return out
}

func sessionParams(t *testing.T, user store.ID, tag byte, f store.SecondFactor, now int64) store.CreateSessionParams {
	t.Helper()
	return store.CreateSessionParams{
		UserID: user, Factor: f, NowUnix: now,
		Session: store.NewSession{SessionID: mustID(t), TokenHash: [32]byte{tag, 0xff}, PasswordHash: hashOne, Audit: auditOf(store.AuditActionSessionCreate)},
	}
}

func live(t *testing.T, s *sqlite.Store, tag byte, now int64) bool {
	t.Helper()
	_, _, err := s.AuthenticateSession(context.Background(), [32]byte{tag, 0xff}, now)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

func countRows(t *testing.T, s *sqlite.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.RawDBForTesting().QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAccounts_FirstOwnerOnlyOnce(t *testing.T) {
	s := newAccountStore(t)
	create := func(name string) error {
		_, err := s.CreateUser(context.Background(), store.CreateUserParams{
			UserID: mustID(t), Username: name, PasswordHash: hashOne, Grants: []store.RoleGrant{owner},
			FirstOwnerOnly: true, NowUnix: t0, Audit: auditOf(store.AuditActionUserCreate),
		})
		return err
	}
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() { errs[i] = create("owner" + string(rune('a'+i))) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else if !errors.Is(err, store.ErrConflict) {
			t.Fatalf("unexpected error %v", err)
		}
	}
	if ok != 1 || countRows(t, s, `SELECT COUNT(*) FROM users`) != 1 {
		t.Fatalf("%d first owners were created", ok)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE action IN ('user.create', 'role.grant')`); n != 2 {
		t.Fatalf("%d audit events, want 2", n)
	}
}

func TestAccounts_LastOwnerStays(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	a := addUser(t, s, "owner-a", owner)
	b := addUser(t, s, "owner-b", owner)
	set := func(id store.ID, st store.UserState) error {
		_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: id, State: st, NowUnix: t0, Audit: auditOf(store.AuditActionUserDisable)})
		return err
	}
	var wg sync.WaitGroup
	var errA, errB error
	wg.Go(func() { errA = set(a, store.UserStateDisabled) })
	wg.Go(func() { errB = set(b, store.UserStateDeleted) })
	wg.Wait()
	if (errA == nil) == (errB == nil) {
		t.Fatalf("exactly one change must win: %v, %v", errA, errB)
	}
	last := a
	if errB != nil {
		last = b
	}
	for _, st := range []store.UserState{store.UserStateDisabled, store.UserStateDeleted} {
		if err := set(last, st); !errors.Is(err, store.ErrLastOwner) {
			t.Fatalf("%s: err = %v, want ErrLastOwner", st, err)
		}
	}
	p, err := s.GetPrincipal(ctx, last)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeRole(ctx, store.RevokeRoleParams{BindingID: p.Roles[0].BindingID, NowUnix: t0, Audit: auditOf(store.AuditActionRoleRevoke)}); !errors.Is(err, store.ErrLastOwner) {
		t.Fatalf("revoke: err = %v, want ErrLastOwner", err)
	}
}

func TestAB25_TOTPStepAndRecoveryCodeAreSingleUse(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	u := addUser(t, s, testUser, owner)
	nonce := enableTOTP(t, s, u, 7, 100)
	try := func(tag byte, f store.SecondFactor) error {
		_, err := s.CreateSession(ctx, sessionParams(t, u, tag, f, t0))
		return err
	}
	step := func(n int64) store.SecondFactor {
		return store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: n}
	}
	if err := try(1, step(100)); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("the code that confirmed the secret opened a session: %v", err)
	}
	results := make([]error, 6)
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i] = try(byte(10+i), step(101)) })
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		if err == nil {
			won++
		} else if !errors.Is(err, store.ErrFactorRejected) {
			t.Fatal(err)
		}
	}
	if won != 1 {
		t.Fatalf("one code opened %d sessions", won)
	}
	if err := try(2, step(99)); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("an older code was accepted: %v", err)
	}
	rec, err := s.GetLoginRecord(ctx, testUser)
	if err != nil || len(rec.RecoveryCodes) != store.RecoveryCodeCount {
		t.Fatalf("recovery codes: %d, %v", len(rec.RecoveryCodes), err)
	}
	recovery := store.SecondFactor{Kind: store.SecondFactorRecovery, RecoveryCodeID: rec.RecoveryCodes[0].CodeID}
	if err := try(3, recovery); err != nil {
		t.Fatal(err)
	}
	if err := try(4, recovery); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("a recovery code was accepted twice: %v", err)
	}
	other := addUser(t, s, "mallory")
	if _, err := s.CreateSession(ctx, sessionParams(t, other, 5, store.SecondFactor{Kind: store.SecondFactorRecovery, RecoveryCodeID: rec.RecoveryCodes[1].CodeID}, t0)); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("a recovery code of another user was accepted: %v", err)
	}
}

func TestAB25_NoSessionWithoutRequiredFactor(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	addUser(t, s, "first-owner", owner)
	u := addUser(t, s, testUser)
	if _, err := s.CreateSession(ctx, sessionParams(t, u, 1, store.SecondFactor{}, t0)); err != nil {
		t.Fatalf("a user without an administrator role needs no second factor: %v", err)
	}
	if !live(t, s, 1, t0+1) {
		t.Fatal("the session does not work")
	}
	if _, err := s.GrantRole(ctx, store.GrantRoleParams{BindingID: mustID(t), UserID: u, Grant: owner, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)}); err != nil {
		t.Fatal(err)
	}
	// The grant ended the session. Even one that survived must not carry the role.
	if _, err := s.RawDBForTesting().ExecContext(ctx, `UPDATE sessions SET revoked_at = NULL, revoked_reason = NULL`); err != nil {
		t.Fatal(err)
	}
	if live(t, s, 1, t0+1) {
		t.Fatal("a password-only session carries an owner role")
	}
	if _, err := s.CreateSession(ctx, sessionParams(t, u, 2, store.SecondFactor{}, t0)); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("err = %v, want ErrFactorRejected", err)
	}
	stale := sessionParams(t, u, 3, store.SecondFactor{}, t0)
	stale.Session.PasswordHash = hashTwo
	if _, err := s.CreateSession(ctx, stale); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a changed password still opened a session: %v", err)
	}
}

func TestAB14_ChangesEndAllSessions(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(s *sqlite.Store, u store.ID) error{
		"password": func(s *sqlite.Store, u store.ID) error {
			return s.SetPassword(ctx, store.SetPasswordParams{UserID: u, PasswordHash: hashTwo, NowUnix: t0, Audit: auditOf(store.AuditActionUserPasswordReset)})
		},
		"totp reset": func(s *sqlite.Store, u store.ID) error {
			return s.ResetTOTP(ctx, store.UserActionParams{UserID: u, NowUnix: t0, Audit: auditOf(store.AuditActionTOTPReset)})
		},
		"disable": func(s *sqlite.Store, u store.ID) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: store.UserStateDisabled, NowUnix: t0, Audit: auditOf(store.AuditActionUserDisable)})
			return err
		},
		"delete": func(s *sqlite.Store, u store.ID) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: store.UserStateDeleted, NowUnix: t0, Audit: auditOf(store.AuditActionUserDelete)})
			return err
		},
		"role": func(s *sqlite.Store, u store.ID) error {
			p, err := s.GetPrincipal(ctx, u)
			if err != nil {
				return err
			}
			return s.RevokeRole(ctx, store.RevokeRoleParams{BindingID: p.Roles[0].BindingID, NowUnix: t0, Audit: auditOf(store.AuditActionRoleRevoke)})
		},
		"new role": func(s *sqlite.Store, u store.ID) error {
			nets, err := s.ListNetworks(ctx, store.PageRequest{})
			if err != nil {
				return err
			}
			net := nets.Items[0].NetworkID
			_, err = s.GrantRole(ctx, store.GrantRoleParams{BindingID: mustID(t), UserID: u, Grant: store.RoleGrant{Role: store.RoleMember, NetworkID: &net}, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)})
			return err
		},
		"revoke all": func(s *sqlite.Store, u store.ID) error {
			n, err := s.RevokeUserSessions(ctx, store.UserActionParams{UserID: u, NowUnix: t0, Audit: auditOf(store.AuditActionSessionRevoke)})
			if err == nil && n != 2 {
				t.Errorf("%d sessions ended, want 2", n)
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newAccountStore(t)
			addUser(t, s, "other-owner", owner)
			addNetwork(t, s, "net-a", "100.64.0.0/24", "fd00:a::/64")
			u := addUser(t, s, testUser, owner)
			nonce := enableTOTP(t, s, u, 9, 100)
			for i := range 2 {
				if _, err := s.CreateSession(ctx, sessionParams(t, u, byte(i+1), store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: int64(101 + i)}, t0)); err != nil {
					t.Fatal(err)
				}
			}
			// The change and its audit event are one unit (hard rule 8).
			for _, step := range []string{"audit_insert", "session_revoke"} {
				s.SetFaultHookForTesting(sqlite.FaultStep(step))
				before := countRows(t, s, `SELECT COUNT(*) FROM audit_events`)
				if err := change(s, u); err == nil {
					t.Fatalf("%s fault was ignored", step)
				}
				s.SetFaultHookForTesting("")
				if !live(t, s, 1, t0+1) || !live(t, s, 2, t0+1) || countRows(t, s, `SELECT COUNT(*) FROM audit_events`) != before {
					t.Fatalf("%s fault left a partial change", step)
				}
			}
			if err := change(s, u); err != nil {
				t.Fatal(err)
			}
			if live(t, s, 1, t0+1) || live(t, s, 2, t0+1) {
				t.Fatal("a session survived")
			}
		})
	}
}

func TestSessions_LimitsAndExpiry(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	u := addUser(t, s, testUser)
	for i := range store.MaxSessionsPerUser + 1 {
		if _, err := s.CreateSession(ctx, sessionParams(t, u, byte(i+1), store.SecondFactor{}, t0+int64(i))); err != nil {
			t.Fatal(err)
		}
	}
	now := t0 + 20
	if live(t, s, 1, now) || !live(t, s, 2, now) || !live(t, s, 11, now) {
		t.Fatal("only the oldest session must end")
	}
	if live(t, s, 11, t0+10+store.SessionIdleSeconds) {
		t.Fatal("an idle session is still live")
	}
	// Steady use keeps a session alive, but not past the absolute limit.
	sess, _, err := s.AuthenticateSession(ctx, [32]byte{11, 0xff}, now)
	if err != nil {
		t.Fatal(err)
	}
	end := sess.CreatedAt + store.SessionMaxSeconds
	for at := now + 60; at < end; at += 1200 {
		if err := s.TouchSession(ctx, sess.SessionID, at); err != nil {
			t.Fatal(err)
		}
		if !live(t, s, 11, at+1) {
			t.Fatalf("the session ended %d s before its limit", end-at)
		}
	}
	if live(t, s, 11, end) {
		t.Fatal("the session outlives its absolute limit")
	}
	if err := s.TouchSession(ctx, sess.SessionID, end); err != nil || live(t, s, 11, end) {
		t.Fatalf("a touch revived an expired session: %v", err)
	}
	if n, err := s.PruneSessions(ctx, end+2*24*3600, 5); err != nil || n != 5 {
		t.Fatalf("first prune = %d, %v", n, err)
	}
	if n, err := s.PruneSessions(ctx, end+2*24*3600, 0); err != nil || n != 6 {
		t.Fatalf("second prune = %d, %v", n, err)
	}
}

func TestAB25_LockoutSurvivesRestartAndEnds(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "lock.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	u := addUser(t, s, testUser)
	want := []int64{0, 0, 0, 2, 4, 8, 16, 30, 30, 900}
	for i, delay := range want {
		got, err := s.RecordLoginFailure(ctx, u, t0)
		if err != nil {
			t.Fatal(err)
		}
		if blocked := max(0, got.BlockedUntil()-t0); blocked != delay {
			t.Fatalf("failure %d blocks for %d s, want %d", i+1, blocked, delay)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = sqlite.Open(ctx, sqlite.Config{Path: path}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rec, err := s.GetLoginRecord(ctx, testUser)
	if err != nil || rec.Throttle.BlockedUntil() != t0+900 {
		t.Fatalf("lock after restart = %+v, %v", rec, err)
	}
	if got, err := s.RecordLoginFailure(ctx, u, t0+900); err != nil || got.FailedAttempts != 1 || got.BlockedUntil() != 0 {
		t.Fatalf("one attempt after the lock extended it: %+v, %v", got, err)
	}
	if err := s.ClearLoginThrottle(ctx, store.UserActionParams{UserID: u, NowUnix: t0, Audit: auditOf(store.AuditActionUserUnlock)}); err != nil {
		t.Fatal(err)
	}
	if rec, err = s.GetLoginRecord(ctx, testUser); err != nil || rec.Throttle != (store.LoginThrottle{}) {
		t.Fatalf("unlock left %+v, %v", rec.Throttle, err)
	}
}

func TestAccounts_TOTPSecretIsReplacedOnlyWhilePending(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	u := addUser(t, s, testUser)
	start := func(tag byte) error {
		return s.StartTOTP(ctx, store.StartTOTPParams{UserID: u, Sealed: store.SealedSecret{KeyVersion: 1, Nonce: [24]byte{tag}, Ciphertext: make([]byte, 36)}, NowUnix: t0, Audit: auditOf(store.AuditActionTOTPEnrollStart)})
	}
	confirm := func(tag byte, sess *store.NewSession) (*store.Session, error) {
		return s.ConfirmTOTP(ctx, store.ConfirmTOTPParams{UserID: u, Nonce: [24]byte{tag}, Step: 5, RecoveryCodes: codes(t, tag), Session: sess, NowUnix: t0, Audit: auditOf(store.AuditActionTOTPEnroll)})
	}
	if err := errors.Join(start(1), start(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := confirm(1, nil); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("a code for the replaced secret was accepted: %v", err)
	}
	sess := sessionParams(t, u, 1, store.SecondFactor{}, t0).Session
	if got, err := confirm(2, &sess); err != nil || got.AuthLevel != store.AuthLevelTOTP || !live(t, s, 1, t0+1) {
		t.Fatalf("confirm = %+v, %v", got, err)
	}
	if err := start(3); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("an enabled secret was replaced: %v", err)
	}
	nonce := [24]byte{2}
	rotate := func(step int64) error {
		return s.RotateRecoveryCodes(ctx, store.RotateRecoveryCodesParams{UserID: u, Factor: store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: step}, RecoveryCodes: codes(t, 9), NowUnix: t0, Audit: auditOf(store.AuditActionRecoveryCodesRotate)})
	}
	if err := rotate(5); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("a used code rotated the recovery codes: %v", err)
	}
	if err := rotate(6); err != nil {
		t.Fatal(err)
	}
	change := store.SetPasswordParams{UserID: u, PasswordHash: hashTwo, ExpectedHash: hashOne, NowUnix: t0, Audit: auditOf(store.AuditActionUserPasswordChange)}
	if err := s.SetPassword(ctx, change); !errors.Is(err, store.ErrFactorRejected) {
		t.Fatalf("a password change passed without the second factor: %v", err)
	}
	change.Factor = store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: nonce, Step: 7}
	if err := s.SetPassword(ctx, change); err != nil {
		t.Fatal(err)
	}
}

func TestAccounts_ListsAndScopes(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netA := addNetwork(t, s, "net-a", "100.64.0.0/24", "fd00:a::/64")
	netB := addNetwork(t, s, "net-b", "100.64.1.0/24", "fd00:b::/64")
	addUser(t, s, "root-owner", owner)
	inA := addUser(t, s, "user-a", store.RoleGrant{Role: store.RoleMember, NetworkID: &netA}, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA})
	addUser(t, s, "user-b", store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netB})
	page, err := s.ListUsers(ctx, &netA, store.PageRequest{})
	if err != nil || len(page.Items) != 1 || page.Items[0].User.UserID != inA || len(page.Items[0].Roles) != 2 {
		t.Fatalf("users of net-a = %+v, %v", page, err)
	}
	seen, cursor := map[store.ID]bool{}, ""
	for range 3 {
		p, err := s.ListUsers(ctx, nil, store.PageRequest{Limit: 1, Cursor: cursor})
		if err != nil || len(p.Items) != 1 {
			t.Fatalf("page = %+v, %v", p, err)
		}
		seen[p.Items[0].User.UserID], cursor = true, p.NextCursor
	}
	if len(seen) != 3 || cursor != "" {
		t.Fatalf("paging saw %d users, cursor %q", len(seen), cursor)
	}
	if b, err := s.ListRoleBindings(ctx, &netA, store.PageRequest{}); err != nil || len(b.Items) != 2 {
		t.Fatalf("bindings of net-a = %+v, %v", b, err)
	}
	if b, err := s.ListRoleBindings(ctx, nil, store.PageRequest{}); err != nil || len(b.Items) != 4 {
		t.Fatalf("all bindings = %+v, %v", b, err)
	}
	for _, g := range []store.RoleGrant{{Role: store.RoleOwner, NetworkID: &netA}, {Role: store.RoleMember}, {Role: "root"}} {
		if _, err := s.GrantRole(ctx, store.GrantRoleParams{BindingID: mustID(t), UserID: inA, Grant: g, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)}); !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("grant %+v: err = %v", g, err)
		}
	}
	if _, err := s.GrantRole(ctx, store.GrantRoleParams{BindingID: mustID(t), UserID: inA, Grant: store.RoleGrant{Role: store.RoleMember, NetworkID: &netA}, CreatedBy: "test", NowUnix: t0, Audit: auditOf(store.AuditActionRoleGrant)}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second equal binding: %v", err)
	}
}

func TestAccounts_DeletedNameIsNotReused(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	u := addUser(t, s, testUser)
	p, err := s.UpdateUser(ctx, store.UpdateUserParams{UserID: u, DisplayName: "Alice", NowUnix: t0, Audit: auditOf(store.AuditActionUserUpdate)})
	if err != nil || p.User.UpdatedAt <= t0 {
		t.Fatalf("update = %+v, %v", p, err)
	}
	old := t0
	if _, err := s.UpdateUser(ctx, store.UpdateUserParams{UserID: u, DisplayName: "Other", ExpectedUpdatedAt: &old, NowUnix: t0, Audit: auditOf(store.AuditActionUserUpdate)}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a stale edit was accepted: %v", err)
	}
	if _, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: store.UserStateDeleted, NowUnix: t0, Audit: auditOf(store.AuditActionUserDelete)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetLoginRecord(ctx, testUser); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a deleted account can still be read: %v", err)
	}
	if _, err := s.CreateUser(ctx, store.CreateUserParams{UserID: mustID(t), Username: testUser, PasswordHash: hashOne, NowUnix: t0, Audit: auditOf(store.AuditActionUserCreate)}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("the name of a deleted account was reused: %v", err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM users WHERE password_hash <> '' OR display_name <> ''`); n != 0 {
		t.Fatal("a deleted account keeps personal data")
	}
	for _, name := range []string{"ab", "Alice", "a b c", "", "né-e"} {
		if err := store.ValidateUsername(name); err == nil {
			t.Fatalf("user name %q was accepted", name)
		}
	}
}
