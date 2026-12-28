package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const insertAuditSQL = `INSERT INTO audit_events
	(event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at)
	VALUES (?, ?, ?, ?, 'node', ?, 'success', '{}', ?)`

// putAudit writes one event with a chosen time straight into the table.
func putAudit(t *testing.T, s *sqlite.Store, network *store.ID, actor, action string, target store.ID, at int64) store.ID {
	t.Helper()
	id := mustID(t)
	var net any
	if network != nil {
		net = network[:]
	}
	if _, err := s.RawDBForTesting().ExecContext(t.Context(), insertAuditSQL, id[:], net, actor, action, target[:], at); err != nil {
		t.Fatal(err)
	}
	return id
}

// walkAudit reads all pages and checks that no event comes twice.
func walkAudit(t *testing.T, s store.Repository, q store.AuditQuery) []store.AuditEvent {
	t.Helper()
	var out []store.AuditEvent
	seen := map[store.ID]bool{}
	for {
		page, err := s.QueryAuditEvents(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range page.Items {
			if seen[e.EventID] {
				t.Fatalf("event %s came twice", e.EventID)
			}
			seen[e.EventID] = true
		}
		out = append(out, page.Items...)
		if page.NextCursor == "" {
			return out
		}
		q.Page.Cursor = page.NextCursor
	}
}

func eventIDs(events []store.AuditEvent) []store.ID {
	out := make([]store.ID, 0, len(events))
	for _, e := range events {
		out = append(out, e.EventID)
	}
	return out
}

func TestAB15_AuditQueryScope(t *testing.T) {
	ctx, s := t.Context(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	gone := addNetwork(t, s, "gone", "100.66.0.0/16", "fd00:c::/48")
	missing := mustID(t)
	boss := signIn(t, s, "boss", 1, owner)
	admin := signIn(t, s, "admin", 2, store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &netA})
	auditor := signIn(t, s, "auditor", 3, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA})
	member := signIn(t, s, "member", 4, store.RoleGrant{Role: store.RoleMember, NetworkID: &netA})
	nobody := signIn(t, s, "nobody", 5)
	mixed := signIn(t, s, "mixed", 6, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netA},
		store.RoleGrant{Role: store.RoleMember, NetworkID: &netB})
	if err := s.DeleteNetwork(ctx, store.DeleteNetworkParams{NetworkID: gone, Audit: testAudit(store.AuditActionNetworkDelete, "network", &gone, t0)}); err != nil {
		t.Fatal(err)
	}

	view := func(p person) store.Repository {
		return p.as(s, store.PermAuditRead, store.Access{AnyNetwork: true})
	}
	for _, tc := range []struct {
		name string
		who  person
		q    store.AuditQuery
		want error
	}{
		{"owner, live", boss, store.AuditQuery{NetworkID: &netB}, nil},
		{"owner, deleted", boss, store.AuditQuery{NetworkID: &gone}, nil},
		{"owner, global", boss, store.AuditQuery{Global: true}, nil},
		{"admin, own", admin, store.AuditQuery{NetworkID: &netA}, nil},
		{"admin, foreign", admin, store.AuditQuery{NetworkID: &netB}, store.ErrNotFound},
		{"admin, deleted", admin, store.AuditQuery{NetworkID: &gone}, store.ErrNotFound},
		{"admin, missing", admin, store.AuditQuery{NetworkID: &missing}, store.ErrNotFound},
		{"admin, global", admin, store.AuditQuery{Global: true}, store.ErrForbidden},
		{"auditor, own", auditor, store.AuditQuery{NetworkID: &netA}, nil},
		{"auditor, global", auditor, store.AuditQuery{Global: true}, store.ErrForbidden},
		{"auditor of A who is a member of B", mixed, store.AuditQuery{NetworkID: &netB}, store.ErrNotFound},
		{"member", member, store.AuditQuery{NetworkID: &netA}, store.ErrForbidden},
		{"member, everything", member, store.AuditQuery{}, store.ErrForbidden},
		{"no role", nobody, store.AuditQuery{}, store.ErrForbidden},
		{"both scopes", boss, store.AuditQuery{NetworkID: &netA, Global: true}, store.ErrInvalidInput},
	} {
		page, err := view(tc.who).QueryAuditEvents(ctx, tc.q)
		wantErr(t, tc.name, err, tc.want)
		if tc.want == nil && err == nil && len(page.Items) == 0 {
			t.Errorf("%s: no events", tc.name)
		}
	}

	all := walkAudit(t, s, store.AuditQuery{})
	if got := walkAudit(t, view(boss), store.AuditQuery{}); !reflect.DeepEqual(got, all) {
		t.Errorf("an owner sees %d of %d events", len(got), len(all))
	}
	onlyA := walkAudit(t, s, store.AuditQuery{NetworkID: &netA})
	for name, p := range map[string]person{"admin": admin, "auditor": auditor, "mixed": mixed} {
		if got := walkAudit(t, view(p), store.AuditQuery{Page: store.PageRequest{Limit: 2}}); !reflect.DeepEqual(got, onlyA) {
			t.Errorf("%s sees %d events, want the %d of A", name, len(got), len(onlyA))
		}
		// A filter for something outside the scope looks like nothing.
		target := store.AuditQuery{TargetID: &nobody.id}
		if got := walkAudit(t, view(p), target); len(got) != 0 || len(walkAudit(t, s, target)) == 0 {
			t.Errorf("%s sees events of an account without a role in A", name)
		}
	}

	// A role that is lost between two pages ends the listing.
	q := store.AuditQuery{Page: store.PageRequest{Limit: 1}}
	page, err := view(auditor).QueryAuditEvents(ctx, q)
	if err != nil || page.NextCursor == "" {
		t.Fatalf("first page: %v", err)
	}
	if _, err := s.RawDBForTesting().ExecContext(ctx, `DELETE FROM role_bindings WHERE user_id = ?`, auditor.id[:]); err != nil {
		t.Fatal(err)
	}
	q.Page.Cursor = page.NextCursor
	_, err = view(auditor).QueryAuditEvents(ctx, q)
	wantErr(t, "second page without the role", err, store.ErrForbidden)
}

func TestSQLite_AuditQueryFiltersAndOrder(t *testing.T) {
	s := newAccountStore(t)
	net, one, two := mustID(t), mustID(t), mustID(t)
	// Several events in one second, so that only the event ID orders them.
	for i := range 12 {
		target, actor, action, scope := one, "user:a", store.AuditActionNodeDisable, &net
		if i%2 == 1 {
			target, actor = two, "user:b"
		}
		if i%3 == 0 {
			action = store.AuditActionNodeEnable
		}
		if i >= 10 {
			scope = nil
		}
		putAudit(t, s, scope, actor, action, target, t0+int64(i/4))
	}
	at := func(n int64) *int64 { n += t0; return &n }
	for name, tc := range map[string]struct {
		q    store.AuditQuery
		want int
	}{
		"all":              {store.AuditQuery{}, 12},
		"network":          {store.AuditQuery{NetworkID: &net}, 10},
		"global":           {store.AuditQuery{Global: true}, 2},
		"actor":            {store.AuditQuery{Actor: "user:a"}, 6},
		"actor is exact":   {store.AuditQuery{Actor: "user:%"}, 0},
		"action":           {store.AuditQuery{Action: store.AuditActionNodeEnable}, 4},
		"target":           {store.AuditQuery{TargetType: "node", TargetID: &two}, 6},
		"other type":       {store.AuditQuery{TargetType: "user", TargetID: &two}, 0},
		"from":             {store.AuditQuery{From: at(1)}, 8},
		"to is exclusive":  {store.AuditQuery{To: at(1)}, 4},
		"one second":       {store.AuditQuery{From: at(1), To: at(2)}, 4},
		"several together": {store.AuditQuery{NetworkID: &net, Actor: "user:a", Action: store.AuditActionNodeEnable, From: at(1)}, 1},
	} {
		newest := walkAudit(t, s, tc.q)
		if len(newest) != tc.want {
			t.Errorf("%s: %d events, want %d", name, len(newest), tc.want)
		}
		tc.q.Page.Limit = 3
		if got := walkAudit(t, s, tc.q); !reflect.DeepEqual(got, newest) {
			t.Errorf("%s: pages of 3 give another list", name)
		}
		if !slices.IsSortedFunc(newest, func(a, b store.AuditEvent) int { return int(b.OccurredAt - a.OccurredAt) }) {
			t.Errorf("%s: not the newest first", name)
		}
		tc.q.OldestFirst = true
		oldest := walkAudit(t, s, tc.q)
		slices.Reverse(oldest)
		if !slices.Equal(eventIDs(oldest), eventIDs(newest)) {
			t.Errorf("%s: the other order is not the reverse", name)
		}
	}
}

func TestSQLite_AuditPrune(t *testing.T) {
	ctx, s := t.Context(), newAccountStore(t)
	const cutoff = t0
	for i := range 5 {
		putAudit(t, s, nil, "test", store.AuditActionNodeDisable, mustID(t), cutoff-1-int64(i))
	}
	kept := putAudit(t, s, nil, "test", store.AuditActionNodeDisable, mustID(t), cutoff)
	prune := func(limit int) int64 {
		t.Helper()
		n, err := s.PruneAuditEvents(ctx, store.PruneAuditParams{CutoffUnix: cutoff, Limit: limit, Audit: store.AuditInput{
			Actor: store.AuditActorRetention, Action: store.AuditActionAuditPrune, TargetType: "audit_events", Outcome: "success", OccurredAt: t0 + 1,
		}})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := prune(3); n != 3 {
		t.Fatalf("pruned %d, want 3", n)
	}
	if n := prune(3); n != 2 {
		t.Fatalf("pruned %d, want 2", n)
	}
	if n := prune(3); n != 0 {
		t.Fatalf("pruned %d, want 0", n)
	}
	events := walkAudit(t, s, store.AuditQuery{OldestFirst: true})
	// The run without old events wrote nothing.
	if len(events) != 3 || events[0].EventID != kept {
		t.Fatalf("%d events are left, want the kept one and two of the pruning", len(events))
	}
	counts := []float64{}
	for _, e := range events[1:] {
		m := store.AuditMetadata(e.Action, e.MetadataJSON)
		if e.Actor != store.AuditActorRetention || m["cutoffAt"] != time.Unix(cutoff, 0).UTC().Format(time.RFC3339) {
			t.Errorf("prune event %+v", e)
		}
		counts = append(counts, m["deletedCount"].(float64))
	}
	slices.Sort(counts)
	if !slices.Equal(counts, []float64{2, 3}) {
		t.Errorf("deletedCount = %v", counts)
	}
}

func TestSQLite_DeletedUserRolesAreAudited(t *testing.T) {
	ctx, s := t.Context(), newAccountStore(t)
	netA := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
	netB := addNetwork(t, s, "b", "100.65.0.0/16", "fd00:b::/48")
	user := addUser(t, s, "alice", store.RoleGrant{Role: store.RoleMember, NetworkID: &netA}, store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netB})
	if _, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: user, State: store.UserStateDeleted, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserDelete)}); err != nil {
		t.Fatal(err)
	}
	for net, role := range map[store.ID]string{netA: "member", netB: "network-auditor"} {
		revoked := walkAudit(t, s, store.AuditQuery{NetworkID: &net, Action: store.AuditActionRoleRevoke})
		granted := walkAudit(t, s, store.AuditQuery{NetworkID: &net, Action: store.AuditActionRoleGrant})
		if len(revoked) != 1 || len(granted) != 1 {
			t.Fatalf("%s: %d revoked and %d granted", role, len(revoked), len(granted))
		}
		r := revoked[0]
		m := store.AuditMetadata(r.Action, r.MetadataJSON)
		if r.TargetType != "role_binding" || !slices.Equal(r.TargetID, granted[0].TargetID) ||
			m["userId"] != user.String() || m["role"] != role || m["reason"] != "userDeleted" {
			t.Errorf("%s: event %+v", role, r)
		}
	}
}

// TestSQLite_AccountAuditFaults injects a failure at the audit event and at the
// commit of every account mutation. Neither may leave anything behind (AC-18).
func TestSQLite_AccountAuditFaults(t *testing.T) {
	ctx := t.Context()
	created, session := mustID(t), mustID(t)
	proof := func(tag byte) store.SecondFactor {
		return store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: [24]byte{tag}, Step: 101}
	}
	action := func(u store.ID, a string) store.UserActionParams {
		return store.UserActionParams{UserID: u, NowUnix: t0 + 1, Audit: auditOf(a)}
	}
	newCodes := codes(t, 9)
	for name, mutate := range map[string]func(s *sqlite.Store, user, binding, live store.ID) error{
		"CreateUser": func(s *sqlite.Store, _, _, _ store.ID) error {
			_, err := s.CreateUser(ctx, store.CreateUserParams{UserID: created, Username: "new", PasswordHash: hashOne,
				Grants: []store.RoleGrant{owner}, NowUnix: t0, Audit: auditOf(store.AuditActionUserCreate)})
			return err
		},
		"UpdateUser": func(s *sqlite.Store, u, _, _ store.ID) error {
			_, err := s.UpdateUser(ctx, store.UpdateUserParams{UserID: u, DisplayName: "x", NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserUpdate)})
			return err
		},
		"DisableUser": func(s *sqlite.Store, u, _, _ store.ID) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: store.UserStateDisabled, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserDisable)})
			return err
		},
		"DeleteUser": func(s *sqlite.Store, u, _, _ store.ID) error {
			_, err := s.SetUserState(ctx, store.SetUserStateParams{UserID: u, State: store.UserStateDeleted, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserDelete)})
			return err
		},
		"SetPassword": func(s *sqlite.Store, u, _, _ store.ID) error {
			return s.SetPassword(ctx, store.SetPasswordParams{UserID: u, PasswordHash: hashTwo, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionUserPasswordReset)})
		},
		"ClearLoginThrottle": func(s *sqlite.Store, u, _, _ store.ID) error {
			return s.ClearLoginThrottle(ctx, action(u, store.AuditActionUserUnlock))
		},
		"RotateRecoveryCodes": func(s *sqlite.Store, u, _, _ store.ID) error {
			return s.RotateRecoveryCodes(ctx, store.RotateRecoveryCodesParams{UserID: u, Factor: proof(1), RecoveryCodes: newCodes, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionRecoveryCodesRotate)})
		},
		"ResetTOTP": func(s *sqlite.Store, u, _, _ store.ID) error {
			return s.ResetTOTP(ctx, action(u, store.AuditActionTOTPReset))
		},
		"StartTOTP": func(s *sqlite.Store, _, _, _ store.ID) error {
			p, err := s.GetPrincipalByUsername(ctx, "plain")
			if err != nil {
				return err
			}
			return s.StartTOTP(ctx, store.StartTOTPParams{UserID: p.User.UserID, Sealed: store.SealedSecret{KeyVersion: 1, Nonce: [24]byte{8}, Ciphertext: make([]byte, 36)},
				NowUnix: t0 + 1, Audit: auditOf(store.AuditActionTOTPEnrollStart)})
		},
		"ConfirmTOTP": func(s *sqlite.Store, _, _, _ store.ID) error {
			p, err := s.GetPrincipalByUsername(ctx, "started")
			if err != nil {
				return err
			}
			_, err = s.ConfirmTOTP(ctx, store.ConfirmTOTPParams{UserID: p.User.UserID, Nonce: [24]byte{7}, Step: 100, RecoveryCodes: newCodes,
				NowUnix: t0 + 1, Audit: auditOf(store.AuditActionTOTPEnroll)})
			return err
		},
		"GrantRole": func(s *sqlite.Store, u, _, _ store.ID) error {
			_, err := s.GrantRole(ctx, store.GrantRoleParams{BindingID: created, UserID: u, Grant: owner, CreatedBy: "test", NowUnix: t0 + 1, Audit: auditOf(store.AuditActionRoleGrant)})
			return err
		},
		"RevokeRole": func(s *sqlite.Store, _, b, _ store.ID) error {
			return s.RevokeRole(ctx, store.RevokeRoleParams{BindingID: b, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionRoleRevoke)})
		},
		"CreateSession": func(s *sqlite.Store, u, _, _ store.ID) error {
			p := sessionParams(t, u, 9, proof(1), t0+1)
			p.Session.SessionID = session
			_, err := s.CreateSession(ctx, p)
			return err
		},
		"RevokeSession": func(s *sqlite.Store, _, _, live store.ID) error {
			return s.RevokeSession(ctx, store.RevokeSessionParams{SessionID: live, Reason: store.SessionRevokeLogout, NowUnix: t0 + 1, Audit: auditOf(store.AuditActionSessionLogout)})
		},
		"RevokeUserSessions": func(s *sqlite.Store, u, _, _ store.ID) error {
			_, err := s.RevokeUserSessions(ctx, action(u, store.AuditActionSessionRevoke))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := sqlite.Config{Path: filepath.Join(t.TempDir(), "accounts.db")}
			s, err := sqlite.Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			net := addNetwork(t, s, "a", "100.64.0.0/16", "fd00:a::/48")
			addUser(t, s, "boss", owner)
			addUser(t, s, "plain")
			started := addUser(t, s, "started")
			if err := s.StartTOTP(ctx, store.StartTOTPParams{UserID: started, Sealed: store.SealedSecret{KeyVersion: 1, Nonce: [24]byte{7}, Ciphertext: make([]byte, 36)},
				NowUnix: t0, Audit: auditOf(store.AuditActionTOTPEnrollStart)}); err != nil {
				t.Fatal(err)
			}
			user := addUser(t, s, "alice", store.RoleGrant{Role: store.RoleNetworkAdmin, NetworkID: &net})
			enableTOTP(t, s, user, 1, 99)
			open := sessionParams(t, user, 1, store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: [24]byte{1}, Step: 100}, t0)
			if _, err := s.CreateSession(ctx, open); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RecordLoginFailure(ctx, user, t0); err != nil {
				t.Fatal(err)
			}
			bindings, err := s.ListRoleBindings(ctx, &net, store.PageRequest{})
			if err != nil || len(bindings.Items) != 1 {
				t.Fatalf("bindings: %v", err)
			}
			before := allRows(t, s)
			for _, step := range []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit} {
				s.SetFaultHookForTesting(step)
				if err := mutate(s, user, bindings.Items[0].BindingID, open.Session.SessionID); !errors.Is(err, store.ErrStorage) {
					t.Fatalf("%s: error %v, want the injected one", step, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if s, err = sqlite.Open(ctx, cfg); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(allRows(t, s), before) {
					t.Fatalf("%s: rows changed", step)
				}
			}
			if err := mutate(s, user, bindings.Items[0].BindingID, open.Session.SessionID); err != nil {
				t.Fatalf("without a failure: %v", err)
			}
			if reflect.DeepEqual(allRows(t, s)["audit_events"], before["audit_events"]) {
				t.Error("no audit event")
			}
		})
	}
}

// allRows reads every table, so a new one cannot be forgotten.
func allRows(t *testing.T, s *sqlite.Store) map[string][]string {
	t.Helper()
	ctx := context.Background()
	names := queryStrings(t, s, `SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	out := map[string][]string{}
	for _, name := range names {
		rows, err := s.RawDBForTesting().QueryContext(ctx, `SELECT * FROM "`+name+`" ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values, to := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				to[i] = &values[i]
			}
			if err := rows.Scan(to...); err != nil {
				t.Fatal(err)
			}
			line, err := json.Marshal(values)
			if err != nil {
				t.Fatal(err)
			}
			out[name] = append(out[name], string(line))
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		_ = rows.Close()
	}
	return out
}

func queryStrings(t testing.TB, s *sqlite.Store, query string, args ...any) []string {
	t.Helper()
	rows, err := s.RawDBForTesting().QueryContext(context.Background(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// BenchmarkQueryAuditEvents reads one page out of 100,000 events in ten networks.
// "none" filters match nothing, so they read every row of their scope.
func BenchmarkQueryAuditEvents(b *testing.B) {
	ctx := b.Context()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(b.TempDir(), "audit.db")})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.RawDBForTesting().ExecContext(ctx, `
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
		INSERT INTO audit_events SELECT randomblob(16), CAST(printf('%016d', i % 10) AS BLOB), 'user:' || (i % 50), 'node.disable', 'node',
			CAST(printf('%016d', i % 500) AS BLOB), 'success', '{"toState":"disabled"}', ? + i FROM n`, t0); err != nil {
		b.Fatal(err)
	}
	net, target, none := store.ID([]byte("0000000000000003")), store.ID([]byte("0000000000000013")), store.ID{1}
	for name, q := range map[string]store.AuditQuery{
		"all": {}, "network": {NetworkID: &net}, "target": {TargetID: &target},
		"no actor": {Actor: "nobody"}, "no target": {TargetID: &none}, "no actor in network": {NetworkID: &net, Actor: "nobody"},
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if _, err := s.QueryAuditEvents(ctx, q); err != nil {
					b.Fatal(fmt.Errorf("%s: %w", name, err))
				}
			}
		})
	}
}

// A pruning run that breaks off in its second batch keeps the first batch and
// the event about it. The next run deletes the rest (ADR-141, ADR-211).
func TestSQLite_AuditPruneKeepsFinishedBatches(t *testing.T) {
	ctx, s := t.Context(), newAccountStore(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.RawDBForTesting().ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500)
		INSERT INTO audit_events SELECT randomblob(16), NULL, 'test', 'node.disable', 'node', NULL, 'success', '{}', ? FROM n`, t0-1)
	exec(`CREATE TRIGGER second_batch BEFORE INSERT ON audit_events
		WHEN NEW.action = 'audit.prune' AND EXISTS (SELECT 1 FROM audit_events WHERE action = 'audit.prune')
		BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`)
	prune := func() (int64, error) {
		return s.PruneAuditEvents(ctx, store.PruneAuditParams{CutoffUnix: t0, Limit: 2500, Audit: store.AuditInput{
			Actor: store.AuditActorRetention, Action: store.AuditActionAuditPrune, TargetType: "audit_events", Outcome: "success", OccurredAt: t0 + 1,
		}})
	}
	check := func(old int, counts ...float64) {
		t.Helper()
		if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE action = 'node.disable'`); int(n) != old {
			t.Fatalf("%d old events are left, want %d", n, old)
		}
		got := []float64{}
		for _, e := range walkAudit(t, s, store.AuditQuery{Action: store.AuditActionAuditPrune}) {
			got = append(got, store.AuditMetadata(e.Action, e.MetadataJSON)["deletedCount"].(float64))
		}
		slices.Sort(got)
		if !slices.Equal(got, counts) {
			t.Fatalf("deletedCount = %v, want %v", got, counts)
		}
	}
	if n, err := prune(); err == nil || n != 1000 {
		t.Fatalf("broken run = %d, %v", n, err)
	}
	check(500, 1000)
	exec(`DROP TRIGGER second_batch`)
	if n, err := prune(); err != nil || n != 500 {
		t.Fatalf("next run = %d, %v", n, err)
	}
	check(0, 500, 1000)
}
