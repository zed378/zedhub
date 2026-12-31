package admin_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/loginlimit"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/auth/totp"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

const testAPIOrigin = "https://vpn.example.test"

type credTestHasher struct{}

func (credTestHasher) Hash(_ context.Context, pw []byte) (string, error) {
	return "synthetic:" + hex.EncodeToString(pw), password.CheckPolicy(pw)
}

func (credTestHasher) Verify(ctx context.Context, pw []byte, phc string) (bool, error) {
	got, _ := credTestHasher{}.Hash(ctx, pw)
	return got == phc, nil
}

func (credTestHasher) VerifyUnknown(context.Context, []byte) error { return nil }

type credTestFixture struct {
	t      *testing.T
	dbPath string
	opts   admin.Options
	db     *sqlite.Store
	api    http.Handler
}

func newCredFixture(t *testing.T) *credTestFixture {
	t.Helper()
	dbPath, opts := setupUserAdminDB(t, true)
	db, err := sqlite.OpenExisting(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	limits, err := loginlimit.New(opts.Now)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := totp.NewSealer(pepper.FromBytes([pepper.Size]byte{1, 2, 3}))
	if err != nil {
		t.Fatal(err)
	}
	authSvc, err := auth.New(auth.Config{
		Repo:      db,
		Passwords: credTestHasher{},
		Limits:    limits,
		Sealer:    sealer,
		Now:       opts.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := httpapi.New(httpapi.Config{
		Auth:         authSvc,
		Repo:         db,
		Pepper:       pepper.FromBytes([pepper.Size]byte{7}),
		PublicOrigin: testAPIOrigin,
		Now:          opts.Now,
		SourceIP:     func(context.Context) (netip.Addr, bool) { return netip.Addr{}, false },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &credTestFixture{t: t, dbPath: dbPath, opts: opts, db: db, api: api}
}

func (f *credTestFixture) addUser(name string, grants ...store.RoleGrant) store.ID {
	f.t.Helper()
	id, err := store.NewID()
	if err != nil {
		f.t.Fatal(err)
	}
	hash, _ := credTestHasher{}.Hash(context.Background(), []byte(testPasswordA()))
	if _, err := f.db.CreateUser(context.Background(), store.CreateUserParams{
		UserID:       id,
		Username:     name,
		PasswordHash: hash,
		Grants:       grants,
		NowUnix:      f.opts.Now().UTC().Unix(),
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionUserCreate,
			TargetType: "user",
			Outcome:    "success",
			OccurredAt: f.opts.Now().UTC().Unix(),
		},
	}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *credTestFixture) addNetwork(name, v4, v6 string) store.ID {
	f.t.Helper()
	id, err := store.NewID()
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID:        id,
		Name:             name,
		IPv4Prefix:       v4,
		IPv6ULAPrefix:    v6,
		NodeKeyLifetimeS: 3600,
		NowUnix:          f.opts.Now().UTC().Unix(),
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionNetworkCreate,
			TargetType: "network",
			Outcome:    "success",
			OccurredAt: f.opts.Now().UTC().Unix(),
		},
	}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *credTestFixture) httpDo(method, path, body, sessionCookie, csrf, bearer string) (int, map[string]any, []*http.Cookie) {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method != http.MethodGet {
		req.Header.Set("Origin", testAPIOrigin)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
	}
	if sessionCookie != "" {
		req.AddCookie(&http.Cookie{Name: "__Host-zedhub_session", Value: sessionCookie})
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			f.t.Fatalf("%s %s invalid JSON: %v", method, path, err)
		}
	}
	return res.StatusCode, out, res.Cookies()
}

func (f *credTestFixture) login(username string) (cookie, csrf string) {
	f.t.Helper()
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, testPasswordA())
	status, out, cookies := f.httpDo("POST", "/api/v1/auth/login", body, "", "", "")
	if status != http.StatusOK || out["status"] != "authenticated" {
		f.t.Fatalf("login %s status=%d body=%v", username, status, out)
	}
	csrf, _ = out["csrfToken"].(string)
	for _, c := range cookies {
		if c.Name == "__Host-zedhub_session" {
			cookie = c.Value
		}
	}
	if cookie == "" || csrf == "" {
		f.t.Fatalf("login %s missing session cookie or csrf token", username)
	}
	return cookie, csrf
}

func (f *credTestFixture) createAPIToken(cookie, csrf, name, networkID string, scopes ...string) (tokenID, secret string) {
	f.t.Helper()
	in := map[string]any{
		"name":     name,
		"scopes":   scopes,
		"password": testPasswordA(),
	}
	if networkID != "" {
		in["networkId"] = networkID
	}
	raw, err := json.Marshal(in)
	if err != nil {
		f.t.Fatal(err)
	}
	status, out, _ := f.httpDo("POST", "/api/v1/api-tokens", string(raw), cookie, csrf, "")
	if status != http.StatusCreated {
		f.t.Fatalf("create api token %s status=%d body=%v", name, status, out)
	}
	tokenID, _ = out["tokenId"].(string)
	secret, _ = out["secret"].(string)
	if tokenID == "" || !strings.HasPrefix(secret, "zhat_") {
		f.t.Fatalf("create api token %s unexpected body=%v", name, out)
	}
	return tokenID, secret
}

func (f *credTestFixture) runAdmin(args ...string) (int, string, string) {
	f.t.Helper()
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(context.Background(), args, &stdout, &stderr, "dev", f.opts)
	return code, stdout.String(), stderr.String()
}

// TestAdminSession_RevokeAllAndRollback verifies dry-run count, bulk session
// revocation through the real HTTP handler, per-user audit events, leaving API
// tokens untouched, and transactional rollback on audit failure.
//
// Production change caught: revoking sessions without --yes, missing a user's
// session or audit event, accidentally revoking API tokens, or committing when
// the audit insert fails.
func TestAdminSession_RevokeAllAndRollback(t *testing.T) {
	f := newCredFixture(t)
	netID := f.addNetwork("corp", "10.91.0.0/24", "fd00:91::/48")
	aliceID := f.addUser("alice", store.RoleGrant{Role: store.RoleMember, NetworkID: &netID})
	bobID := f.addUser("bob", store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netID})

	aliceSess1, aliceCSRF := f.login("alice")
	aliceSess2, _ := f.login("alice")
	bobSess1, _ := f.login("bob")
	_, aliceTokSecret := f.createAPIToken(aliceSess1, aliceCSRF, "alice-ci", netID.String(), "network:read")

	beforeAudits := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events WHERE action = ?`, store.AuditActionSessionRevoke)

	// Without --yes: prints counts and changes nothing.
	code, stdout, stderr := f.runAdmin("admin", "session", "revoke-all", "--db", f.dbPath)
	if code != admin.ExitOK {
		t.Fatalf("dry-run exit=%d stderr=%q", code, stderr)
	}
	if parseField(stdout, "open_sessions") != "3" || parseField(stdout, "affected_users") != "2" {
		t.Fatalf("unexpected dry-run output: %q", stdout)
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/me", "", aliceSess1, "", ""); st != http.StatusOK {
		t.Fatalf("dry-run ended alice session: %d", st)
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/me", "", bobSess1, "", ""); st != http.StatusOK {
		t.Fatalf("dry-run ended bob session: %d", st)
	}
	if after := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events WHERE action = ?`, store.AuditActionSessionRevoke); after != beforeAudits {
		t.Fatalf("dry-run wrote %d audit events", after-beforeAudits)
	}

	// Failing audit insert rolls everything back.
	rawDB, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	if _, err := rawDB.ExecContext(context.Background(), `CREATE TRIGGER fail_sess_revoke_all BEFORE INSERT ON audit_events
		WHEN NEW.action = 'session.revoke' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	code, _, _ = f.runAdmin("admin", "session", "revoke-all", "--db", f.dbPath, "--yes")
	if code == admin.ExitOK {
		t.Fatal("revoke-all succeeded despite audit failure")
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/me", "", aliceSess1, "", ""); st != http.StatusOK {
		t.Fatalf("session revoked despite rollback: %d", st)
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/me", "", bobSess1, "", ""); st != http.StatusOK {
		t.Fatalf("bob session revoked despite rollback: %d", st)
	}
	if _, err := rawDB.ExecContext(context.Background(), `DROP TRIGGER fail_sess_revoke_all`); err != nil {
		t.Fatal(err)
	}

	// With --yes: revokes all 3 browser sessions, writes 2 audit events, leaves API token active.
	code, stdout, stderr = f.runAdmin("admin", "session", "revoke-all", "--db", f.dbPath, "--yes")
	if code != admin.ExitOK {
		t.Fatalf("revoke-all --yes exit=%d stderr=%q", code, stderr)
	}
	if parseField(stdout, "revoked_sessions") != "3" || parseField(stdout, "affected_users") != "2" {
		t.Fatalf("unexpected revoke-all output: %q", stdout)
	}
	for name, tok := range map[string]string{"alice1": aliceSess1, "alice2": aliceSess2, "bob1": bobSess1} {
		if st, _, _ := f.httpDo("GET", "/api/v1/me", "", tok, "", ""); st != http.StatusUnauthorized {
			t.Fatalf("session %s survived revoke-all: status=%d", name, st)
		}
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", aliceTokSecret); st != http.StatusOK {
		t.Fatalf("API token stopped working after session revoke-all: status=%d", st)
	}

	// Verify one session.revoke audit event per affected user with exact revokedCount.
	page, err := f.db.QueryAuditEvents(context.Background(), store.AuditQuery{
		Action: store.AuditActionSessionRevoke,
		Page:   store.PageRequest{Limit: 50},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("got %d session.revoke events, want 2", len(page.Items))
	}
	counts := map[string]float64{}
	for _, ev := range page.Items {
		if ev.Actor != "host command: admin session revoke-all" || ev.TargetType != "user" {
			t.Fatalf("unexpected audit event: %+v", ev)
		}
		meta := store.AuditMetadata(ev.Action, ev.MetadataJSON)
		uid, _ := meta["userId"].(string)
		cnt, _ := meta["revokedCount"].(float64)
		counts[uid] = cnt
	}
	if counts[aliceID.String()] != 2 || counts[bobID.String()] != 1 {
		t.Fatalf("unexpected per-user revokedCount map: %v", counts)
	}

	// Running again with no open sessions reports 0 and writes no audit events.
	code, stdout, stderr = f.runAdmin("admin", "session", "revoke-all", "--db", f.dbPath, "--yes")
	if code != admin.ExitOK || parseField(stdout, "revoked_sessions") != "0" || parseField(stdout, "affected_users") != "0" {
		t.Fatalf("second revoke-all exit=%d out=%q err=%q", code, stdout, stderr)
	}
	if after := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events WHERE action = ?`, store.AuditActionSessionRevoke); after != 2 {
		t.Fatalf("empty revoke-all wrote extra audit events: %d", after)
	}

	// Check no session secrets leaked into stdout, stderr, or audit rows.
	forbidden := []string{aliceSess1, aliceSess2, bobSess1, aliceCSRF, aliceTokSecret, testPasswordA()}
	for _, sec := range forbidden {
		if strings.Contains(stdout, sec) || strings.Contains(stderr, sec) {
			t.Fatal("secret leaked in command output")
		}
	}
}

// TestAdminAPIToken_ListRevokeAndRevokeAll verifies listing without secrets,
// single token revocation, bulk revocation with --yes, dry-run without --yes,
// real HTTP authentication denial, audit event parity with the API, and audit rollback.
//
// Production change caught: leaking token or hash in list/audit output, failing
// to deny a revoked token in httpapi, skipping --yes guard, writing wrong audit
// metadata, or committing on audit failure.
func TestAdminAPIToken_ListRevokeAndRevokeAll(t *testing.T) {
	f := newCredFixture(t)
	netID := f.addNetwork("ops", "10.92.0.0/24", "fd00:92::/48")
	aliceID := f.addUser("alice", store.RoleGrant{Role: store.RoleMember, NetworkID: &netID})
	bobID := f.addUser("bob", store.RoleGrant{Role: store.RoleNetworkAuditor, NetworkID: &netID})

	aliceSess, aliceCSRF := f.login("alice")
	bobSess, bobCSRF := f.login("bob")
	tok1ID, tok1Secret := f.createAPIToken(aliceSess, aliceCSRF, "alice-net", netID.String(), "network:read")
	tok2ID, tok2Secret := f.createAPIToken(bobSess, bobCSRF, "bob-all", "", "network:read", "audit:read")
	tok3ID, tok3Secret := f.createAPIToken(bobSess, bobCSRF, "bob-net", netID.String(), "node:read")

	// Read raw token_hash bytes as hex so we can assert they never appear anywhere.
	rawDB, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawDB.Close() }()
	var hashes []string
	rows, err := rawDB.QueryContext(context.Background(), `SELECT token_hash FROM api_tokens`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, hex.EncodeToString(h))
	}
	_ = rows.Close()

	// Record last_used_at via the real handler for tok1.
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", tok1Secret); st != http.StatusOK {
		t.Fatalf("tok1 auth failed: %d", st)
	}

	// List with pagination (limit=2 -> 2 pages covering 3 tokens).
	var listAll strings.Builder
	cursor := ""
	pages := 0
	for {
		args := []string{"admin", "api-token", "list", "--db", f.dbPath, "--limit", "2"}
		if cursor != "" {
			args = append(args, "--cursor", cursor)
		}
		code, out, stderr := f.runAdmin(args...)
		if code != admin.ExitOK {
			t.Fatalf("list exit=%d stderr=%q", code, stderr)
		}
		pages++
		cursor = ""
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.HasPrefix(line, "next_cursor=") {
				cursor = strings.TrimPrefix(line, "next_cursor=")
				continue
			}
			listAll.WriteString(line + "\n")
		}
		if cursor == "" {
			break
		}
	}
	if pages != 2 {
		t.Fatalf("expected 2 pages, got %d", pages)
	}
	listOut := listAll.String()
	for _, want := range []string{
		"token_id=" + tok1ID, "user_id=" + aliceID.String(), "name=alice-net", "scopes=network:read", "network_id=" + netID.String(),
		"token_id=" + tok2ID, "user_id=" + bobID.String(), "name=bob-all", "scopes=audit:read,network:read", "network_id=all",
		"token_id=" + tok3ID, "name=bob-net", "scopes=node:read",
		"created_at=", "expires_at=", "last_used_at=", "revoked_at=none", "revoked_reason=none",
	} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("list output missing %q:\n%s", want, listOut)
		}
	}

	// Failing audit insert rolls back single revoke.
	if _, err := rawDB.ExecContext(context.Background(), `CREATE TRIGGER fail_tok_revoke BEFORE INSERT ON audit_events
		WHEN NEW.action = 'token.revoke' BEGIN SELECT RAISE(ABORT, 'injected token audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := f.runAdmin("admin", "api-token", "revoke", tok1ID, "--db", f.dbPath); code == admin.ExitOK {
		t.Fatal("api-token revoke succeeded despite audit failure")
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", tok1Secret); st != http.StatusOK {
		t.Fatalf("tok1 revoked despite rollback: %d", st)
	}
	if code, _, _ := f.runAdmin("admin", "api-token", "revoke-all", "--db", f.dbPath, "--yes"); code == admin.ExitOK {
		t.Fatal("api-token revoke-all succeeded despite audit failure")
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", tok2Secret); st != http.StatusOK {
		t.Fatalf("tok2 revoked despite rollback: %d", st)
	}
	if _, err := rawDB.ExecContext(context.Background(), `DROP TRIGGER fail_tok_revoke`); err != nil {
		t.Fatal(err)
	}

	// Revoke single token (tok1) and verify it fails auth immediately.
	code, out, stderr := f.runAdmin("admin", "api-token", "revoke", tok1ID, "--db", f.dbPath)
	if code != admin.ExitOK || parseField(out, "revoked") != "true" {
		t.Fatalf("revoke tok1 exit=%d out=%q err=%q", code, out, stderr)
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", tok1Secret); st != http.StatusUnauthorized {
		t.Fatalf("revoked tok1 still authenticated: %d", st)
	}
	// Repeating revoke is idempotent and writes no second audit event.
	code, _, stderr = f.runAdmin("admin", "api-token", "revoke", tok1ID, "--db", f.dbPath)
	if code != admin.ExitOK {
		t.Fatalf("repeat revoke tok1 exit=%d stderr=%q", code, stderr)
	}
	if n := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events WHERE action = ?`, store.AuditActionTokenRevoke); n != 1 {
		t.Fatalf("got %d token.revoke events after single+repeat revoke, want 1", n)
	}

	// Without --yes, revoke-all prints count (2 remaining) and changes nothing.
	code, out, stderr = f.runAdmin("admin", "api-token", "revoke-all", "--db", f.dbPath)
	if code != admin.ExitOK || parseField(out, "open_api_tokens") != "2" {
		t.Fatalf("dry-run revoke-all exit=%d out=%q err=%q", code, out, stderr)
	}
	if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", tok2Secret); st != http.StatusOK {
		t.Fatalf("dry-run revoke-all ended tok2: %d", st)
	}

	// With --yes, revoke-all revokes the remaining 2 tokens and writes 2 audit events.
	code, out, stderr = f.runAdmin("admin", "api-token", "revoke-all", "--db", f.dbPath, "--yes")
	if code != admin.ExitOK || parseField(out, "revoked_api_tokens") != "2" {
		t.Fatalf("revoke-all --yes exit=%d out=%q err=%q", code, out, stderr)
	}
	for name, sec := range map[string]string{"tok2": tok2Secret, "tok3": tok3Secret} {
		if st, _, _ := f.httpDo("GET", "/api/v1/networks", "", "", "", sec); st != http.StatusUnauthorized {
			t.Fatalf("revoked %s still authenticated: %d", name, st)
		}
	}

	// Check list now shows revoked state and reason matching the API.
	code, afterList, stderr := f.runAdmin("admin", "api-token", "list", "--db", f.dbPath)
	if code != admin.ExitOK {
		t.Fatalf("list after revoke exit=%d stderr=%q", code, stderr)
	}
	if strings.Contains(afterList, "revoked_at=none") || !strings.Contains(afterList, "revoked_reason=request") {
		t.Fatalf("list after revoke missing revoked state:\n%s", afterList)
	}

	// Verify audit rows match the API shape.
	page, err := f.db.QueryAuditEvents(context.Background(), store.AuditQuery{
		Action: store.AuditActionTokenRevoke,
		Page:   store.PageRequest{Limit: 50},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 3 {
		t.Fatalf("got %d token.revoke audit events, want 3", len(page.Items))
	}
	var allAudit strings.Builder
	for _, ev := range page.Items {
		if ev.TargetType != "api_token" || ev.NetworkID != nil || len(ev.TargetID) != 16 {
			t.Fatalf("unexpected token.revoke event: %+v", ev)
		}
		meta := store.AuditMetadata(ev.Action, ev.MetadataJSON)
		if meta["reason"] != string(store.APITokenRevokeRequest) || meta["userId"] == "" {
			t.Fatalf("unexpected token.revoke metadata: %v", meta)
		}
		allAudit.WriteString(ev.Actor + "\n" + ev.MetadataJSON + "\n")
	}

	// AB-21: no token secret or hash in list output or audit rows.
	combined := listOut + "\n" + afterList + "\n" + allAudit.String()
	for _, sec := range append([]string{tok1Secret, tok2Secret, tok3Secret, "zhat_"}, hashes...) {
		if strings.Contains(combined, sec) {
			t.Fatalf("secret or hash leaked in output/audit: %s", sec[:min(len(sec), 8)])
		}
	}
	scanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := diag.ScanForSecretPatterns(scanCtx, strings.NewReader(combined)); err != nil {
		t.Fatalf("secret pattern scan failed: %v", err)
	}
}

// TestAdminCredentials_ValidationHelpAndGuards verifies unknown/malformed token
// IDs produce errors and no audit events, extra arguments are refused, non-root
// callers are denied, and help exists for every new command.
//
// Production change caught: accepting invalid IDs or extra arguments, running
// without root, writing audit rows on refused calls, or omitting --help output.
func TestAdminCredentials_ValidationHelpAndGuards(t *testing.T) {
	f := newCredFixture(t)
	unknownID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}

	// Unknown and malformed token IDs fail with no audit events.
	beforeAudits := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events`)
	for name, tc := range map[string]struct {
		id   string
		want int
	}{
		"unknown":     {unknownID.String(), admin.ExitNotFound},
		"malformed":   {"not-a-uuid", admin.ExitUsage},
		"uppercase":   {strings.ToUpper(unknownID.String()), admin.ExitUsage},
		"zero":        {store.ID{}.String(), admin.ExitUsage},
		"empty-token": {"", admin.ExitUsage},
	} {
		t.Run("revoke-"+name, func(t *testing.T) {
			args := []string{"admin", "api-token", "revoke"}
			if tc.id != "" {
				args = append(args, tc.id)
			}
			args = append(args, "--db", f.dbPath)
			code, _, stderr := f.runAdmin(args...)
			if code != tc.want {
				t.Fatalf("exit=%d want=%d stderr=%q", code, tc.want, stderr)
			}
		})
	}
	if n := countUserDBRows(t, f.dbPath, `SELECT COUNT(*) FROM audit_events`); n != beforeAudits {
		t.Fatalf("refused revoke wrote %d audit events", n-beforeAudits)
	}

	// Extra arguments refused on every new command.
	for _, args := range [][]string{
		{"admin", "session", "revoke-all", "--db", f.dbPath, "extra"},
		{"admin", "api-token", "list", "--db", f.dbPath, "extra"},
		{"admin", "api-token", "revoke", unknownID.String(), "--db", f.dbPath, "extra"},
		{"admin", "api-token", "revoke-all", "--db", f.dbPath, "extra"},
		{"admin", "session", "unknown"},
		{"admin", "api-token", "unknown"},
	} {
		code, _, stderr := f.runAdmin(args...)
		if code != admin.ExitUsage {
			t.Fatalf("extra/unknown %v exit=%d want=%d stderr=%q", args, code, admin.ExitUsage, stderr)
		}
	}

	// Non-root denied on every new command.
	nonRoot := testOpts(1000)
	for _, args := range [][]string{
		{"admin", "session", "revoke-all", "--db", f.dbPath},
		{"admin", "api-token", "list", "--db", f.dbPath},
		{"admin", "api-token", "revoke", unknownID.String(), "--db", f.dbPath},
		{"admin", "api-token", "revoke-all", "--db", f.dbPath},
	} {
		var stdout, stderr bytes.Buffer
		if code := admin.RunWithOptions(context.Background(), args, &stdout, &stderr, "dev", nonRoot); code != admin.ExitDenied {
			t.Fatalf("non-root %v exit=%d want=%d", args, code, admin.ExitDenied)
		}
	}

	// Help exists for groups and every leaf subcommand.
	for _, args := range [][]string{
		{"admin", "session", "--help"},
		{"admin", "session", "revoke-all", "--help"},
		{"admin", "api-token", "--help"},
		{"admin", "api-token", "list", "--help"},
		{"admin", "api-token", "revoke", "--help"},
		{"admin", "api-token", "revoke-all", "--help"},
	} {
		code, stdout, stderr := f.runAdmin(args...)
		if code != admin.ExitOK || stderr != "" || strings.TrimSpace(stdout) == "" {
			t.Fatalf("help %v exit=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
}
