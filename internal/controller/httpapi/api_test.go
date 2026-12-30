package httpapi_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/loginlimit"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/auth/totp"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const (
	origin   = "https://vpn.example.test"
	goodPass = "synthetic pass phrase"
	newPass  = "another synthetic phrase"
)

// plainHasher replaces the slow password function in these tests only.
type plainHasher struct {
	mu      sync.Mutex
	unknown int
	hashed  int
}

func (h *plainHasher) Hash(_ context.Context, pw []byte) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hashed++
	return "synthetic:" + fmt.Sprintf("%x", pw), password.CheckPolicy(pw)
}

func (h *plainHasher) Verify(ctx context.Context, pw []byte, phc string) (bool, error) {
	got, _ := h.Hash(ctx, pw)
	return got == phc, nil
}

func (h *plainHasher) VerifyUnknown(context.Context, []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.unknown++
	return nil
}

type recorder struct {
	mu     sync.Mutex
	events []string
}

func (r *recorder) Auth(event, outcome string, _ bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event+" "+outcome)
}

type fixture struct {
	t      *testing.T
	now    time.Time
	db     *sqlite.Store
	path   string
	api    http.Handler
	hasher *plainHasher
	events *recorder
	source netip.Addr
	seen   bytes.Buffer // every response, for the secret scan
	// limited keeps the load limits on.
	limited bool
	// presence stays nil in most tests.
	presence httpapi.Presence
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Unix(1_800_000_000, 0), hasher: &plainHasher{}, events: &recorder{}, path: filepath.Join(t.TempDir(), "api.db")}
	db, err := sqlite.Open(context.Background(), sqlite.Config{Path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	f.db = db
	f.start()
	return f
}

// start builds the service again, as a restart of the controller does.
func (f *fixture) start() {
	f.t.Helper()
	clock := func() time.Time { return f.now }
	limits, err := loginlimit.New(clock)
	if err != nil {
		f.t.Fatal(err)
	}
	sealer, err := totp.NewSealer(pepper.FromBytes([pepper.Size]byte{1, 2, 3}))
	if err != nil {
		f.t.Fatal(err)
	}
	service, err := auth.New(auth.Config{Repo: f.db, Passwords: f.hasher, Limits: limits, Sealer: sealer, Now: clock})
	if err != nil {
		f.t.Fatal(err)
	}
	api, err := httpapi.New(httpapi.Config{
		Auth: service, Repo: f.db, Pepper: pepper.FromBytes([pepper.Size]byte{7}), PublicOrigin: origin, Observer: f.events, Now: clock, Presence: f.presence,
		SourceIP: func(context.Context) (netip.Addr, bool) { return f.source, f.source.IsValid() },
	})
	if err != nil {
		f.t.Fatal(err)
	}
	if !f.limited {
		api.NoLoadLimit()
	}
	f.api = api
}

func (f *fixture) addUser(name string, grants ...store.RoleGrant) store.ID {
	f.t.Helper()
	id, err := store.NewID()
	if err != nil {
		f.t.Fatal(err)
	}
	hash, _ := f.hasher.Hash(context.Background(), []byte(goodPass))
	if _, err := f.db.CreateUser(context.Background(), store.CreateUserParams{
		UserID: id, Username: name, PasswordHash: hash, Grants: grants, NowUnix: f.now.Unix(),
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionUserCreate, TargetType: "user", Outcome: "success", OccurredAt: f.now.Unix()},
	}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

// browser keeps cookies and the CSRF token as a page does.
type browser struct {
	f       *fixture
	cookies map[string]string
	csrf    string
	header  http.Header
	ctx     context.Context
}

func (f *fixture) browser() *browser {
	return &browser{f: f, cookies: map[string]string{}, header: http.Header{}}
}

type reply struct {
	status int
	header http.Header
	body   map[string]any
}

func (r reply) str(key string) string { s, _ := r.body[key].(string); return s }

func (b *browser) do(method, path, body string) reply {
	b.f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if b.ctx != nil {
		req = req.WithContext(b.ctx)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if b.csrf != "" {
			req.Header.Set("X-CSRF-Token", b.csrf)
		}
	}
	for k, v := range b.header {
		req.Header[k] = v
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	b.f.api.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	b.f.seen.Write(raw)
	for _, c := range res.Cookies() {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") {
			b.f.t.Fatalf("cookie %s has unsafe attributes", c.Name)
		}
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	out := reply{status: res.StatusCode, header: res.Header}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			b.f.t.Fatalf("%s %s: body is not JSON: %v", method, path, err)
		}
	}
	if res.StatusCode >= 400 && (res.Header.Get("Content-Type") != "application/problem+json" || !strings.HasPrefix(out.str("type"), "urn:zedhub:problem:")) {
		b.f.t.Fatalf("%s %s: error without a problem body: %d", method, path, res.StatusCode)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		b.f.t.Fatalf("%s %s may be cached", method, path)
	}
	if t := out.str("csrfToken"); t != "" {
		b.csrf = t
	}
	return out
}

// plain sends a request without the shared bookkeeping of do.
func (b *browser) plain(method, path, body string) reply {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header = b.header.Clone()
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", b.csrf)
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	b.f.api.ServeHTTP(rec, req)
	out := reply{status: rec.Code, header: rec.Header()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.body)
	return out
}

func (b *browser) want(status int, method, path, body string) reply {
	b.f.t.Helper()
	r := b.do(method, path, body)
	if r.status != status {
		b.f.t.Fatalf("%s %s = %d %s, want %d", method, path, r.status, r.str("type"), status)
	}
	return r
}

func loginBody(name, pass string) string {
	return fmt.Sprintf(`{"username":%q,"password":%q}`, name, pass)
}

// codeFor computes a code the way an authenticator does: through the same
// public matcher, by trying all values, which also proves that Match is strict.
func (f *fixture) codeFor(secret string) string {
	f.t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		f.t.Fatal(err)
	}
	return hotp(raw, uint64(f.now.Unix()/30))
}

// enroll logs a new administrator in and returns the browser, secret and recovery codes.
func (f *fixture) enroll(name string) (*browser, string, []any) {
	f.t.Helper()
	b := f.browser()
	if r := b.want(200, "POST", "/api/v1/auth/login", loginBody(name, goodPass)); r.str("status") != "totp_enrollment_required" {
		f.t.Fatalf("status = %q", r.str("status"))
	}
	secret := b.want(200, "POST", "/api/v1/auth/enroll", `{}`).str("secret")
	r := b.want(200, "POST", "/api/v1/auth/enroll/confirm", `{"code":"`+f.codeFor(secret)+`"}`)
	codes, _ := r.body["recoveryCodes"].([]any)
	if r.str("status") != "authenticated" || len(codes) != store.RecoveryCodeCount {
		f.t.Fatalf("enrollment gave %q and %d recovery codes", r.str("status"), len(codes))
	}
	return b, secret, codes
}

var ownerGrant = store.RoleGrant{Role: store.RoleOwner}

func TestAB25_RequiredTOTPEnforcedNoBypass(t *testing.T) {
	f := newFixture(t)
	f.addUser("root-admin", ownerGrant)
	b := f.browser()
	b.want(200, "POST", "/api/v1/auth/login", loginBody("Root-Admin", goodPass))
	if _, ok := b.cookies["__Host-zedhub_session"]; ok {
		t.Fatal("a password alone gave an owner a session")
	}
	b.want(401, "GET", "/api/v1/me", "")
	b.want(401, "POST", "/api/v1/auth/totp", `{"code":"000000"}`)
	// The login cookie is no session, not even under the name of one.
	forged := f.browser()
	forged.cookies["__Host-zedhub_session"] = b.cookies["__Host-zedhub_login"]
	forged.want(401, "GET", "/api/v1/me", "")

	b, secret, codes := f.enroll("root-admin")
	if r := b.want(200, "GET", "/api/v1/me", ""); r.body["totpEnabled"] != true || r.str("csrfToken") == "" {
		t.Fatalf("me = %v", r.body)
	}
	f.now = f.now.Add(2 * time.Minute)
	second := f.browser()
	if r := second.want(200, "POST", "/api/v1/auth/login", loginBody("root-admin", goodPass)); r.str("status") != "totp_required" {
		t.Fatalf("status = %q", r.str("status"))
	}
	second.want(401, "POST", "/api/v1/auth/enroll", `{}`)
	code := f.codeFor(secret)
	second.want(200, "POST", "/api/v1/auth/totp", `{"code":"`+code+`"}`)
	second.want(200, "GET", "/api/v1/me", "")

	// Neither the step nor the code works twice.
	second.want(401, "POST", "/api/v1/auth/totp", `{"code":"`+code+`"}`)
	third := f.browser()
	third.want(200, "POST", "/api/v1/auth/login", loginBody("root-admin", goodPass))
	third.want(401, "POST", "/api/v1/auth/totp", `{"code":"`+code+`"}`)
	recovery := fmt.Sprintf(`{"recoveryCode":%q}`, strings.ToLower(codes[0].(string)))
	third.want(200, "POST", "/api/v1/auth/totp", recovery)
	if r := third.want(200, "GET", "/api/v1/me", ""); r.body["remainingRecoveryCodes"] != float64(store.RecoveryCodeCount-1) {
		t.Fatalf("remaining codes = %v", r.body["remainingRecoveryCodes"])
	}
	f.now = f.now.Add(2 * time.Minute)
	fourth := f.browser()
	fourth.want(200, "POST", "/api/v1/auth/login", loginBody("root-admin", goodPass))
	fourth.want(401, "POST", "/api/v1/auth/totp", recovery)

	// A restart forgets the open step but not the used code.
	f.start()
	fourth.want(401, "POST", "/api/v1/auth/totp", `{"code":"`+f.codeFor(secret)+`"}`)
	third.want(200, "GET", "/api/v1/me", "")
}

func TestAB25_FailuresLookTheSameAndLockTheAccount(t *testing.T) {
	f := newFixture(t)
	id := f.addUser("alice")
	off := f.addUser("disabled-user")
	if _, err := f.db.SetUserState(context.Background(), store.SetUserStateParams{UserID: off, State: store.UserStateDisabled, NowUnix: f.now.Unix(),
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionUserDisable, TargetType: "user", Outcome: "success"}}); err != nil {
		t.Fatal(err)
	}
	var first map[string]any
	for _, body := range []string{loginBody("alice", "wrong"), loginBody("nobody", goodPass), loginBody("disabled-user", goodPass), loginBody("no such name!", goodPass), loginBody("", "")} {
		r := f.browser().want(401, "POST", "/api/v1/auth/login", body)
		if first == nil {
			first = r.body
		}
		if fmt.Sprint(r.body) != fmt.Sprint(first) || r.header.Get("Set-Cookie") != "" {
			t.Fatalf("answers differ: %v and %v", r.body, first)
		}
	}
	if f.hasher.unknown != 4 {
		t.Fatalf("%d of 4 failures without an account did the password work", f.hasher.unknown)
	}
	// Nine more failures lock the account. The right password then fails too.
	for range 9 {
		f.now = f.now.Add(time.Minute)
		f.browser().want(401, "POST", "/api/v1/auth/login", loginBody("alice", "wrong"))
	}
	f.now = f.now.Add(time.Minute)
	f.start() // the lock is in the database
	f.browser().want(401, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	f.now = f.now.Add(14 * time.Minute)
	f.browser().want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	if rec, err := f.db.GetLoginRecordByID(context.Background(), id); err != nil || rec.Throttle.FailedAttempts != 0 {
		t.Fatalf("a login left %+v, %v", rec, err)
	}
	for i := range 5 {
		want := 401
		if i == 4 { // one attempt of this minute was the login above
			want = 429
		}
		r := f.browser().want(want, "POST", "/api/v1/auth/login", loginBody("alice", "wrong"))
		if want == 429 && r.header.Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
	}
	// A trusted source has its own limit over all names.
	f.source = netip.MustParseAddr("203.0.113.9")
	for i := range 6 {
		want := 401
		if i == 5 {
			want = 429
		}
		f.browser().want(want, "POST", "/api/v1/auth/login", loginBody(fmt.Sprintf("name-%d", i), "x"))
	}
}

func TestAB14_HostileOriginAndCSRF(t *testing.T) {
	f := newFixture(t)
	f.addUser("alice")
	good := f.browser()
	good.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	token := good.csrf

	for name, change := range map[string]func(b *browser){
		"foreign origin": func(b *browser) { b.header.Set("Origin", "https://evil.example.test") },
		"no origin":      func(b *browser) { b.header["Origin"] = nil },
		"null origin":    func(b *browser) { b.header.Set("Origin", "null") },
		"http origin":    func(b *browser) { b.header.Set("Origin", "http://vpn.example.test") },
		"two origins":    func(b *browser) { b.header["Origin"] = []string{origin, "https://evil.example.test"} },
		"cross site":     func(b *browser) { b.header.Set("Sec-Fetch-Site", "cross-site") },
		"same site":      func(b *browser) { b.header.Set("Sec-Fetch-Site", "same-site") },
		"no token":       func(b *browser) { b.csrf = "" },
		"wrong token":    func(b *browser) { b.csrf = strings.Repeat("A", 43) },
		"two tokens":     func(b *browser) { b.header["X-Csrf-Token"] = []string{token, token} },
	} {
		t.Run(name, func(t *testing.T) {
			b := f.browser()
			b.cookies["__Host-zedhub_session"], b.csrf = good.cookies["__Host-zedhub_session"], token
			change(b)
			b.want(403, "POST", "/api/v1/auth/logout", `{}`)
			if _, ok := b.cookies["__Host-zedhub_session"]; !ok {
				t.Fatal("a refused request ended the session")
			}
		})
	}
	hostile := f.browser()
	hostile.header.Set("Origin", "https://evil.example.test")
	hostile.want(403, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))

	// The token survives a page reload and belongs to one session only.
	if got := good.want(200, "GET", "/api/v1/me", "").str("csrfToken"); got != token {
		t.Fatal("the CSRF token changed within a session")
	}
	other := f.browser()
	other.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	other.csrf = token
	other.want(403, "POST", "/api/v1/auth/logout", `{}`)

	stolen := good.cookies["__Host-zedhub_session"]
	good.want(204, "POST", "/api/v1/auth/logout", `{}`)
	thief := f.browser()
	thief.cookies["__Host-zedhub_session"] = stolen
	thief.want(401, "GET", "/api/v1/me", "")
	if len(thief.cookies) != 0 {
		t.Fatal("a dead cookie stays in the browser")
	}
}

func TestSessions_ExpireAndEndWithThePassword(t *testing.T) {
	f := newFixture(t)
	f.addUser("alice")
	a, b := f.browser(), f.browser()
	a.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	b.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	f.now = f.now.Add(20 * time.Minute)
	a.want(200, "GET", "/api/v1/me", "")
	f.now = f.now.Add(20 * time.Minute)
	a.want(200, "GET", "/api/v1/me", "")
	b.want(401, "GET", "/api/v1/me", "")

	b.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	change := func(from, to string) string {
		return fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, from, to)
	}
	a.want(401, "POST", "/api/v1/me/password", change("wrong", newPass))
	a.want(204, "POST", "/api/v1/me/password", change(goodPass, newPass))
	b.want(401, "GET", "/api/v1/me", "")
	f.now = f.now.Add(time.Minute)
	b.want(401, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	b.want(200, "POST", "/api/v1/auth/login", loginBody("alice", newPass))
}

func TestAccounts_SelfServiceSecondFactor(t *testing.T) {
	f := newFixture(t)
	f.addUser("alice")
	b, other := f.browser(), f.browser()
	b.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	other.want(200, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
	b.want(401, "POST", "/api/v1/me/totp", `{"password":"wrong"}`)
	secret := b.want(200, "POST", "/api/v1/me/totp", fmt.Sprintf(`{"password":%q}`, goodPass)).str("secret")
	f.now = f.now.Add(time.Minute)
	b.want(200, "POST", "/api/v1/me/totp/confirm", `{"code":"`+f.codeFor(secret)+`"}`)
	b.want(200, "GET", "/api/v1/me", "")
	other.want(401, "GET", "/api/v1/me", "")
	b.want(409, "POST", "/api/v1/me/totp", fmt.Sprintf(`{"password":%q}`, goodPass))

	f.now = f.now.Add(time.Minute)
	rotate := func(code string) string { return fmt.Sprintf(`{"password":%q,"code":%q}`, goodPass, code) }
	b.want(401, "POST", "/api/v1/me/recovery-codes", rotate(""))
	r := b.want(200, "POST", "/api/v1/me/recovery-codes", rotate(f.codeFor(secret)))
	if codes, _ := r.body["recoveryCodes"].([]any); len(codes) != store.RecoveryCodeCount {
		t.Fatalf("%d codes", len(codes))
	}
	f.now = f.now.Add(time.Minute)
	noCode := fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q}`, goodPass, newPass)
	b.want(401, "POST", "/api/v1/me/password", noCode)
	b.want(204, "POST", "/api/v1/me/password", strings.TrimSuffix(noCode, "}")+`,"code":"`+f.codeFor(secret)+`"}`)
}

func TestAPI_RequestForm(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	b.want(404, "GET", "/api/v1/nothing", "")
	b.want(404, "GET", "/api/v1/", "")
	b.want(404, "GET", "/api/v1//me", "")
	b.want(404, "GET", "/api/v1/auth/../me", "")
	if r := b.want(405, "GET", "/api/v1/auth/login", ""); r.header.Get("Allow") != "POST" {
		t.Fatalf("Allow = %q", r.header.Get("Allow"))
	}
	b.want(405, "DELETE", "/api/v1/me", "")
	for _, body := range []string{``, `[]`, `{"username":"a"`, `{"username":"a","extra":1}`, `{} {}`, `{"username":1}`} {
		b.want(400, "POST", "/api/v1/auth/login", body)
	}
	b.want(413, "POST", "/api/v1/auth/login", loginBody("alice", strings.Repeat("x", 5000)))
	b.header.Set("Content-Type", "text/plain")
	b.want(415, "POST", "/api/v1/auth/login", loginBody("alice", goodPass))
}

func TestAPI_ParseOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://VPN.example.test": origin, "https://vpn.example.test:443": origin, "https://vpn.example.test/": origin,
		"https://vpn.example.test:8443": origin + ":8443", "https://[2001:db8::1]:8443": "https://[2001:db8::1]:8443",
		"http://vpn.example.test": "", "vpn.example.test": "", "https://": "", "https://a.test/x": "", "https://u@a.test": "",
		"https://a.test?x": "", "https://a.test#": "", "https://*.a.test": "", "": "",
	} {
		if got, err := httpapi.ParseOrigin(raw); got != want || (err == nil) != (want != "") {
			t.Errorf("ParseOrigin(%q) = %q, %v", raw, got, err)
		}
	}
}

func TestAB21_NoSecretInEventsAuditOrErrors(t *testing.T) {
	f := newFixture(t)
	f.addUser("root-admin", ownerGrant)
	b, secret, codes := f.enroll("root-admin")
	f.now = f.now.Add(time.Minute)
	f.browser().do("POST", "/api/v1/auth/login", loginBody("root-admin", "typed wrong secret"))
	b.want(204, "POST", "/api/v1/auth/logout", `{}`)

	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	log := fmt.Sprintf("%+v %v", page.Items, f.events.events)
	for _, s := range []string{goodPass, "typed wrong secret", secret, codes[0].(string), b.csrf, "synthetic:"} {
		if strings.Contains(log, s) {
			t.Fatal("a secret reached the audit log or the events")
		}
	}
	if strings.Contains(f.seen.String(), "synthetic:") || strings.Contains(f.seen.String(), goodPass) {
		t.Fatal("a response contains a password or its hash")
	}
	want := map[string]bool{"totp.enroll_start": false, "totp.enroll": false, "session.create": false, "session.logout": false}
	for _, e := range page.Items {
		if _, ok := want[e.Action]; ok {
			want[e.Action] = true
		}
	}
	for action, seen := range want {
		if !seen {
			t.Errorf("no audit event %s", action)
		}
	}
}

func (f *fixture) queryInt(query string) int64 {
	f.t.Helper()
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int64
	if err := db.QueryRowContext(f.t.Context(), query).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// The numbers are those of ADR-196, written down apart from the code.
func TestAB14_SessionTokenAndExactLimits(t *testing.T) {
	f := newFixture(t)
	f.addUser("alice")
	b, other := f.login("alice"), f.login("alice")
	cookie := b.cookies["__Host-zedhub_session"]
	raw, err := base64.RawURLEncoding.DecodeString(cookie)
	if err != nil || len(raw) != 32 || cookie == other.cookies["__Host-zedhub_session"] {
		t.Fatalf("token of %d bytes, %v", len(raw), err)
	}
	mac := hmac.New(sha256.New, raw)
	mac.Write([]byte("zedhub csrf v1"))
	if b.csrf != base64.RawURLEncoding.EncodeToString(mac.Sum(nil)) || b.csrf == other.csrf {
		t.Fatal("the CSRF token is not derived from the session token")
	}
	hash := sha256.Sum256(raw)
	if n := f.queryInt(fmt.Sprintf(`SELECT COUNT(*) FROM sessions WHERE token_hash = x'%x'`, hash)); n != 1 {
		t.Fatal("the database does not hold the SHA-256 of the token")
	}
	for _, suffix := range []string{"", "-wal"} {
		file, err := os.ReadFile(f.path + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(file, raw) || bytes.Contains(file, []byte(cookie)) || bytes.Contains(file, []byte(b.csrf)) {
			t.Fatal("a session secret is in the database")
		}
	}

	seen := func() int64 {
		return f.queryInt(fmt.Sprintf(`SELECT last_seen_at FROM sessions WHERE token_hash = x'%x'`, hash))
	}
	start := f.now
	at := func(seconds int64, status int) {
		t.Helper()
		f.now = start.Add(time.Duration(seconds) * time.Second)
		if r := b.plain("GET", "/api/v1/me", ""); r.status != status {
			t.Fatalf("after %d s: %d, want %d", seconds, r.status, status)
		}
	}
	at(59, 200)
	if seen() != start.Unix() {
		t.Fatal("a use within one minute was written")
	}
	at(60, 200)
	if seen() != start.Unix()+60 {
		t.Fatal("a use after one minute was not written")
	}
	at(60+1799, 200)
	last := int64(60 + 1799)
	for last+1799 < 43_199 {
		last += 1799
		at(last, 200)
	}
	at(43_199, 200)
	at(43_200, 401)

	f.now = start
	b = f.login("alice")
	at(1800, 401)
}

// wrongCode gives six digits that differ from the code of this moment.
func (f *fixture) wrongCode(secret string) string {
	code := []byte(f.codeFor(secret))
	code[0] = '0' + (code[0]-'0'+5)%10
	return `{"code":"` + string(code) + `"}`
}

func TestAB25_WrongCodesAreLimited(t *testing.T) {
	f := newFixture(t)
	f.addUser("root-admin", ownerGrant)
	_, secret, _ := f.enroll("root-admin")
	right := func() string { return `{"code":"` + f.codeFor(secret) + `"}` }
	password := func() *browser {
		t.Helper()
		b := f.browser()
		b.want(200, "POST", "/api/v1/auth/login", loginBody("root-admin", goodPass))
		return b
	}

	// The step after the password lives for five minutes.
	f.now = f.now.Add(time.Hour)
	b := password()
	f.now = f.now.Add(5 * time.Minute)
	b.want(401, "POST", "/api/v1/auth/totp", right())
	b = password()
	f.now = f.now.Add(5*time.Minute - time.Second)
	b.want(200, "POST", "/api/v1/auth/totp", right())

	// It takes five codes. The right one comes too late as the sixth.
	f.now = f.now.Add(time.Hour)
	b = password()
	for range 5 {
		f.now = f.now.Add(45 * time.Second)
		b.want(401, "POST", "/api/v1/auth/totp", f.wrongCode(secret))
	}
	f.now = f.now.Add(45 * time.Second)
	b.want(401, "POST", "/api/v1/auth/totp", right())

	// The right password does not start the count again: ten wrong codes in a
	// row lock the account for fifteen minutes.
	for range 5 {
		f.now = f.now.Add(time.Minute)
		b = password()
		b.want(401, "POST", "/api/v1/auth/totp", f.wrongCode(secret))
	}
	f.now = f.now.Add(14 * time.Minute)
	f.browser().want(401, "POST", "/api/v1/auth/login", loginBody("root-admin", goodPass))
	f.now = f.now.Add(time.Minute)
	password().want(200, "POST", "/api/v1/auth/totp", right())
}

func TestAB25_NetworkAdminNeedsTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	b := f.browser()
	if r := b.want(200, "POST", "/api/v1/auth/login", loginBody("admin-a", goodPass)); r.str("status") != "totp_enrollment_required" {
		t.Fatalf("status = %q", r.str("status"))
	}
	if _, ok := b.cookies["__Host-zedhub_session"]; ok {
		t.Fatal("a password alone gave a network admin a session")
	}
	b.cookies["__Host-zedhub_session"] = b.cookies["__Host-zedhub_login"]
	b.want(401, "GET", "/api/v1/networks/"+netA, "")

	// A member with a session from a password alone loses it with the new role.
	id := f.addUser("member-a", f.grant(store.RoleMember, netA)).String()
	member := f.login("member-a")
	member.want(200, "GET", "/api/v1/networks/"+netA, "")
	owner.want(201, "POST", "/api/v1/role-bindings", fmt.Sprintf(`{"userId":%q,"role":"network-admin","networkId":%q}`, id, netA))
	member.want(401, "GET", "/api/v1/networks/"+netA, "")
}

// A bearer header with the secret of a live session opens nothing.
func TestAB15_BearerHeaderIsNoSession(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	before := f.auditCount()
	b := f.browser()
	b.csrf = owner.csrf
	b.header.Set("Authorization", "Bearer "+owner.cookies["__Host-zedhub_session"])
	b.want(401, "GET", "/api/v1/me", "")
	b.want(401, "GET", "/api/v1/audit-events", "")
	b.want(401, "GET", "/api/v1/networks", "")
	b.want(401, "POST", "/api/v1/networks", `{"name":"net-a","ipv4Prefix":"100.64.0.0/16"}`)
	b.header.Set("Authorization", "Bearer zhat_"+owner.cookies["__Host-zedhub_session"])
	b.want(401, "GET", "/api/v1/networks", "")
	if f.auditCount() != before {
		t.Fatal("a refused request wrote an audit event")
	}
}
