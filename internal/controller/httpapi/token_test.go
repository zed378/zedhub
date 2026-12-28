package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

var (
	auditorScopes = []string{"network:read", "node:read", "preauthkey:read", "policy:read", "route:read", "user:read", "role:read", "audit:read", "relay:read"}
	adminScopes   = append([]string{"network:update", "node:update", "node:tag", "node:approve", "node:delete", "preauthkey:create", "preauthkey:revoke",
		"policy:write", "route:approve"}, auditorScopes...)
)

func mustID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func tokenBody(code, networkID string, scopes ...string) string {
	in := map[string]any{"name": "ci", "scopes": scopes, "password": goodPass}
	if code != "" {
		in["code"] = code
	}
	if networkID != "" {
		in["networkId"] = networkID
	}
	body, _ := json.Marshal(in)
	return string(body)
}

// token makes a token. A code works once, so the clock moves to the next one.
func (f *fixture) token(b *browser, totp, networkID string, scopes ...string) reply {
	f.t.Helper()
	code := ""
	if totp != "" {
		f.now = f.now.Add(time.Minute)
		code = f.codeFor(totp)
	}
	return b.want(201, "POST", v1+"/api-tokens", tokenBody(code, networkID, scopes...))
}

// bearer is a script: it has no cookie and no CSRF token.
func (f *fixture) bearer(r reply) *browser {
	b := f.browser()
	b.header.Set("Authorization", "Bearer "+r.str("secret"))
	return b
}

// tokenStatus is the answer that a token gets where a session gets want.
func tokenStatus(route string, want int) int {
	_, path, _ := strings.Cut(route, " ")
	switch {
	case strings.HasPrefix(path, "/enrollments/"), strings.HasPrefix(path, "/api-tokens"):
		return 401 // Only a browser session works here.
	case route == "GET /users" || route == "GET /users/{user}" || route == "GET /role-bindings":
		return want
	case strings.HasPrefix(path, "/users"), strings.HasPrefix(path, "/role-bindings"):
		if want == 404 && route != "DELETE /role-bindings/{binding}" {
			return want
		}
		return 403 // These scopes are never given away.
	default:
		return want
	}
}

func TestAB16_TokenScopeAndNetwork(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	userA := f.addUser("member-a", f.grant(store.RoleMember, netA)).String()
	userB := f.addUser("member-b", f.grant(store.RoleMember, netB)).String()

	// One scope, all networks: everything else is refused, and the refusal names no object.
	reader := f.bearer(f.token(owner, totp, "", "network:read"))
	reader.want(200, "GET", v1+"/networks/"+netB, "")
	reader.want(403, "GET", v1+"/networks/"+netA+"/nodes", "")
	reader.want(403, "PATCH", v1+"/networks/"+netA, `{"name":"x"}`)
	reader.want(403, "GET", v1+"/audit-events", "")
	reader.want(403, "GET", v1+"/health", "")

	// All scopes, one network. The maker is an owner, but the token is not.
	limited := slices.DeleteFunc(store.DelegableScopes(), func(s string) bool {
		return slices.Contains([]string{"network:create", "relay:manage", "relay:read", "system:read"}, s)
	})
	made := f.token(owner, totp, netA, limited...)
	b := f.bearer(made)
	names := func(path, key string) (out []string) {
		for _, item := range items(b.want(200, "GET", v1+path, "")) {
			v, _ := item[key].(string)
			out = append(out, v)
		}
		return out
	}
	if got := names("/networks", "networkId"); !slices.Equal(got, []string{netA}) {
		t.Errorf("networks = %v", got)
	}
	if got := names("/users", "userId"); !slices.Equal(got, []string{userA}) {
		t.Errorf("users = %v", got)
	}
	if got := names("/role-bindings", "networkId"); !slices.Equal(got, []string{netA}) {
		t.Errorf("bindings = %v", got)
	}
	for _, id := range names("/audit-events", "networkId") {
		if id != netA {
			t.Errorf("the token reads an event of %q", id)
		}
	}
	for _, path := range []string{"/networks/" + netB, "/networks/" + netB + "/nodes", "/networks/" + netB + "/policy", "/users/" + userB,
		"/users?networkId=" + netB, "/audit-events?networkId=" + netB} {
		b.want(404, "GET", v1+path, "")
	}
	b.want(404, "DELETE", v1+"/networks/"+netB, "")
	b.want(404, "POST", v1+"/networks/"+netB+"/preauth-keys", `{"expiresInSeconds":60}`)
	b.want(403, "GET", v1+"/audit-events?scope=global", "")
	b.want(403, "GET", v1+"/relays", "")
	b.want(403, "GET", v1+"/dns/settings", "")
	b.want(403, "PUT", v1+"/dns/settings", `{"baseDomain":"example.internal"}`)
	b.want(403, "POST", v1+"/networks", `{"name":"net-c","ipv4Prefix":"100.66.0.0/16"}`)

	// What it does carries the token in the audit log, also in the export.
	b.want(201, "POST", v1+"/networks/"+netA+"/preauth-keys", `{"expiresInSeconds":60}`)
	events := items(b.want(200, "GET", v1+"/audit-events?action=preauth_key.create", ""))
	if len(events) != 1 || events[0]["metadata"].(map[string]any)["apiTokenId"] != made.str("tokenId") || !strings.HasPrefix(events[0]["actor"].(string), "user:") {
		t.Fatalf("events = %v", events)
	}
	owner.want(201, "POST", v1+"/networks/"+netA+"/preauth-keys", `{"expiresInSeconds":60}`)
	events = items(owner.want(200, "GET", v1+"/audit-events?action=preauth_key.create", ""))
	// Both events are from the same second, so their order is random.
	named := 0
	for _, e := range events {
		if _, ok := e["metadata"].(map[string]any)["apiTokenId"]; ok {
			named++
		}
	}
	if named != 1 || len(events) != 2 {
		t.Fatalf("%d of %d events name a token: %v", named, len(events), events)
	}
}

func TestAB16_TokenCredentials(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	before := f.auditCount()

	// Every weak proof is refused and leaves nothing.
	f.now = f.now.Add(time.Minute)
	owner.want(401, "POST", v1+"/api-tokens", tokenBody("", "", "network:read"))
	owner.want(401, "POST", v1+"/api-tokens", tokenBody(f.wrongCode(totp), "", "network:read"))
	f.now = f.now.Add(time.Minute)
	good := f.codeFor(totp)
	owner.want(401, "POST", v1+"/api-tokens", strings.Replace(tokenBody(good, "", "network:read"), goodPass, newPass, 1))
	owner.want(400, "POST", v1+"/api-tokens", tokenBody(good, "", "user:manage"))
	owner.want(400, "POST", v1+"/api-tokens", tokenBody(good, "not-an-id", "network:read"))
	if f.auditCount() != before {
		t.Fatal("a refused creation wrote an audit event")
	}
	owner.copy("Idempotency-Key", "k").want(400, "POST", v1+"/api-tokens", tokenBody(good, "", "network:read"))
	f.now = f.now.Add(time.Minute)
	made := f.token(owner, totp, "", "network:read", "audit:read")
	secret := made.str("secret")
	if made.str("expiresAt") != f.now.Add(90*24*time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("the default end is %s", made.str("expiresAt"))
	}
	script := f.bearer(made)
	script.want(200, "GET", v1+"/networks", "")

	// The header form. Every wrong token gets the same answer.
	var first string
	for name, value := range map[string]string{
		"no prefix": "Bearer " + secret[5:], "other scheme": "Basic " + secret, "no scheme": secret, "two spaces": "Bearer  " + secret,
		"unknown": "Bearer zhat_" + strings.Repeat("A", 43), "empty": "", "trailing": "Bearer " + secret + " ",
	} {
		b := f.browser()
		b.header.Set("Authorization", value)
		r := b.want(401, "GET", v1+"/networks", "")
		if first == "" {
			first = fmt.Sprint(r.body)
		}
		if r.str("type") != "urn:zedhub:problem:token-invalid" || fmt.Sprint(r.body) != first || r.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: %v", name, r)
		}
	}
	two := script.copy("Authorization", "Bearer "+secret, "Authorization", "Bearer "+secret)
	two.want(401, "GET", v1+"/networks", "")
	script.copy("Authorization", "Bearer "+secret, "Origin", "https://evil.example").want(200, "GET", v1+"/networks", "")

	// Cookie and token together are refused, whichever of them would work.
	both := owner.copy("Authorization", "Bearer "+secret)
	if r := both.want(400, "GET", v1+"/networks", ""); r.str("type") != "urn:zedhub:problem:ambiguous-credentials" {
		t.Errorf("both credentials: %s", r.str("type"))
	}
	both.want(400, "POST", v1+"/auth/logout", `{}`)
	owner.want(200, "GET", v1+"/me", "")

	// The own account and the tokens need a browser session.
	for _, route := range []string{"GET /me", "POST /me/password", "POST /auth/logout", "GET /api-tokens", "POST /api-tokens", "DELETE /api-tokens/" + made.str("tokenId")} {
		method, path, _ := strings.Cut(route, " ")
		script.want(401, method, v1+path, `{}`)
	}
	// The header does not switch off the origin check of the login.
	if r := script.copy("Authorization", "Bearer "+secret, "Origin", "https://evil.example").do("POST", v1+"/auth/login", loginBody("boss", goodPass)); r.str("type") != "urn:zedhub:problem:origin-rejected" {
		t.Errorf("login from another origin: %s", r.str("type"))
	}

	// The secret is shown once, stored nowhere and logged nowhere.
	f.seen.Reset()
	list := items(owner.want(200, "GET", v1+"/api-tokens", ""))
	if len(list) != 1 || list[0]["lastUsedAt"] == nil || list[0]["revokedAt"] != nil {
		t.Fatalf("tokens = %v", list)
	}
	owner.want(200, "GET", v1+"/api-tokens/"+made.str("tokenId"), "")
	owner.want(200, "GET", v1+"/audit-events", "")
	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := json.Marshal(page.Items)
	if all := f.seen.String() + string(audit) + strings.Join(f.events.events, "\n"); strings.Contains(all, secret[5:]) || strings.Contains(all, goodPass) {
		t.Fatal("a secret appears in a response, an event or the audit log")
	}
	if n := f.queryInt(`SELECT COUNT(*) FROM api_tokens WHERE instr(CAST(token_hash AS TEXT) || name || scopes, 'zhat_') > 0`); n != 0 {
		t.Fatal("the database holds the token")
	}

	owner.want(204, "DELETE", v1+"/api-tokens/"+made.str("tokenId"), "")
	owner.want(204, "DELETE", v1+"/api-tokens/"+made.str("tokenId"), "")
	script.want(401, "GET", v1+"/networks", "")
	if r := owner.want(200, "GET", v1+"/api-tokens/"+made.str("tokenId"), ""); r.str("revokedReason") != "request" {
		t.Fatalf("token = %v", r.body)
	}
}

func TestAB16_TokenEndsWithThePassword(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	script := f.bearer(f.token(owner, totp, "", "network:read"))
	script.want(200, "GET", v1+"/networks", "")
	f.now = f.now.Add(time.Minute)
	owner.want(204, "POST", v1+"/me/password", fmt.Sprintf(`{"currentPassword":%q,"newPassword":%q,"code":%q}`, goodPass, newPass, f.codeFor(totp)))
	script.want(401, "GET", v1+"/networks", "")
}

func TestAB04_TokenLoad(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, totp, _ := f.enroll("boss")
	first, second := f.bearer(f.token(owner, totp, "", "network:read", "audit:read")), f.bearer(f.token(owner, totp, "", "network:read"))
	f.limited = true
	f.start()
	// The first request stands for 20, the export costs that much.
	if w := first.serve(httptest.NewRecorder(), v1+"/audit-events?format=ndjson"); w.Code != http.StatusOK {
		t.Fatalf("export = %d", w.Code)
	}
	for i := range 580 {
		if r := first.do("GET", v1+"/networks", ""); r.status != 200 {
			t.Fatalf("request %d of a token = %d", i+1, r.status)
		}
	}
	if r := first.want(429, "PATCH", v1+"/networks/x", `{}`); r.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// Neither another token nor the user pays for it.
	second.want(200, "GET", v1+"/networks", "")
	owner.want(200, "GET", v1+"/networks", "")
}
