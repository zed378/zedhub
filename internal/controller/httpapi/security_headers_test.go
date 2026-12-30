package httpapi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
)

const auditDownload = "GET /audit-events?format=ndjson"

var strongETag = regexp.MustCompile(`^"[^"\s]+"$`)

func checkAPIHeaders(t *testing.T, route string, r reply) {
	t.Helper()
	// Header.Get alone misses a conflicting second value (PG-57).
	want := func(name, value string) {
		t.Helper()
		got := r.header.Values(name)
		if len(got) != 1 || got[0] != value {
			t.Errorf("%s (%d): %s = %q, want %q", route, r.status, name, got, value)
		}
	}
	want("Cache-Control", "no-store")
	want("X-Content-Type-Options", "nosniff")
	want("X-Frame-Options", "DENY")
	want("Referrer-Policy", "no-referrer")
	want("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

	if r.status >= 400 {
		want("Content-Type", "application/problem+json")
		if len(r.header.Values("Content-Disposition")) != 0 {
			t.Errorf("%s (%d): problem sent as a download", route, r.status)
		}
		switch r.status {
		case 429, 503:
			seconds, err := strconv.Atoi(r.header.Get("Retry-After"))
			if err != nil || seconds <= 0 || len(r.header.Values("Retry-After")) != 1 {
				t.Errorf("%s (%d): want one positive Retry-After in seconds", route, r.status)
			}
		}
		return
	}
	switch {
	case r.status == 204:
		if len(r.header.Values("Content-Type")) != 0 {
			t.Errorf("%s: 204 has a Content-Type", route)
		}
	case route == auditDownload:
		want("Content-Type", "application/x-ndjson")
		want("Content-Disposition", `attachment; filename="zedhub-audit-events.ndjson"`)
	default:
		want("Content-Type", "application/json")
	}

	switch route {
	case "GET /networks/{net}", "POST /networks", "PATCH /networks/{net}",
		"GET /dns/settings", "PUT /dns/settings", "GET /networks/{net}/dns", "PUT /networks/{net}/dns",
		"GET /networks/{net}/policy", "PUT /networks/{net}/policy",
		"GET /networks/{net}/tags/{tag}", "POST /networks/{net}/tags", "PATCH /networks/{net}/tags/{tag}",
		"GET /users/{user}", "POST /users", "PATCH /users/{user}",
		"POST /role-bindings", "POST /relays", "PATCH /relays/{relay}":
		if tags := r.header.Values("ETag"); len(tags) != 1 || !strongETag.MatchString(tags[0]) {
			t.Errorf("%s: want one strong ETag", route)
		}
	case "POST /auth/login", "POST /auth/totp", "POST /auth/enroll/confirm", "POST /me/totp/confirm",
		"POST /auth/logout", "POST /me/password":
		// browser.do checks attributes, but a missing Set-Cookie would escape it.
		res := http.Response{Header: r.header}
		for _, c := range res.Cookies() {
			if c.Name == "__Host-zedhub_session" {
				if r.status == 204 && c.MaxAge < 0 && c.Value == "" || r.status == 200 && c.MaxAge > 0 && c.Value != "" {
					return
				}
			}
		}
		t.Errorf("%s: session cookie not set or cleared as required", route)
	}
}

func TestAPI_SecurityHeadersRouteMatrix(t *testing.T) {
	var covered []string
	check := func(route string, status int, b *browser, body string, ids ...string) reply {
		t.Helper()
		method, path := routeRequest(t, route, ids...)
		guest, refused := b.f.browser(), 401
		if strings.HasPrefix(route, "POST /auth/") {
			// Login steps need no session. A foreign origin must still be refused.
			guest.header.Set("Origin", "null")
			refused = 403
		}
		checkAPIHeaders(t, route, guest.want(refused, method, path, ""))
		before := b.f.seen.Len()
		r := b.want(status, method, path, body)
		if status == 204 && b.f.seen.Len() != before {
			t.Errorf("%s: 204 has a body", route)
		}
		checkAPIHeaders(t, route, r)
		covered = append(covered, route)
		return r
	}
	for _, tc := range mutationRoutes(newFixture(t)) {
		tc.run(func(b *browser, body string, ids ...string) reply {
			return check(tc.route, tc.status, b, body, ids...)
		})
	}

	f := newFixture(t)
	user := f.addUser("boss", ownerGrant).String()
	owner, secret, _ := f.enroll("boss")
	net := f.network(owner, "net-a", "100.64.0.0/16")
	node := f.node(owner, net, "gate", 1)
	const prefix = "192.0.2.0/24"
	f.advertiseRoutes(net, node, prefix)
	route := f.routeID(owner, net, node, prefix)
	exit := f.offerExit(owner, net, node)
	tag := owner.want(201, "POST", v1+"/networks/"+net+"/tags", `{"name":"web"}`).str("tagId")
	token := f.token(owner, secret, net, "network:read").str("tokenId")
	get := func(path string, ids ...string) { check("GET "+path, 200, owner, "", ids...) }
	get("/me")
	get("/networks")
	get("/networks/{net}", net)
	get("/dns/settings")
	get("/networks/{net}/dns", net)
	get("/networks/{net}/policy", net)
	get("/networks/{net}/policy/revisions", net)
	get("/networks/{net}/routes", net)
	get("/networks/{net}/routes/{route}", net, route)
	get("/networks/{net}/exits", net)
	get("/networks/{net}/exits/{exit}", net, exit)
	get("/networks/{net}/nodes", net)
	get("/networks/{net}/nodes/{node}", net, node)
	get("/networks/{net}/tags", net)
	get("/networks/{net}/tags/{tag}", net, tag)
	get("/networks/{net}/preauth-keys", net)
	get("/users")
	get("/users/{user}", user)
	get("/role-bindings")
	get("/relays")
	get("/api-tokens")
	get("/api-tokens/{token}", token)
	get("/audit-events")
	get("/health")
	api := f.api.(*httpapi.API)
	checkRouteCoverage(t, api.Routes(), covered)

	const download = auditPath + "?format=ndjson"
	checkAPIHeaders(t, auditDownload, f.browser().want(401, "GET", download, ""))
	res := owner.serve(httptest.NewRecorder(), download).Result()
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != 200 {
		t.Fatalf("%s = %d, want 200", auditDownload, res.StatusCode)
	}
	checkAPIHeaders(t, auditDownload, reply{status: res.StatusCode, header: res.Header})

	bad := f.browser().copy("Authorization", "Bearer invalid").want(401, "GET", auditPath, "")
	checkAPIHeaders(t, "GET /audit-events", bad)
	if bad.header.Get("WWW-Authenticate") != "Bearer" {
		t.Error("invalid token: want WWW-Authenticate: Bearer")
	}
	wrongMethod := owner.want(405, "GET", v1+"/auth/login", "")
	checkAPIHeaders(t, "GET /auth/login", wrongMethod)
	if wrongMethod.header.Get("Allow") != "POST" {
		t.Error("GET /auth/login: want Allow: POST")
	}
	release := api.HoldPolicyChecks()
	defer release()
	limited := owner.want(429, "POST", v1+"/networks/"+net+"/policy/validate", emptyPolicy)
	checkAPIHeaders(t, "POST /networks/{net}/policy/validate", limited)
	late := owner.copy()
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	late.ctx = ctx
	checkAPIHeaders(t, "GET /audit-events", late.want(503, "GET", auditPath, ""))
}
