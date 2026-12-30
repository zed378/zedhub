package httpapi_test

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// TestAB15_AuditAPI_ScopeMatrix holds the answer of every kind of caller for
// every scope (P3-10 section 2, ADR-210), for the list and the export, with a
// session and with an API token.
func TestAB15_AuditAPI_ScopeMatrix(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, ownerTOTP, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	gone := f.network(owner, "net-gone", "100.66.0.0/16")
	missing := mustID(t).String()

	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA), f.grant(store.RoleNetworkAdmin, gone))
	f.addUser("auditor-a", f.grant(store.RoleNetworkAuditor, netA), f.grant(store.RoleNetworkAuditor, gone))
	f.addUser("auditor-ab", f.grant(store.RoleNetworkAuditor, netA), f.grant(store.RoleNetworkAuditor, netB))
	f.addUser("mixed", f.grant(store.RoleNetworkAuditor, netA), f.grant(store.RoleMember, netB))
	f.addUser("auditor-gone", f.grant(store.RoleNetworkAuditor, gone))
	f.addUser("member-a", f.grant(store.RoleMember, netA))
	f.addUser("nobody")
	// A network is deleted without roles in it, so their holders lose them
	// first. That also ends their sessions, so everybody signs in afterwards.
	for _, item := range items(owner.want(200, "GET", v1+"/role-bindings?networkId="+gone, "")) {
		path := v1 + "/role-bindings/" + item["bindingId"].(string)
		owner.copy("If-Match", item["etag"].(string)).want(204, "DELETE", path, "")
	}
	etag := owner.want(200, "GET", v1+"/networks/"+gone, "").header.Get("ETag")
	owner.copy("If-Match", etag).want(204, "DELETE", v1+"/networks/"+gone, "")

	adminA, adminTOTP, _ := f.enroll("admin-a")
	auditorA, auditorAB, mixed := f.login("auditor-a"), f.login("auditor-ab"), f.login("mixed")
	const read = "audit:read"
	callers := []struct {
		name string
		b    *browser
		sees []string // networks with events for this caller; "" is the global scope
	}{
		{"owner", owner, []string{"", netA, netB, gone}},
		{"owner token", f.bearer(f.token(owner, ownerTOTP, "", read)), []string{"", netA, netB, gone}},
		{"owner token for A", f.bearer(f.token(owner, ownerTOTP, netA, read)), []string{netA}},
		{"admin of A", adminA, []string{netA}},
		{"admin token", f.bearer(f.token(adminA, adminTOTP, "", read)), []string{netA}},
		{"auditor of A", auditorA, []string{netA}},
		{"auditor token", f.bearer(f.token(auditorA, "", "", read)), []string{netA}},
		{"auditor of A and B", auditorAB, []string{netA, netB}},
		{"auditor token for B", f.bearer(f.token(auditorAB, "", netB, read)), []string{netB}},
		{"auditor of A, member of B", mixed, []string{netA}},
		{"auditor of the deleted network", f.login("auditor-gone"), nil},
		{"member", f.login("member-a"), nil},
		{"no role", f.login("nobody"), nil},
	}
	// The table itself says how many events each scope holds.
	count := map[string]int{}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, id := range []string{"", netA, netB, gone} {
		var arg any
		if id != "" {
			parsed, _ := store.ParseID(id)
			arg = parsed[:]
		}
		var n int
		if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE network_id IS ?`, arg).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("no event in scope %q", id)
		}
		count[id] = n
	}

	for _, c := range callers {
		has := map[string]bool{}
		for _, id := range c.sees {
			has[id] = true
		}
		for _, q := range []struct {
			name, query string
			scope       []string
			refused     int
		}{
			{"everything", "", c.sees, 403},
			{"A", "networkId=" + netA, []string{netA}, 404},
			{"B", "networkId=" + netB, []string{netB}, 404},
			{"deleted", "networkId=" + gone, []string{gone}, 404},
			{"missing", "networkId=" + missing, nil, 404},
			{"global", "scope=global", []string{""}, 403},
		} {
			want := 200
			switch {
			case len(c.sees) == 0:
				want = 403
			case q.name == "missing":
				// Only a caller with global access learns that nothing is there.
				if !has[""] {
					want = 404
				}
			case q.name != "everything" && !has[q.scope[0]]:
				want = q.refused
			}
			total := 0
			if want == 200 {
				for _, id := range q.scope {
					total += count[id]
				}
			}
			list := c.b.do("GET", auditPath+"?limit=200&"+q.query, "")
			rec, lines, end := c.b.export("&" + q.query)
			if list.status != want || rec.Code != want {
				t.Errorf("%s, %s: list %d, export %d, want %d", c.name, q.name, list.status, rec.Code, want)
				continue
			}
			if want != 200 {
				kind := map[int]string{403: "forbidden", 404: "not-found"}[want]
				if list.str("type") != "urn:zedhub:problem:"+kind || !strings.Contains(rec.Body.String(), "urn:zedhub:problem:"+kind) {
					t.Errorf("%s, %s: problem %q", c.name, q.name, list.str("type"))
				}
				continue
			}
			got := items(list)
			if len(got) != total || len(lines) != total || end == nil {
				t.Errorf("%s, %s: %d listed, %d exported, want %d", c.name, q.name, len(got), len(lines), total)
			}
			for _, e := range append(got, lines...) {
				id, _ := e["networkId"].(string)
				if !has[id] {
					t.Errorf("%s, %s: event of the scope %q", c.name, q.name, id)
				}
			}
		}
	}
}

// TestAB21_AuditAPI_NoSecretInErrorsOrEvents puts a marked value wherever a
// request or a stored row can carry one and looks for it in every answer and in
// the operational events.
func TestAB21_AuditAPI_NoSecretInErrorsOrEvents(t *testing.T) {
	const marker = "SYNTHETIC-SENTINEL"
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, secret, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.flood(netA, `{"toState":"disabled","token":"`+marker+`","`+marker+`":1}`, 3)
	f.seen.Reset()
	scan := func(what string) {
		t.Helper()
		all := f.seen.String() + strings.Join(f.events.events, "\n")
		for name, bad := range map[string]string{
			"marker": marker, "password": goodPass, "TOTP secret": secret, "CSRF token": owner.csrf, "session": owner.cookies["__Host-zedhub_session"],
			"SQL": "SELECT", "table": "no such table",
		} {
			if bad == "" {
				t.Fatalf("no %s to look for", name)
			}
			if strings.Contains(strings.ToLower(all), strings.ToLower(bad)) {
				t.Errorf("%s: %s appears in an answer or an event", what, name)
			}
		}
	}

	for _, key := range []string{"actor", "action", "targetType", "targetId", "networkId", "scope", "order", "format", "limit", "cursor", "from", "to", marker} {
		status := 400
		if key == "actor" || key == "targetType" {
			status = 200 // Free text that matches no event.
		}
		for _, format := range []string{"", "&format=ndjson"} {
			if key == "format" && format != "" {
				continue
			}
			rec := owner.serve(httptest.NewRecorder(), auditPath+"?"+url.Values{key: {marker}}.Encode()+format)
			if rec.Code != status {
				t.Errorf("%s%s = %d, want %d", key, format, rec.Code, status)
			}
			f.seen.Write(rec.Body.Bytes())
		}
	}
	owner.want(200, "GET", auditPath, "")
	rec, lines, _ := owner.export("&networkId=" + netA)
	if len(lines) < 3 {
		t.Fatalf("%d lines", len(lines))
	}
	f.seen.Write(rec.Body.Bytes())
	both := owner.copy("Authorization", "Bearer "+marker)
	both.want(400, "GET", auditPath, "")
	forged := f.browser()
	forged.header.Set("Authorization", "Bearer "+marker)
	forged.want(401, "GET", auditPath, "")
	scan("queries")

	// A fault of the database says nothing about the database.
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(t.Context(), `ALTER TABLE audit_events RENAME TO moved`); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{"?actor=" + marker, "?format=ndjson&actor=" + marker} {
		rec := owner.serve(httptest.NewRecorder(), auditPath+query)
		f.seen.Write(rec.Body.Bytes())
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != 500 || body["type"] != "urn:zedhub:problem:internal" {
			t.Errorf("%s = %d %v", query, rec.Code, body["type"])
		}
	}
	scan("database fault")
}
