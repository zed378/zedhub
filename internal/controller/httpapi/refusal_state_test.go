package httpapi_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (f *fixture) auditInput(action, target string) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: action, TargetType: target, Outcome: "success", OccurredAt: f.now.Unix()}
}

// bindingOf returns the binding of a user in one network.
func (f *fixture) bindingOf(owner *browser, userID store.ID, networkID string) store.ID {
	f.t.Helper()
	for _, b := range items(owner.want(200, "GET", v1+"/role-bindings?networkId="+networkID, "")) {
		if b["userId"] == userID.String() {
			id, err := store.ParseID(b["bindingId"].(string))
			if err != nil {
				f.t.Fatal(err)
			}
			return id
		}
	}
	f.t.Fatalf("no binding of %s in %s", userID, networkID)
	return store.ID{}
}

func (f *fixture) revoke(binding store.ID) {
	f.t.Helper()
	if err := f.db.RevokeRole(context.Background(), store.RevokeRoleParams{BindingID: binding, NowUnix: f.now.Unix(),
		Audit: f.auditInput(store.AuditActionRoleRevoke, "role_binding")}); err != nil {
		f.t.Fatal(err)
	}
}

// TestAB15_RefusalsChangeNoRow compares every table. The clock stands still, so
// the refresh of a session once a minute (P3-02) does not fall into a request.
func TestAB15_RefusalsChangeNoRow(t *testing.T) {
	f := newFixture(t)
	f.limited = true
	f.start()
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor")
	noCSRF := owner.copy()
	noCSRF.csrf = ""
	stale := owner.copy("If-Match", `"`+strings.Repeat("A", 43)+`"`)

	before := allDBRows(t, f)
	if len(before["sessions"]) == 0 || len(before["audit_events"]) == 0 {
		t.Fatal("the comparison would miss the sessions or the audit events")
	}
	same := func(what string) {
		t.Helper()
		for table, rows := range allDBRows(t, f) {
			if !reflect.DeepEqual(rows, before[table]) {
				t.Errorf("%s changed the table %s", what, table)
			}
		}
	}
	for _, tc := range []struct {
		name               string
		b                  *browser
		status             int
		method, path, body string
	}{
		{"bad filter", owner, 400, "GET", auditPath + "?limit=0", ""},
		{"bad body", owner, 400, "POST", v1 + "/networks", `{"name":""}`},
		{"no session", f.browser(), 401, "GET", auditPath, ""},
		{"no session for a change", f.browser(), 401, "DELETE", v1 + "/networks/" + netA, ""},
		{"no role", auditor, 403, "POST", v1 + "/networks", `{"name":"x","ipv4Prefix":"100.66.0.0/16"}`},
		{"no CSRF token", noCSRF, 403, "POST", v1 + "/networks", `{"name":"x","ipv4Prefix":"100.66.0.0/16"}`},
		{"hidden network", auditor, 404, "GET", v1 + "/networks/" + netB, ""},
		{"change in a hidden network", auditor, 404, "PATCH", v1 + "/networks/" + netB, `{"name":"x"}`},
		{"taken name", owner, 409, "POST", v1 + "/networks", `{"name":"net-a","ipv4Prefix":"100.66.0.0/16"}`},
		{"old ETag", stale, 412, "PATCH", v1 + "/networks/" + netA, `{"name":"x"}`},
		{"no ETag", owner, 428, "PATCH", v1 + "/networks/" + netA, `{"name":"x"}`},
	} {
		tc.b.want(tc.status, tc.method, tc.path, tc.body)
		same(tc.name)
	}
	for i := 0; auditor.do("GET", auditPath, "").status != 429; i++ {
		if i > 10_000 {
			t.Fatal("the load limit never answered")
		}
	}
	same("reading up to the limit")
	auditor.want(429, "GET", auditPath, "")
	same("the load limit")
}

// TestAB15_AuditAPI_CursorAfterRoleChange: a cursor carries no permission, so an
// old one shows what the caller may read now (P3-10 section 14).
func TestAB15_AuditAPI_CursorAfterRoleChange(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	userID := f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA), f.grant(store.RoleNetworkAuditor, netB))
	auditor := f.login("auditor")
	f.now = f.now.Add(time.Second)
	f.flood(netA, `{}`, 5)
	f.flood(netB, `{}`, 5)

	const query = auditPath + "?action=node.disable&limit="
	next := "&cursor=" + auditor.want(200, "GET", query+"1", "").str("nextCursor")
	networks := func() map[any]int {
		t.Helper()
		seen := map[any]int{}
		for _, e := range items(auditor.want(200, "GET", query+"200"+next, "")) {
			seen[e["networkId"]]++
		}
		return seen
	}
	if seen := networks(); seen[netA]+seen[netB] != 9 || seen[netB] < 4 {
		t.Fatalf("before the change the next page has %v", seen)
	}

	bindingA, bindingB := f.bindingOf(owner, userID, netA), f.bindingOf(owner, userID, netB)
	f.revoke(bindingB)
	auditor.want(401, "GET", query+"200"+next, "")
	auditor = f.login("auditor")
	if seen := networks(); seen[netB] != 0 || seen[netA] < 4 {
		t.Errorf("after losing B the old cursor gives %v", seen)
	}

	owner.want(201, "POST", v1+"/role-bindings", `{"userId":"`+userID.String()+`","role":"network-auditor","networkId":"`+netB+`"}`)
	auditor.want(401, "GET", query+"200"+next, "")
	auditor = f.login("auditor")
	if seen := networks(); seen[netA]+seen[netB] != 9 {
		t.Errorf("after getting B back the old cursor gives %v", seen)
	}

	f.revoke(bindingA)
	f.revoke(f.bindingOf(owner, userID, netB))
	auditor = f.login("auditor")
	auditor.want(403, "GET", query+"200"+next, "")
}

// TestAB15_AuditAPI_ExportStopsAtRevocation takes the role away between two batches.
func TestAB15_AuditAPI_ExportStopsAtRevocation(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	userID := f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor")
	f.flood(netA, `{}`, 450)
	binding := f.bindingOf(owner, userID, netA)

	w := &hookWriter{ResponseRecorder: httptest.NewRecorder(), after: func() { f.revoke(binding) }}
	auditor.serveTo(w, auditPath+"?format=ndjson")
	if body := w.Body.String(); strings.Count(body, "\n") != store.MaxPageLimit || strings.Contains(body, `"end"`) {
		t.Errorf("%d lines after the revocation, end line there: %t", strings.Count(body, "\n"), strings.Contains(body, `"end"`))
	}
	auditor.want(401, "GET", auditPath, "")
	if _, _, end := owner.export(""); end == nil {
		t.Error("the broken export kept its place")
	}
}

// TestAB04_AuditQueryStopsWhenTheClientLeaves cancels while SQLite reads. The
// filter matches nothing, so the query has to look at every event.
func TestAB04_AuditQueryStopsWhenTheClientLeaves(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	f.flood(f.network(owner, "net-a", "100.64.0.0/16"), `{}`, 30_000)
	query := func(ctx context.Context) (time.Duration, error) {
		start := time.Now()
		_, err := f.db.QueryAuditEvents(ctx, store.AuditQuery{Actor: "nobody"})
		return time.Since(start), err
	}
	whole, err := query(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// A busy machine can delay one try, so one early end of three is enough.
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(t.Context(), whole/10)
		took, err := query(ctx)
		cancel()
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a canceled query ended with %v", err)
		}
		if took < whole/2 {
			return
		}
		if try == 3 {
			t.Fatalf("canceled queries took %v, the whole one %v", took, whole)
		}
	}
}

// TestAB25_ResetNeedsANewSecondFactor: after a reset the password alone gives an
// owner no session, and the old secret and recovery codes are worth nothing.
func TestAB25_ResetNeedsANewSecondFactor(t *testing.T) {
	f := newFixture(t)
	id := f.addUser("boss", ownerGrant)
	old, oldSecret, codes := f.enroll("boss")
	f.now = f.now.Add(2 * time.Minute)
	if err := f.db.ResetTOTP(context.Background(), store.UserActionParams{UserID: id, NowUnix: f.now.Unix(),
		Audit: f.auditInput(store.AuditActionTOTPReset, "user")}); err != nil {
		t.Fatal(err)
	}
	old.want(401, "GET", v1+"/me", "")

	b := f.browser()
	if r := b.want(200, "POST", v1+"/auth/login", loginBody("boss", goodPass)); r.str("status") != "totp_enrollment_required" {
		t.Fatalf("status after the reset = %q", r.str("status"))
	}
	b.want(401, "GET", v1+"/me", "")
	b.want(401, "POST", v1+"/auth/totp", `{"code":"`+f.codeFor(oldSecret)+`"}`)
	b.want(401, "POST", v1+"/auth/totp", `{"recoveryCode":"`+codes[0].(string)+`"}`)

	fresh, secret, _ := f.enroll("boss")
	if secret == oldSecret {
		t.Error("the new enrollment gave the old secret")
	}
	fresh.want(200, "GET", v1+"/me", "")
}
