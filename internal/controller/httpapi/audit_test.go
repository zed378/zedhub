package httpapi_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
)

const auditPath = v1 + "/audit-events"

// flood writes n events of one network straight into the table.
func (f *fixture) flood(networkID, metadata string, n int) {
	f.t.Helper()
	id, err := store.ParseID(networkID)
	if err != nil {
		f.t.Fatal(err)
	}
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(context.Background(), `
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO audit_events SELECT randomblob(16), ?, 'test', 'node.disable', 'node', NULL, 'success', ?, ? FROM n`,
		n, id[:], metadata, f.now.Unix()); err != nil {
		f.t.Fatal(err)
	}
}

// export returns the lines of an export apart from the last one.
func (b *browser) export(query string) (*httptest.ResponseRecorder, []map[string]any, map[string]any) {
	b.f.t.Helper()
	rec := b.serve(httptest.NewRecorder(), auditPath+"?format=ndjson"+query)
	if rec.Code != 200 {
		return rec, nil, nil
	}
	var lines []map[string]any
	for line := range strings.Lines(rec.Body.String()) {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil || !strings.HasSuffix(line, "\n") {
			b.f.t.Fatalf("line %q: %v", line, err)
		}
		lines = append(lines, v)
	}
	last := lines[len(lines)-1]
	if last["end"] != true {
		return rec, lines, nil
	}
	return rec, lines[:len(lines)-1], last
}

func (b *browser) serve(w *httptest.ResponseRecorder, path string) *httptest.ResponseRecorder {
	b.serveTo(w, path)
	return w
}

func (b *browser) serveTo(w http.ResponseWriter, path string) {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if b.ctx != nil {
		req = req.WithContext(b.ctx)
	}
	for k, v := range b.header {
		req.Header[k] = v
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	b.f.api.ServeHTTP(w, req)
}

func items(r reply) []map[string]any {
	var out []map[string]any
	for _, v := range r.body["items"].([]any) {
		out = append(out, v.(map[string]any))
	}
	return out
}

func TestAuditAPI_Contract(t *testing.T) {
	f := newFixture(t)
	bossID := f.addUser("boss", ownerGrant).String()
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	node := f.node(owner, netA, "node-1", 1)
	owner.want(200, "POST", v1+"/networks/"+netA+"/nodes/"+node+"/disable", "")

	got := items(owner.want(200, "GET", auditPath+"?networkId="+netA+"&action=node.disable&targetType=node&targetId="+node+"&actor=user:"+bossID, ""))
	if len(got) != 1 {
		t.Fatalf("%d events, want 1", len(got))
	}
	keys := []string{}
	for k := range got[0] {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"action", "actor", "eventId", "metadata", "networkId", "occurredAt", "outcome", "targetId", "targetType"}; !slices.Equal(keys, want) {
		t.Errorf("fields %q", keys)
	}
	if e := got[0]; e["networkId"] != netA || e["targetId"] != node || e["outcome"] != "success" ||
		e["occurredAt"] != "2027-01-15T08:00:00Z" || e["metadata"].(map[string]any)["toState"] != "disabled" {
		t.Errorf("event %v", e)
	}
	for _, e := range items(owner.want(200, "GET", auditPath+"?scope=global", "")) {
		if e["networkId"] != nil {
			t.Errorf("global list has %v", e)
		}
	}
	if n := len(items(owner.want(200, "GET", auditPath+"?from=2027-01-15T08:00:01Z", ""))); n != 0 {
		t.Errorf("%d events of the future", n)
	}

	// Pages give the same list as one request, without a total.
	all := items(owner.want(200, "GET", auditPath+"?limit=200", ""))
	var paged []map[string]any
	cursor := ""
	for {
		r := owner.want(200, "GET", auditPath+"?limit=2"+cursor, "")
		if _, ok := r.body["total"]; ok {
			t.Fatal("the answer has a total")
		}
		paged = append(paged, items(r)...)
		if r.str("nextCursor") == "" {
			break
		}
		cursor = "&cursor=" + r.str("nextCursor")
	}
	a, _ := json.Marshal(all)
	if b, _ := json.Marshal(paged); string(a) != string(b) {
		t.Errorf("pages give %d events, one request %d", len(paged), len(all))
	}
	before := f.auditCount()
	owner.want(200, "GET", auditPath, "")
	if f.auditCount() != before {
		t.Error("reading wrote an event")
	}
}

func TestAB04_AuditAPI_QueryBounds(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	for _, query := range []string{
		"x=1", "limit=0", "limit=-1", "limit=1&limit=2", "actor=", "actor=%00", "actor=" + strings.Repeat("a", 129), "targetType=%0a",
		"action=node.vanish", "action=node.*", "targetId=1", "targetId=" + strings.ToUpper("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), "networkId=x",
		"scope=all", "scope=global&networkId=" + netA, "order=up", "format=csv", "format=ndjson&limit=5",
		"from=2027-01-15", "from=2027-01-15T08:00:00%2B00:00", "from=2027-01-15T08:00:00.5Z",
		"from=2027-01-15T08:00:00Z&to=2027-01-15T08:00:00Z", "cursor=abc", "cursor=abc.def", "%zz",
	} {
		if r := owner.want(400, "GET", auditPath+"?"+query, ""); r.str("type") != "urn:zedhub:problem:invalid-query" {
			t.Errorf("%s: %s", query, r.str("type"))
		}
	}
	owner.want(200, "GET", auditPath+"?from=2027-01-15T07:59:59Z&to=2027-01-15T08:00:01Z&order=asc&format=json", "")
}

func TestAB15_AuditAPI_CursorIsBound(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("other", ownerGrant)
	other, _, _ := f.enroll("other")
	cursor := "&cursor=" + owner.want(200, "GET", auditPath+"?limit=1&order=asc", "").str("nextCursor")
	owner.want(200, "GET", auditPath+"?limit=5&order=asc"+cursor, "")
	other.want(400, "GET", auditPath+"?limit=1&order=asc"+cursor, "")
	for _, query := range []string{"limit=1", "order=desc", "order=asc&networkId=" + netA, "order=asc&scope=global", "order=asc&action=node.disable", "order=asc&from=2027-01-15T08:00:00Z"} {
		owner.want(400, "GET", auditPath+"?"+query+cursor, "")
	}
	f.start()
	owner.want(400, "GET", auditPath+"?limit=1&order=asc"+cursor, "")
}

func TestAB21_AuditAPI_HidesUnlistedMetadata(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.flood(netA, `{"toState":"disabled","password":"SYNTHETIC_SENTINEL"}`, 1)
	list := items(owner.want(200, "GET", auditPath+"?action=node.disable", ""))
	_, exported, end := owner.export("&action=node.disable")
	if len(list) != 1 || len(exported) != 1 || end == nil {
		t.Fatalf("%d listed, %d exported", len(list), len(exported))
	}
	a, _ := json.Marshal(list)
	b, _ := json.Marshal(exported)
	if string(a) != string(b) || strings.Contains(string(a), "SENTINEL") || strings.Contains(string(a), "password") || !strings.Contains(string(a), `"toState":"disabled"`) {
		t.Errorf("list %s, export %s", a, b)
	}
}

func TestAuditAPI_Export(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor")
	f.flood(netA, `{"toState":"disabled"}`, 450)

	rec, lines, end := owner.export("&networkId=" + netA + "&order=asc")
	if len(lines) != 452 || end == nil || end["truncated"] != false || end["nextCursor"] != nil {
		t.Fatalf("%d lines, end %v", len(lines), end)
	}
	if h := rec.Header(); h.Get("Content-Type") != "application/x-ndjson" || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment;") ||
		h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers %v", h)
	}
	if _, lines, _ := auditor.export(""); len(lines) != 452 {
		t.Errorf("an auditor exports %d events of the network, want 452", len(lines))
	}
	if rec, _, _ := auditor.export("&scope=global"); rec.Code != 403 {
		t.Errorf("an auditor exports global events: %d", rec.Code)
	}

	// The limit on rows ends with a cursor that goes on without a gap.
	_, whole, _ := owner.export("&networkId=" + netA)
	httpapi.SetMaxExportRows(t, 400)
	_, first, end := owner.export("&networkId=" + netA)
	if len(first) != 400 || end["truncated"] != true {
		t.Fatalf("%d lines, end %v", len(first), end)
	}
	_, rest, end := owner.export("&networkId=" + netA + "&cursor=" + end["nextCursor"].(string))
	if len(rest) != 52 || end["truncated"] != false || !reflect.DeepEqual(append(first, rest...), whole) {
		t.Errorf("the rest has %d lines, end %v", len(rest), end)
	}
}

// hookWriter calls after when the first part of the body was written.
type hookWriter struct {
	*httptest.ResponseRecorder
	after func()
}

func (w *hookWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	if w.after != nil {
		after := w.after
		w.after = nil
		after()
	}
	return n, err
}

func TestAB15_AuditAPI_ExportEndsWithTheRole(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	userID := f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor")
	f.flood(netA, `{}`, 450)
	run := func(b *browser, after func()) string {
		w := &hookWriter{ResponseRecorder: httptest.NewRecorder(), after: after}
		b.serveTo(w, auditPath+"?format=ndjson")
		return w.Body.String()
	}
	check := func(what, body string) {
		t.Helper()
		if strings.Count(body, "\n") != store.MaxPageLimit || strings.Contains(body, `"end"`) {
			t.Errorf("%s: %d lines, last line there: %t", what, strings.Count(body, "\n"), strings.Contains(body, `"end"`))
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	gone := owner.copy()
	gone.ctx = ctx
	check("client left", run(gone, cancel))
	check("account disabled", run(auditor, func() {
		if _, err := f.db.SetUserState(t.Context(), store.SetUserStateParams{UserID: userID, State: store.UserStateDisabled, NowUnix: f.now.Unix(),
			Audit: store.AuditInput{Actor: "test", Action: store.AuditActionUserDisable, TargetType: "user", Outcome: "success", OccurredAt: f.now.Unix()}}); err != nil {
			t.Error(err)
		}
	}))
	if !slices.Contains(f.events.events, "audit_events_export failure") {
		t.Error("no operational event for an export that broke off")
	}
	// Both gave their place back.
	if _, _, end := owner.export(""); end == nil {
		t.Error("the next export is not complete")
	}
}

func TestAB04_AuditAPI_ExportLimits(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	f.addUser("second", ownerGrant)
	second, _, _ := f.enroll("second")
	f.addUser("third", ownerGrant)
	third, _, _ := f.enroll("third")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.flood(netA, `{}`, 1)
	during := func(b *browser, do func()) {
		t.Helper()
		called := false
		b.serveTo(&hookWriter{ResponseRecorder: httptest.NewRecorder(), after: func() { called = true; do() }}, auditPath+"?format=ndjson")
		if !called {
			t.Error("an export wrote nothing")
		}
	}
	busy := func(b *browser) {
		t.Helper()
		if r := b.want(429, "GET", auditPath+"?format=ndjson", ""); r.header.Get("Retry-After") == "" {
			t.Error("no Retry-After")
		}
	}
	during(owner, func() {
		busy(owner)
		owner.want(200, "GET", auditPath, "")
		during(second, func() { busy(third) })
	})
	if rec, _, _ := third.export(""); rec.Code != 200 {
		t.Errorf("a free place: %d", rec.Code)
	}

	// An export costs as much as twenty reads.
	f.limited = true
	f.start()
	n := 0
	for ; n < 10; n++ {
		if rec, _, _ := owner.export(""); rec.Code == 429 {
			break
		}
	}
	if n != 6 {
		t.Errorf("%d exports in one minute, want 6", n)
	}
}

func FuzzAuditQuery(f *testing.F) {
	for _, q := range []string{"", "scope=global", "action=node.disable&from=2027-01-15T08:00:00Z", "actor=a&order=asc&format=ndjson", "cursor=a.b", "targetId=%00", "%zz"} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		q, err := httpapi.ParseAuditQuery(raw)
		if err != nil {
			return
		}
		v, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal("a broken query was accepted")
		}
		if q.Actor != v.Get("actor") || q.Action != v.Get("action") || q.TargetType != v.Get("targetType") ||
			(q.Action != "" && !store.IsAuditAction(q.Action)) || len(q.Actor) > 128 || len(q.TargetType) > 128 ||
			(q.Global && q.NetworkID != nil) || (q.From != nil && q.To != nil && *q.From >= *q.To) || q.Page.Cursor != "" {
			t.Fatalf("%q gave %+v", raw, q)
		}
	})
}

func TestAB15_AuditAPI_NeedsALiveSession(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	idle, loggedOut, halfway := f.login("auditor"), f.login("auditor"), f.browser()
	stolen := loggedOut.copy()
	loggedOut.want(204, "POST", v1+"/auth/logout", `{}`)
	f.now = f.now.Add(29 * time.Minute)
	halfway.want(200, "POST", v1+"/auth/login", loginBody("boss", goodPass))
	halfway.cookies["__Host-zedhub_session"] = halfway.cookies["__Host-zedhub_login"]
	f.now = f.now.Add(time.Minute)
	before := f.auditCount()
	for name, b := range map[string]*browser{"no cookie": f.browser(), "idle too long": idle, "logged out": stolen, "password only": halfway} {
		for _, query := range []string{"", "?format=ndjson", "?networkId=" + netA} {
			if r := b.copy().plain("GET", auditPath+query, ""); r.status != 401 || r.body["items"] != nil {
				t.Errorf("%s %q: %d", name, query, r.status)
			}
		}
	}
	if f.auditCount() != before {
		t.Error("a refused request wrote an event")
	}
}

// A user can have roles in two networks. The admin of one of them learns
// nothing about the other and nothing about the account itself.
func TestAB15_AuditAPI_SharedUser(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	admin, _, _ := f.enroll("admin-a")
	shared := f.addUser("shared", f.grant(store.RoleMember, netA), f.grant(store.RoleNetworkAuditor, netB)).String()
	f.login("shared")

	about := func(b *browser, query string) (grants, account int) {
		t.Helper()
		for _, e := range items(b.want(200, "GET", auditPath+"?limit=200"+query, "")) {
			if b == admin && e["networkId"] != netA {
				t.Errorf("the admin of A reads %v", e)
			}
			raw, _ := json.Marshal(e)
			switch {
			case !strings.Contains(string(raw), shared):
			case e["targetType"] == "role_binding":
				grants++
			default:
				account++
			}
		}
		return grants, account
	}
	if grants, account := about(owner, ""); grants != 2 || account == 0 {
		t.Fatalf("the owner reads %d grants and %d account events", grants, account)
	}
	if grants, account := about(admin, ""); grants != 1 || account != 0 {
		t.Errorf("the admin of A reads %d grants and %d account events", grants, account)
	}
	admin.want(404, "GET", auditPath+"?networkId="+netB, "")
	admin.want(403, "GET", auditPath+"?scope=global", "")

	r := admin.want(200, "GET", auditPath+"?limit=200", "")
	if _, ok := r.body["nextCursor"]; ok {
		t.Error("the last page has a cursor")
	}
}
