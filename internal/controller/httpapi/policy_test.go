package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
)

const emptyPolicy = `{"version":1,"groups":[],"allow":[],"tests":[]}`

func echoPolicy(from, to string) string {
	return fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, from, to)
}

func firstPolicyError(r reply) map[string]any {
	errs, _ := r.body["errors"].([]any)
	if len(errs) == 0 {
		return nil
	}
	e, _ := errs[0].(map[string]any)
	return e
}

func canonicalJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPolicyPreconditions(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	path := v1 + "/networks/" + netA + "/policy"
	tag := owner.want(200, "GET", path, "").header.Get("ETag")

	owner.want(428, "PUT", path, emptyPolicy)
	for _, bad := range []string{"*", "W/" + tag, strings.Trim(tag, `"`), tag + "," + tag, `""`, "", `"not-a-tag"`} {
		owner.copy("If-Match", bad).want(400, "PUT", path, emptyPolicy)
	}
	owner.copy("If-Match", tag, "If-Match", tag).want(400, "PUT", path, emptyPolicy)

	put := owner.copy("If-Match", tag).want(200, "PUT", path, emptyPolicy)
	next := put.header.Get("ETag")
	if next == "" || next == tag {
		t.Fatalf("PUT ETag = %q, want a new tag (was %q)", next, tag)
	}
	if got := owner.want(200, "GET", path, "").header.Get("ETag"); got != next {
		t.Fatalf("GET ETag = %q, want %q", got, next)
	}
	owner.copy("If-Match", tag).want(412, "PUT", path, echoPolicy(n1, n2))

	// Use distinct valid documents so the two writers compete for the same revision.
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		counts = map[int]int{}
		winner string
	)
	for _, body := range []string{echoPolicy(n1, n2), echoPolicy(n2, n1)} {
		b := owner.copy("If-Match", next)
		wg.Go(func() {
			r := b.plain("PUT", path, body)
			mu.Lock()
			defer mu.Unlock()
			counts[r.status]++
			if r.status == 200 {
				winner = r.header.Get("ETag")
			}
		})
	}
	wg.Wait()
	if counts[200] != 1 || counts[412] != 1 || len(counts) != 2 {
		t.Fatalf("parallel PUT statuses = %v, want one 200 and one 412", counts)
	}
	if got := owner.want(200, "GET", path, "").header.Get("ETag"); got != winner || winner == next {
		t.Fatalf("GET ETag = %q after parallel PUT, winner = %q, previous = %q", got, winner, next)
	}
}

func TestPolicyValidatePublishParity(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	missingID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	path := v1 + "/networks/" + netA + "/policy"
	tag := owner.want(200, "GET", path, "").header.Get("ETag")
	writer := owner.copy("If-Match", tag)

	tcpDoc := fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`,
		n1, n2,
	)
	failingTestDoc := fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[{"source":"node:%s","destination":"node:%s","protocol":"echo","destinationPort":"none","expect":"allow"},{"source":"node:%s","destination":"node:%s","protocol":"echo","destinationPort":"none","expect":"allow"}]}`,
		n1, n2, n1, n2, n2, n1,
	)

	cases := []struct {
		name      string
		body      string
		status    int
		probType  string
		code      string
		pointer   string
		assertion bool
	}{
		{"unknown node", echoPolicy(n1, missingID.String()), 422, "urn:zedhub:problem:invalid-policy", "unresolvedSelector", "/allow/0/destinations/0", false},
		{"unknown field", `{"version":1,"groups":[],"allow":[],"tests":[],"extra":1}`, 400, "urn:zedhub:problem:invalid-policy", "unknownField", "", false},
		{"duplicate field", `{"version":1,"version":1,"groups":[],"allow":[],"tests":[]}`, 400, "urn:zedhub:problem:invalid-policy", "duplicateField", "/version", false},
		{"version 2", `{"version":2,"groups":[],"allow":[],"tests":[]}`, 422, "urn:zedhub:problem:invalid-policy", "unsupportedVersion", "/version", false},
		{"failing test", failingTestDoc, 422, "urn:zedhub:problem:policy-assertion", "assertionFailed", "/tests/1/expect", true},
		// Keep the valid case last so every failure shares the same unmutated revision.
		{"valid tcp", tcpDoc, 200, "", "", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			val := owner.do("POST", path+"/validate", tc.body)
			pub := writer.do("PUT", path, tc.body)
			if val.status != tc.status || pub.status != tc.status {
				t.Fatalf("status validate=%d put=%d, want %d", val.status, pub.status, tc.status)
			}
			if val.str("type") != tc.probType || pub.str("type") != tc.probType {
				t.Fatalf("type validate=%q put=%q, want %q", val.str("type"), pub.str("type"), tc.probType)
			}
			if tc.status == 200 {
				if val.body["valid"] != true {
					t.Fatalf("validate valid = %v, want true", val.body["valid"])
				}
				return
			}
			ve, pe := firstPolicyError(val), firstPolicyError(pub)
			if ve["code"] != tc.code || pe["code"] != tc.code {
				t.Fatalf("code validate=%v put=%v, want %q", ve["code"], pe["code"], tc.code)
			}
			if ve["pointer"] != tc.pointer || pe["pointer"] != tc.pointer {
				t.Fatalf("pointer validate=%v put=%v, want %q", ve["pointer"], pe["pointer"], tc.pointer)
			}
			if tc.assertion {
				for side, r := range map[string]reply{"validate": val, "put": pub} {
					e := firstPolicyError(r)
					tests, _ := r.body["tests"].([]any)
					if e["expected"] != "allow" || e["actual"] != "deny" || len(tests) != 2 {
						t.Fatalf("%s assertion body = %v", side, r.body)
					}
					t0, _ := tests[0].(map[string]any)
					t1, _ := tests[1].(map[string]any)
					if t0["index"] != float64(0) || t0["passed"] != true || t1["index"] != float64(1) || t1["passed"] != false {
						t.Fatalf("%s assertion tests = %v", side, tests)
					}
				}
			}
		})
	}
}

func TestPolicyDryRunNoWrites(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	missingID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	path := v1 + "/networks/" + netA + "/policy"
	initial := owner.want(200, "GET", path, "").header.Get("ETag")
	owner.copy("If-Match", initial).want(200, "PUT", path, echoPolicy(n1, n2))

	audits := f.auditCount()
	beforeGet := owner.want(200, "GET", path, "")
	beforeTag := beforeGet.header.Get("ETag")
	beforeBody := canonicalJSON(t, beforeGet.body)
	beforeRevs := canonicalJSON(t, owner.want(200, "GET", path+"/revisions", "").body)

	// Validate a different valid document plus structural and semantic failures.
	if r := owner.want(200, "POST", path+"/validate", echoPolicy(n2, n1)); r.body["valid"] != true {
		t.Fatalf("validate valid = %v, want true", r.body["valid"])
	}
	owner.want(400, "POST", path+"/validate", `{"version":1,"groups":[],"allow":[],"tests":[],"extra":1}`)
	owner.want(422, "POST", path+"/validate", echoPolicy(n1, missingID.String()))
	owner.want(422, "POST", path+"/validate", fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[],"tests":[{"source":"node:%s","destination":"node:%s","protocol":"echo","destinationPort":"none","expect":"allow"}]}`,
		n1, n2,
	))

	if got := f.auditCount(); got != audits {
		t.Fatalf("audit count = %d, want %d", got, audits)
	}
	afterGet := owner.want(200, "GET", path, "")
	if got := afterGet.header.Get("ETag"); got != beforeTag {
		t.Fatalf("ETag = %q, want %q", got, beforeTag)
	}
	if got := canonicalJSON(t, afterGet.body); got != beforeBody {
		t.Fatalf("policy body changed:\n got %s\nwant %s", got, beforeBody)
	}
	if got := canonicalJSON(t, owner.want(200, "GET", path+"/revisions", "").body); got != beforeRevs {
		t.Fatalf("revisions changed:\n got %s\nwant %s", got, beforeRevs)
	}
}

func TestPolicyHistoryCursorScope(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("auditor-a", f.grant(store.RoleNetworkAuditor, netA))
	auditor := f.login("auditor-a")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	pathA := v1 + "/networks/" + netA + "/policy"
	pathB := v1 + "/networks/" + netB + "/policy"

	tag := owner.want(200, "GET", pathA, "").header.Get("ETag")
	var wantRevs []string
	for _, doc := range []string{echoPolicy(n1, n2), echoPolicy(n2, n1), emptyPolicy} {
		f.now = f.now.Add(time.Second)
		r := owner.copy("If-Match", tag).want(200, "PUT", pathA, doc)
		tag = r.header.Get("ETag")
		wantRevs = append(wantRevs, r.str("documentRevision"))
	}

	var (
		gotRevs []string
		current []bool
		cursors []string
		next    string
	)
	for range 10 {
		q := "?limit=1"
		if next != "" {
			q += "&cursor=" + url.QueryEscape(next)
		}
		r := owner.want(200, "GET", pathA+"/revisions"+q, "")
		items, _ := r.body["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("page returned %d items, want 1", len(items))
		}
		item := items[0].(map[string]any)
		gotRevs = append(gotRevs, item["revision"].(string))
		cur, _ := item["current"].(bool)
		current = append(current, cur)
		if next = r.str("nextCursor"); next == "" {
			break
		}
		cursors = append(cursors, next)
	}
	if !slices.Equal(gotRevs, wantRevs) {
		t.Fatalf("revisions = %v, want oldest-first %v", gotRevs, wantRevs)
	}
	if !slices.Equal(current, []bool{false, false, true}) {
		t.Fatalf("current flags = %v, want [false false true]", current)
	}
	if len(cursors) != 2 {
		t.Fatalf("got %d cursors, want 2", len(cursors))
	}

	c := cursors[0]
	ec := url.QueryEscape(c)
	raw, mac, _ := strings.Cut(c, ".")
	owner.want(200, "GET", pathA+"/revisions?limit=1&cursor="+ec, "")
	auditor.want(400, "GET", pathA+"/revisions?limit=1&cursor="+ec, "")
	owner.want(400, "GET", pathB+"/revisions?limit=1&cursor="+ec, "")
	for _, bad := range []string{c + "A", raw, raw + ".", "x" + raw + "." + mac} {
		owner.want(400, "GET", pathA+"/revisions?limit=1&cursor="+url.QueryEscape(bad), "")
	}
}

func TestPolicyBodyLimits(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	path := v1 + "/networks/" + netA + "/policy"
	tag := owner.want(200, "GET", path, "").header.Get("ETag")
	writer := owner.copy("If-Match", tag)

	exact := emptyPolicy + strings.Repeat(" ", policy.MaxBytes-len(emptyPolicy))
	oversized := exact + " "
	writer.want(200, "POST", path+"/validate", exact)
	writer.want(413, "POST", path+"/validate", oversized)
	writer.want(413, "PUT", path, oversized)

	// copy starts with empty headers, so pass If-Match on every PUT browser.
	wrongType := owner.copy("If-Match", tag, "Content-Type", "text/plain")
	wrongType.want(415, "POST", path+"/validate", emptyPolicy)
	wrongType.want(415, "PUT", path, emptyPolicy)

	gzipped := owner.copy("If-Match", tag, "Content-Encoding", "gzip")
	gzipped.want(415, "POST", path+"/validate", emptyPolicy)
	gzipped.want(415, "PUT", path, emptyPolicy)

	noCSRF := owner.copy("If-Match", tag)
	noCSRF.csrf = ""
	if r := noCSRF.want(403, "POST", path+"/validate", emptyPolicy); r.str("type") != "urn:zedhub:problem:csrf-rejected" {
		t.Fatalf("validate without CSRF type = %q", r.str("type"))
	}
	if r := noCSRF.want(403, "PUT", path, emptyPolicy); r.str("type") != "urn:zedhub:problem:csrf-rejected" {
		t.Fatalf("PUT without CSRF type = %q", r.str("type"))
	}

	noOrigin := owner.copy("If-Match", tag)
	noOrigin.header["Origin"] = nil
	if r := noOrigin.want(403, "POST", path+"/validate", emptyPolicy); r.str("type") != "urn:zedhub:problem:origin-rejected" {
		t.Fatalf("validate without Origin type = %q", r.str("type"))
	}
	if r := noOrigin.want(403, "PUT", path, emptyPolicy); r.str("type") != "urn:zedhub:problem:origin-rejected" {
		t.Fatalf("PUT without Origin type = %q", r.str("type"))
	}
}

func TestAB21_PolicyDiagnosticsRedact(t *testing.T) {
	f := newFixture(t)
	bossID := f.addUser("boss", ownerGrant).String()
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	path := v1 + "/networks/" + netA + "/policy"
	tag := owner.want(200, "GET", path, "").header.Get("ETag")
	writer := owner.copy("If-Match", tag)
	f.seen.Reset()

	const canary = "canary-zz"
	cases := []struct {
		body   string
		status int
	}{
		{`{"version":1,"groups":[],"allow":[],"tests":[],"` + canary + `":1}`, 400},
		// Duplicate the group name so validation rejects it without echoing the name.
		{fmt.Sprintf(`{"version":1,"groups":[{"name":%q,"users":[%q]},{"name":%q,"users":[%q]}],"allow":[],"tests":[]}`, canary, bossID, canary, bossID), 422},
		{fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, canary, n2), 422},
		{fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":%q,"destinationPorts":[]}],"tests":[]}`, n1, n2, canary), 422},
	}

	for _, tc := range cases {
		owner.want(tc.status, "POST", path+"/validate", tc.body)
		writer.want(tc.status, "PUT", path, tc.body)
	}

	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := json.Marshal(page.Items)
	if err != nil {
		t.Fatal(err)
	}
	all := f.seen.String() + string(audit) + strings.Join(f.events.events, "\n")
	if strings.Contains(strings.ToLower(all), canary) {
		t.Fatal("canary leaked into a response, event or audit record")
	}
}

// A policy waits for no place, also when its form is wrong, and every request
// gives its place back.
func TestAB04_PolicyCheckAdmission(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	path := v1 + "/networks/" + netA + "/policy"
	writer := owner.copy("If-Match", owner.want(200, "GET", path, "").header.Get("ETag"))

	release := f.api.(*httpapi.API).HoldPolicyChecks()
	for _, body := range []string{emptyPolicy, `{`} {
		writer.want(429, "POST", path+"/validate", body)
		writer.want(429, "PUT", path, body)
	}
	release()
	for range 5 {
		writer.want(400, "POST", path+"/validate", `{`)
		writer.want(200, "POST", path+"/validate", emptyPolicy)
	}
	writer.want(200, "PUT", path, emptyPolicy)
}

func TestPolicyStoreErrorStatus(t *testing.T) {
	for err, want := range map[error]int{
		store.ErrRevisionExhausted: 503, store.ErrOutboxExhausted: 503,
		store.ErrPoolExhausted: 409, store.ErrPolicyActive: 409, store.ErrStorage: 500,
	} {
		if got := httpapi.StatusOf(err); got != want {
			t.Errorf("%v = %d, want %d", err, got, want)
		}
	}
}

// hookBody calls a function when the handler reads the body for the first time.
type hookBody struct {
	*strings.Reader
	before func()
}

func (b *hookBody) Read(p []byte) (int, error) {
	if f := b.before; f != nil {
		b.before = nil
		f()
	}
	return b.Reader.Read(p)
}

// The tag is checked again in the write transaction: a policy that is published
// while a slow body arrives wins.
func TestPolicyTagCheckedAtCommit(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	n1, n2 := f.node(owner, netA, "n1", 1), f.node(owner, netA, "n2", 2)
	path := v1 + "/networks/" + netA + "/policy"
	writer := owner.copy("If-Match", owner.want(200, "GET", path, "").header.Get("ETag"))

	req := httptest.NewRequest("PUT", path, &hookBody{strings.NewReader(emptyPolicy), func() {
		writer.want(200, "PUT", path, echoPolicy(n1, n2))
	}})
	req.Header.Set("If-Match", writer.header.Get("If-Match"))
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", writer.csrf)
	for k, v := range writer.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, req)
	if rec.Code != 412 {
		t.Errorf("late policy = %d, want 412", rec.Code)
	}
}

func TestPolicyRoutes_NodesWithoutPortFilter(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	n1 := f.node(owner, netA, "n1", 1)
	n2 := f.node(owner, netA, "n2", 2)
	n3 := f.node(owner, netA, "n3", 3)
	_ = f.node(owner, netB, "n4", 4)

	netAID, err := store.ParseID(netA)
	if err != nil {
		t.Fatal(err)
	}
	n1ID, err := store.ParseID(n1)
	if err != nil {
		t.Fatal(err)
	}
	n3ID, err := store.ParseID(n3)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.SetNodeNetmapContents(ctx, netAID, n1ID, store.NetmapContents{Filter: true}, f.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netAID, NodeID: n3ID, ToState: store.NodeStateDisabled, NowUnix: f.now.Unix(),
		Audit: store.AuditInput{Actor: "test", Action: "node.disable", TargetType: "node", TargetID: &n3ID, Outcome: "success", OccurredAt: f.now.Unix()},
	}); err != nil {
		t.Fatal(err)
	}

	wantUnfiltered := func(what string, r reply, wantCount int, wantIDs ...string) {
		t.Helper()
		got, ok := r.body["nodesWithoutPortFilter"].(map[string]any)
		if !ok {
			t.Fatalf("%s: nodesWithoutPortFilter = %T (%v), want object", what, r.body["nodesWithoutPortFilter"], r.body["nodesWithoutPortFilter"])
		}
		if len(got) != 2 {
			t.Fatalf("%s: nodesWithoutPortFilter = %v, want count and nodeIds only", what, got)
		}
		if c, ok := got["count"].(float64); !ok || int(c) != wantCount {
			t.Fatalf("%s: nodesWithoutPortFilter.count = %v, want %d", what, got["count"], wantCount)
		}
		// A JSON null unmarshals as nil and fails the []any assertion.
		rawIDs, ok := got["nodeIds"].([]any)
		if !ok {
			t.Fatalf("%s: nodesWithoutPortFilter.nodeIds = %T (%v), want array", what, got["nodeIds"], got["nodeIds"])
		}
		gotIDs := make([]string, 0, len(rawIDs))
		for _, v := range rawIDs {
			s, ok := v.(string)
			if !ok {
				t.Fatalf("%s: nodesWithoutPortFilter.nodeIds entry = %T, want string", what, v)
			}
			gotIDs = append(gotIDs, s)
		}
		if !slices.Equal(gotIDs, wantIDs) {
			t.Fatalf("%s: nodesWithoutPortFilter.nodeIds = %v, want %v", what, gotIDs, wantIDs)
		}
	}

	path := v1 + "/networks/" + netA + "/policy"
	echoDoc := echoPolicy(n1, n2)
	tcpDoc := fmt.Sprintf(
		`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"tcp","destinationPorts":[443]}],"tests":[]}`,
		n1, n2,
	)

	get := owner.want(200, "GET", path, "")
	wantUnfiltered("get legacy", get, 0)
	tag := get.header.Get("ETag")

	wantUnfiltered("validate echo", owner.want(200, "POST", path+"/validate", echoDoc), 0)
	wantUnfiltered("validate tcp", owner.want(200, "POST", path+"/validate", tcpDoc), 1, n2)

	putEcho := owner.copy("If-Match", tag).want(200, "PUT", path, echoDoc)
	wantUnfiltered("put echo", putEcho, 0)
	wantUnfiltered("get echo", owner.want(200, "GET", path, ""), 0)
	tag = putEcho.header.Get("ETag")

	putTCP := owner.copy("If-Match", tag).want(200, "PUT", path, tcpDoc)
	wantUnfiltered("put tcp", putTCP, 1, n2)
	wantUnfiltered("get tcp", owner.want(200, "GET", path, ""), 1, n2)
	wantUnfiltered("validate echo over tcp", owner.want(200, "POST", path+"/validate", echoDoc), 0)
}
