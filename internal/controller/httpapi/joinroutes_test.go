package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/joincode"
)

var testJoinPepper = [32]byte{7}

func (f *fixture) makeJoinRequest(networkID string, seed byte, suggestedName string) (reqID store.ID, code, fingerprint string) {
	f.t.Helper()
	netID, err := store.ParseID(networkID)
	if err != nil {
		f.t.Fatal(err)
	}
	reqID, err = store.NewID()
	if err != nil {
		f.t.Fatal(err)
	}
	code, err = joincode.New()
	if err != nil {
		f.t.Fatal(err)
	}
	mac := joincode.MAC(testJoinPepper, code)
	mKey := [32]byte{seed, 0x11}
	nKey := [32]byte{seed, 0x22}
	if _, err := f.db.CreateJoinRequest(context.Background(), store.CreateJoinRequestParams{
		RequestID:     reqID,
		NetworkID:     netID,
		MachinePubKey: mKey,
		NodePubKey:    nKey,
		ClientOpID:    []byte{seed, 1, 2, 3, 4},
		SuggestedName: suggestedName,
		CodeHMAC:      &mac,
		NowUnix:       f.now.Unix(),
		Audit: store.AuditInput{
			Actor: "test", Action: store.AuditActionJoinCreate, TargetType: "join_request",
			TargetID: &reqID, Outcome: "success", OccurredAt: f.now.Unix(),
		},
	}); err != nil {
		f.t.Fatal(err)
	}
	return reqID, code, joincode.Fingerprint(mKey)
}

func TestJoinRoutes_HappyPathDirectActiveWithOwner(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	aliceID := f.addUser("alice", f.grant(store.RoleMember, netA))
	alice := f.login("alice")

	reqID, code, fp := f.makeJoinRequest(netA, 1, "alice-laptop")
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))

	look := alice.want(200, "POST", v1+"/enrollments/lookup", fmt.Sprintf(`{"userCode":%q}`, typed))
	if look.str("requestId") != reqID.String() ||
		look.str("networkId") != netA ||
		look.str("networkName") != "net-a" ||
		look.str("purpose") != "enroll" ||
		look.str("suggestedName") != "alice-laptop" ||
		look.str("machineFingerprint") != fp ||
		look.str("createdAt") != f.now.UTC().Format(time.RFC3339) ||
		look.str("expiresAt") != f.now.Add(time.Duration(store.JoinCodeLifetimeSeconds)*time.Second).UTC().Format(time.RFC3339) {
		t.Fatalf("lookup = %v", look.body)
	}

	conf := alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))
	if conf.str("state") != "active" || conf.str("nodeId") != reqID.String() || conf.str("networkId") != netA {
		t.Fatalf("confirm = %v", conf.body)
	}
	node := alice.want(200, "GET", v1+"/networks/"+netA+"/nodes/"+reqID.String(), "")
	if node.str("state") != "active" || node.str("ownerUserId") != aliceID.String() {
		t.Fatalf("node = %v", node.body)
	}
}

func TestJoinRoutes_ApprovalPendingApproveAndReject(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	created := owner.want(201, "POST", v1+"/networks", `{"name":"gated","ipv4Prefix":"100.64.0.0/16","requireApproval":true}`)
	if created.body["requireApproval"] != true {
		t.Fatalf("create requireApproval = %v", created.body["requireApproval"])
	}
	netA := created.str("networkId")
	netPath := v1 + "/networks/" + netA

	// PATCH toggles requireApproval without dropping other fields.
	tag := created.header.Get("ETag")
	off := owner.copy("If-Match", tag).want(200, "PATCH", netPath, `{"requireApproval":false}`)
	if off.body["requireApproval"] != false {
		t.Fatalf("toggle off = %v", off.body)
	}
	on := owner.copy("If-Match", off.header.Get("ETag")).want(200, "PATCH", netPath, `{"requireApproval":true}`)
	if on.body["requireApproval"] != true || on.str("name") != "gated" {
		t.Fatalf("toggle on = %v", on.body)
	}

	f.addUser("admin-a", f.grant(store.RoleNetworkAdmin, netA))
	admin, _, _ := f.enroll("admin-a")
	aliceID := f.addUser("alice", f.grant(store.RoleMember, netA))
	f.addUser("bob", f.grant(store.RoleMember, netA))
	alice := f.login("alice")
	bob := f.login("bob")
	srvTag := owner.want(201, "POST", netPath+"/tags", `{"name":"srv"}`).str("tagId")

	// Three member requests wait for approval.
	r1, c1, fp1 := f.makeJoinRequest(netA, 10, "a-one")
	f.now = f.now.Add(time.Second)
	r2, c2, fp2 := f.makeJoinRequest(netA, 11, "a-two")
	f.now = f.now.Add(time.Second)
	r3, c3, fp3 := f.makeJoinRequest(netA, 12, "b-one")

	conf1 := alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, c1, fp1))
	if conf1.str("state") != "awaitingApproval" || conf1.str("requestId") != r1.String() || conf1.str("networkId") != netA || conf1.str("expiresAt") == "" {
		t.Fatalf("member confirm = %v", conf1.body)
	}
	alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, c2, fp2))
	bob.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, c3, fp3))

	// Pending list: member sees only own; admin sees all; no nodeId field.
	aliceList := alice.want(200, "GET", netPath+"/nodes?state=pending", "").body["items"].([]any)
	if len(aliceList) != 2 {
		t.Fatalf("alice pending len = %d, want 2", len(aliceList))
	}
	adminPage := admin.want(200, "GET", netPath+"/nodes?state=pending&limit=2", "")
	adminList := adminPage.body["items"].([]any)
	if len(adminList) != 2 || adminPage.str("nextCursor") == "" {
		t.Fatalf("admin pending page = %v", adminPage.body)
	}
	first := adminList[0].(map[string]any)
	if _, hasNodeID := first["nodeId"]; hasNodeID {
		t.Fatalf("pending item unexpectedly has nodeId: %v", first)
	}
	if first["requestId"] != r1.String() || first["state"] != "pending" || first["purpose"] != "enroll" ||
		first["suggestedName"] != "a-one" || first["machineFingerprint"] != fp1 ||
		first["confirmedByUserId"] != aliceID.String() || first["preAuthKeyId"] != nil ||
		first["createdAt"] == "" || first["expiresAt"] == "" {
		t.Fatalf("pending item = %v", first)
	}

	// tag and user filters are refused with state=pending.
	admin.want(400, "GET", netPath+"/nodes?state=pending&tag="+srvTag, "")
	admin.want(400, "GET", netPath+"/nodes?state=pending&user="+aliceID.String(), "")

	// Cursor separation between pending and normal node lists.
	pendingCur := url.QueryEscape(adminPage.str("nextCursor"))
	admin.want(200, "GET", netPath+"/nodes?state=pending&cursor="+pendingCur, "")
	admin.want(400, "GET", netPath+"/nodes?cursor="+pendingCur, "")
	admin.want(400, "GET", netPath+"/nodes?state=active&cursor="+pendingCur, "")

	// Member cannot approve or reject.
	alice.want(403, "POST", netPath+"/nodes/"+r1.String()+"/approve", "")
	alice.want(403, "POST", netPath+"/nodes/"+r1.String()+"/reject", "")

	// Admin approves r1 without tags (idempotent replay does not write another audit).
	appOnce := admin.copy("Idempotency-Key", "app-1")
	events := f.auditCount()
	n1 := appOnce.want(200, "POST", netPath+"/nodes/"+r1.String()+"/approve", "")
	if n1.str("nodeId") != r1.String() || n1.str("state") != "active" || n1.str("ownerUserId") != aliceID.String() {
		t.Fatalf("approve r1 = %v", n1.body)
	}
	replayEvents := f.auditCount()
	if replayEvents == events {
		t.Fatal("approve wrote no audit event")
	}
	if again := appOnce.want(200, "POST", netPath+"/nodes/"+r1.String()+"/approve", ""); again.str("nodeId") != r1.String() || f.auditCount() != replayEvents {
		t.Fatalf("approve replay = %v, audits %d -> %d", again.body, replayEvents, f.auditCount())
	}
	admin.want(409, "POST", netPath+"/nodes/"+r1.String()+"/approve", "")

	// Now that a normal node exists, its cursor must not work with state=pending.
	normalCur := admin.want(200, "GET", netPath+"/nodes?state=active&limit=1", "").str("nextCursor")
	if normalCur != "" {
		admin.want(400, "GET", netPath+"/nodes?state=pending&cursor="+url.QueryEscape(normalCur), "")
	}

	// Admin approves r2 with tags (clears owner).
	n2 := admin.want(200, "POST", netPath+"/nodes/"+r2.String()+"/approve", fmt.Sprintf(`{"tagIds":[%q]}`, srvTag))
	if n2.body["ownerUserId"] != nil || fmt.Sprint(n2.body["tagIds"]) != "["+srvTag+"]" {
		t.Fatalf("approve r2 with tag = %v", n2.body)
	}

	// Admin rejects r3 with Idempotency-Key.
	rejOnce := admin.copy("Idempotency-Key", "rej-1")
	rej := rejOnce.want(200, "POST", netPath+"/nodes/"+r3.String()+"/reject", "")
	if rej.str("requestId") != r3.String() || rej.str("state") != "closed" || rej.str("outcome") != "rejected" || rej.str("closedAt") == "" {
		t.Fatalf("reject r3 = %v", rej.body)
	}
	rejEvents := f.auditCount()
	if again := rejOnce.want(200, "POST", netPath+"/nodes/"+r3.String()+"/reject", ""); again.str("outcome") != "rejected" || f.auditCount() != rejEvents {
		t.Fatalf("reject replay = %v", again.body)
	}
	admin.want(409, "POST", netPath+"/nodes/"+r3.String()+"/reject", "")
	admin.want(409, "POST", netPath+"/nodes/"+r3.String()+"/approve", "")

	if items := admin.want(200, "GET", netPath+"/nodes?state=pending", "").body["items"].([]any); len(items) != 0 {
		t.Fatalf("pending list after approve/reject = %v", items)
	}
}

func TestJoinRoutes_WrongFingerprintChangesNothing(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("alice", f.grant(store.RoleMember, netA))
	alice := f.login("alice")

	reqID, code, fp := f.makeJoinRequest(netA, 20, "laptop")
	bad := alice.want(409, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":"0000-0000-0000-0000-0000-0000-0000-0000"}`, code))
	if bad.str("type") != "urn:zedhub:problem:fingerprint-mismatch" {
		t.Fatalf("wrong fingerprint type = %s", bad.str("type"))
	}
	// Request is still open and confirmable with the real fingerprint.
	if look := alice.want(200, "POST", v1+"/enrollments/lookup", fmt.Sprintf(`{"userCode":%q}`, code)); look.str("requestId") != reqID.String() {
		t.Fatalf("lookup after mismatch = %v", look.body)
	}
	alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))
}

func TestJoinRoutes_RefusedCodesGiveEqual404(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	netB := f.network(owner, "net-b", "100.65.0.0/16")
	f.addUser("alice", f.grant(store.RoleMember, netA))
	f.addUser("nobody")
	f.addUser("auditor", f.grant(store.RoleNetworkAuditor, netA))
	alice := f.login("alice")
	nobody := f.login("nobody")
	auditor := f.login("auditor")

	_, otherCode, otherFP := f.makeJoinRequest(netB, 30, "other-net")
	_, expCode, expFP := f.makeJoinRequest(netA, 31, "expired")
	f.now = f.now.Add(time.Duration(store.JoinCodeLifetimeSeconds) * time.Second)
	unknownCode, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	_, freshCode, freshFP := f.makeJoinRequest(netA, 32, "fresh")

	cases := []struct {
		name string
		who  *browser
		code string
		fp   string
	}{
		{"unknown", alice, unknownCode, freshFP},
		{"malformed", alice, "not-a-code", freshFP},
		{"other-network", alice, otherCode, otherFP},
		{"no-role", nobody, freshCode, freshFP},
		{"auditor", auditor, freshCode, freshFP},
		{"expired", alice, expCode, expFP},
	}

	var wantLook, wantConf string
	for i, tc := range cases {
		// Advance clock past the per-account 5/min limit only if needed.
		if i > 0 && tc.who == alice {
			f.now = f.now.Add(time.Minute)
		}
		rl := tc.who.want(404, "POST", v1+"/enrollments/lookup", fmt.Sprintf(`{"userCode":%q}`, tc.code))
		rc := tc.who.want(404, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, tc.code, tc.fp))
		gl, gc := canonicalJSON(t, rl.body), canonicalJSON(t, rc.body)
		if i == 0 {
			wantLook, wantConf = gl, gc
			continue
		}
		if gl != wantLook {
			t.Errorf("%s lookup 404 = %s, want %s", tc.name, gl, wantLook)
		}
		if gc != wantConf {
			t.Errorf("%s confirm 404 = %s, want %s", tc.name, gc, wantConf)
		}
	}
}

func TestAB01_JoinRoutes_RateLimitAndCSRF(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("alice", f.grant(store.RoleMember, netA))
	f.addUser("bob", f.grant(store.RoleMember, netA))
	alice := f.login("alice")
	bob := f.login("bob")

	_, code, fp := f.makeJoinRequest(netA, 40, "csrf-check")
	lookBody := fmt.Sprintf(`{"userCode":%q}`, code)
	confBody := fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp)

	// Missing CSRF or Origin refused before touching the request or limiter.
	noCSRF := alice.copy()
	noCSRF.csrf = ""
	if r := noCSRF.want(403, "POST", v1+"/enrollments/lookup", lookBody); r.str("type") != "urn:zedhub:problem:csrf-rejected" {
		t.Fatalf("lookup no CSRF = %s", r.str("type"))
	}
	if r := noCSRF.want(403, "POST", v1+"/enrollments/confirm", confBody); r.str("type") != "urn:zedhub:problem:csrf-rejected" {
		t.Fatalf("confirm no CSRF = %s", r.str("type"))
	}
	badOrigin := alice.copy("Origin", "https://evil.example.test")
	if r := badOrigin.want(403, "POST", v1+"/enrollments/lookup", lookBody); r.str("type") != "urn:zedhub:problem:origin-rejected" {
		t.Fatalf("lookup bad Origin = %s", r.str("type"))
	}
	if r := badOrigin.want(403, "POST", v1+"/enrollments/confirm", confBody); r.str("type") != "urn:zedhub:problem:origin-rejected" {
		t.Fatalf("confirm bad Origin = %s", r.str("type"))
	}

	// Lookup and confirm share the 5/min allowance per account.
	for range 3 {
		alice.want(200, "POST", v1+"/enrollments/lookup", lookBody)
	}
	for range 2 {
		alice.want(409, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":"0000-0000-0000-0000-0000-0000-0000-0000"}`, code))
	}
	r := alice.want(429, "POST", v1+"/enrollments/lookup", lookBody)
	if r.str("type") != "urn:zedhub:problem:rate-limited" || r.header.Get("Retry-After") == "" {
		t.Fatalf("6th call = %v Retry-After=%q", r.body, r.header.Get("Retry-After"))
	}
	if r2 := alice.want(429, "POST", v1+"/enrollments/confirm", confBody); r2.header.Get("Retry-After") == "" {
		t.Fatalf("confirm 429 missing Retry-After")
	}

	// Another account is unaffected.
	bob.want(200, "POST", v1+"/enrollments/lookup", lookBody)

	// Moving backward does not reset the limiter; advancing 1 minute does.
	f.now = f.now.Add(-30 * time.Second)
	alice.want(429, "POST", v1+"/enrollments/lookup", lookBody)
	f.now = f.now.Add(90 * time.Second)
	alice.want(200, "POST", v1+"/enrollments/confirm", confBody)
}

func TestAB21_JoinRoutes_CodeNeverLeaked(t *testing.T) {
	f := newFixture(t)
	f.addUser("boss", ownerGrant)
	owner, _, _ := f.enroll("boss")
	netA := f.network(owner, "net-a", "100.64.0.0/16")
	f.addUser("alice", f.grant(store.RoleMember, netA))
	alice := f.login("alice")

	_, code, fp := f.makeJoinRequest(netA, 50, "secret-check")
	f.seen.Reset()
	alice.want(200, "POST", v1+"/enrollments/lookup", fmt.Sprintf(`{"userCode":%q}`, code))
	alice.want(409, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":"bad"}`, code))
	alice.want(200, "POST", v1+"/enrollments/confirm", fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, fp))

	page, err := f.db.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := json.Marshal(page.Items)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.ToLower(f.seen.String() + string(audit) + strings.Join(f.events.events, "\n"))
	plain := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	if strings.Contains(all, strings.ToLower(code)) || strings.Contains(all, plain) {
		t.Fatal("login code appeared in a response, error, event or audit record")
	}
}
