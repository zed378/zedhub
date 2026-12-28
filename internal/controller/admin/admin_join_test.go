package admin_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/joincode"
)

func (c *tagCLI) runJoin(t *testing.T, want int, action string, args ...string) (string, string) {
	t.Helper()
	before := c.events(t)
	var out, diag bytes.Buffer
	pos := 2
	if len(args) > 2 && !strings.HasPrefix(args[2], "-") {
		pos++
	}
	cmd := slices.Insert(append([]string{"admin"}, args...), pos+1, "--db", c.db)
	code := admin.RunWithOptions(t.Context(), cmd, &out, &diag, "test", c.opts)
	if code != want || (want == admin.ExitOK) != (diag.Len() == 0) || (want != admin.ExitOK && out.Len() != 0) {
		t.Fatalf("%s %s: exit %d, want %d; stdout=%q stderr=%q", args[0], args[1], code, want, out.String(), diag.String())
	}
	if strings.Contains(diag.String(), "canary") || strings.Contains(out.String(), "canary-code") {
		t.Fatal("output exposed canary")
	}
	after := c.events(t)
	if action == "" {
		if len(after) != len(before) {
			t.Fatalf("%s %s unexpectedly wrote an audit event", args[0], args[1])
		}
		return out.String(), ""
	}
	if len(after) != len(before)+1 {
		t.Fatalf("%s: got %d new audit events, want 1", action, len(after)-len(before))
	}
	for _, e := range after {
		if slices.ContainsFunc(before, func(old store.AuditEvent) bool { return old.EventID == e.EventID }) {
			continue
		}
		if e.Action != action || e.TargetType != "join_request" ||
			e.Actor != "host command: admin "+args[0]+" "+args[1] || e.Outcome != "success" ||
			e.NetworkID == nil || *e.NetworkID != c.network {
			t.Fatalf("unexpected audit event for %s: %+v", action, e)
		}
		return out.String(), e.MetadataJSON
	}
	t.Fatal("missing audit event")
	return "", ""
}

func (c *tagCLI) addPending(t *testing.T, seed byte, name string, confirmUser *store.ID) (store.ID, string, string) {
	t.Helper()
	ctx := context.Background()
	reqID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	code, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	mac := joincode.MAC([32]byte{1}, code)
	mKey := [32]byte{seed, 0x31}
	nKey := [32]byte{seed, 0x32}
	now := c.opts.Now().Unix()
	if _, err := c.repo.CreateJoinRequest(ctx, store.CreateJoinRequestParams{
		RequestID:     reqID,
		NetworkID:     c.network,
		MachinePubKey: mKey,
		NodePubKey:    nKey,
		ClientOpID:    []byte{seed, 9, 8, 7},
		SuggestedName: name,
		CodeHMAC:      &mac,
		NowUnix:       now,
		Audit: store.AuditInput{
			Actor: "test", Action: store.AuditActionJoinCreate, TargetType: "join_request",
			TargetID: &reqID, Outcome: "success", OccurredAt: now,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if confirmUser != nil {
		if _, err := c.repo.ConfirmJoinRequest(ctx, store.ConfirmJoinRequestParams{
			CodeHMAC:      mac,
			MachinePubKey: mKey,
			UserID:        *confirmUser,
			NowUnix:       now + 1,
			Audit: store.AuditInput{
				Actor: "test", Action: store.AuditActionJoinConfirm, TargetType: "join_request",
				TargetID: &reqID, Outcome: "success", OccurredAt: now + 1,
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	return reqID, code, joincode.Fingerprint(mKey)
}

func TestAdminJoin_NetworkSwitchPendingApproveReject(t *testing.T) {
	c := newTagCLI(t)
	aliceStr := c.user(t, "create", "--username", "alice", "--password-stdin")
	aliceID, err := store.ParseID(aliceStr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.repo.GrantRole(context.Background(), store.GrantRoleParams{
		BindingID: mustTestID(t), UserID: aliceID, Grant: store.RoleGrant{Role: store.RoleMember, NetworkID: &c.network},
		CreatedBy: "test", NowUnix: c.opts.Now().Unix(),
		Audit: store.AuditInput{Actor: "test", Action: store.AuditActionRoleGrant, TargetType: "role_binding", Outcome: "success", OccurredAt: c.opts.Now().Unix()},
	}); err != nil {
		t.Fatal(err)
	}

	// Switch require_approval on via admin network update.
	out, meta := c.run(t, admin.ExitOK, store.AuditActionNetworkUpdate, "network", "update", "mesh", "--require-approval=true")
	if parseField(out, "require_approval") != "true" || !strings.Contains(meta, `"requireApprovalBefore":false`) || !strings.Contains(meta, `"requireApprovalAfter":true`) {
		t.Fatalf("update on = %q meta=%s", out, meta)
	}

	// Create two awaiting_approval requests and one awaiting_user request.
	r1, c1, fp1 := c.addPending(t, 1, "laptop-1", &aliceID)
	c.opts = optsAt(c.opts, c.opts.Now().Add(time.Second))
	r2, c2, _ := c.addPending(t, 2, "laptop-2", &aliceID)
	c.opts = optsAt(c.opts, c.opts.Now().Add(time.Second))
	rWait, cWait, _ := c.addPending(t, 3, "waiting", nil)

	// pending lists awaiting_approval only, paginated, never prints login codes.
	p1, _ := c.runJoin(t, admin.ExitOK, "", "node", "pending", "--network", "mesh", "--limit", "1")
	if parseField(p1, "request_id") != r1.String() || parseField(p1, "state") != "pending" ||
		parseField(p1, "purpose") != "enroll" || parseField(p1, "suggested_name") != "laptop-1" ||
		parseField(p1, "fingerprint") != fp1 || parseField(p1, "confirmed_by") != aliceID.String() ||
		parseField(p1, "preauth_key_id") != "none" || parseField(p1, "next_cursor") == "" {
		t.Fatalf("pending page 1 = %q", p1)
	}
	p2, _ := c.runJoin(t, admin.ExitOK, "", "node", "pending", "--network", "mesh", "--limit", "1", "--cursor", parseField(p1, "next_cursor"))
	if parseField(p2, "request_id") != r2.String() || strings.Contains(p2, rWait.String()) || strings.Contains(p2, "next_cursor=") {
		t.Fatalf("pending page 2 = %q", p2)
	}
	for _, code := range []string{c1, c2, cWait} {
		if strings.Contains(p1+p2, code) {
			t.Fatal("pending output leaked a login code")
		}
	}

	// Approve r1 with tags (clears owner).
	c.create(t, "web")
	appOut, appMeta := c.runJoin(t, admin.ExitOK, store.AuditActionJoinApprove, "node", "approve", r1.String(), "--network", "mesh", "--tags", "web")
	if parseField(appOut, "id") != r1.String() || parseField(appOut, "state") != "active" ||
		parseField(appOut, "tags") != "web" || parseField(appOut, "owner") != "none" || !strings.Contains(appMeta, `"tagIds"`) {
		t.Fatalf("approve = %q meta=%s", appOut, appMeta)
	}
	// Already closed -> ExitConflict.
	c.runJoin(t, admin.ExitConflict, "", "node", "approve", r1.String(), "--network", "mesh")

	// Reject r2.
	rejOut, _ := c.runJoin(t, admin.ExitOK, store.AuditActionJoinReject, "node", "reject", r2.String(), "--network", "mesh")
	if parseField(rejOut, "request_id") != r2.String() || parseField(rejOut, "state") != "closed" || parseField(rejOut, "outcome") != "rejected" {
		t.Fatalf("reject = %q", rejOut)
	}
	c.runJoin(t, admin.ExitConflict, "", "node", "reject", r2.String(), "--network", "mesh")

	// Cross-network and non-root checks.
	other := &tagCLI{db: c.db, pepper: c.pepper, network: c.network, opts: c.opts, repo: c.repo}
	var buf bytes.Buffer
	if admin.RunWithOptions(t.Context(), []string{"admin", "network", "create", "--db", c.db, "--name", "other", "--ipv4-prefix", "10.82.0.0/24"}, &buf, &buf, "test", c.opts) != admin.ExitOK {
		t.Fatal("create other network failed")
	}
	other.runJoin(t, admin.ExitNotFound, "", "node", "approve", rWait.String(), "--network", "other")
	other.runJoin(t, admin.ExitNotFound, "", "node", "reject", rWait.String(), "--network", "other")
	other.runJoin(t, admin.ExitNotFound, "", "node", "pending", "--network", "missing")

	nonRoot := testOpts(1000)
	for _, args := range [][]string{
		{"admin", "node", "pending", "--db", c.db, "--network", "mesh"},
		{"admin", "node", "approve", rWait.String(), "--db", c.db, "--network", "mesh"},
		{"admin", "node", "reject", rWait.String(), "--db", c.db, "--network", "mesh"},
	} {
		var o, e bytes.Buffer
		if code := admin.RunWithOptions(t.Context(), args, &o, &e, "test", nonRoot); code != admin.ExitDenied {
			t.Fatalf("non-root %v exit=%d want=%d", args, code, admin.ExitDenied)
		}
	}

	// Usage errors do not echo canary values.
	c.runJoin(t, admin.ExitUsage, "", "node", "approve", "canary-bad-id", "--network", "mesh")
	c.runJoin(t, admin.ExitUsage, "", "node", "reject", "canary-bad-id", "--network", "mesh")
	c.runJoin(t, admin.ExitUsage, "", "node", "approve", rWait.String(), "--network", "mesh", "--tags", "")

	// Switch require_approval back off.
	out, meta = c.run(t, admin.ExitOK, store.AuditActionNetworkUpdate, "network", "update", "mesh", "--require-approval=false")
	if parseField(out, "require_approval") != "false" || !strings.Contains(meta, `"requireApprovalBefore":true`) || !strings.Contains(meta, `"requireApprovalAfter":false`) {
		t.Fatalf("update off = %q meta=%s", out, meta)
	}

	// Usage lists new commands.
	var help bytes.Buffer
	if admin.RunWithOptions(t.Context(), []string{"admin", "node", "--help"}, &help, &help, "test", testOpts(0)) != admin.ExitOK {
		t.Fatal("node help failed")
	}
	for _, want := range []string{"node pending", "node approve", "node reject"} {
		if !strings.Contains(help.String(), want) {
			t.Errorf("missing %q in usage", want)
		}
	}
}

func mustTestID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
