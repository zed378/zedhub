package admin_test

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// AB-01/AB-21: drive the real grant commands and inject audit failure below
// their repository boundary, so Hard Rule 8 is checked at the CLI surface.
func TestAB01_AB21_AdminGrantSurfaceAndAuditRollback(t *testing.T) {
	ctx := t.Context()
	dbPath := initTestDB(t)
	opts := testOpts(0)
	pepperPath := writeTestPepperFile(t, filepath.Join(t.TempDir(), "secrets"))
	var out, diagnostic bytes.Buffer
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		args = append(args, "--db", dbPath)
		if code := admin.RunWithOptions(ctx, args, &out, &diagnostic, "test", opts); code != want {
			t.Fatalf("admin exit=%d want=%d", code, want)
		}
		return out.String()
	}
	run(admin.ExitOK, "admin", "bootstrap")
	run(admin.ExitOK, "admin", "network", "create", "--name", "surface", "--ipv4-prefix", "10.66.0.0/24")
	repo, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	network, err := repo.GetNetworkByName(ctx, "surface")
	if err != nil {
		t.Fatal(err)
	}
	pep, err := opts.HostGuard.LoadPepper(pepperPath, filepath.Dir(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	pepBytes, ok := pep.Bytes()
	if !ok {
		t.Fatal("missing synthetic pepper")
	}
	defer clear(pepBytes[:])
	var nodes []string
	for i := range 2 {
		issued := run(admin.ExitOK, "admin", "preauth-key", "create", "--network", "surface", "--pepper-file", pepperPath)
		var token string
		for _, field := range strings.Fields(issued) {
			if strings.HasPrefix(field, "key=") {
				token = strings.TrimPrefix(field, "key=")
			}
		}
		if token == "" || diagnostic.Len() != 0 {
			t.Fatal("issuance contract failed")
		}
		var machine, node [32]byte
		machine[0], node[0] = byte(i+1), byte(i+11)
		enrolled, enrollErr := repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: network.NetworkID, ClientOpID: []byte{byte(i + 1), 0x22},
			MachinePubKey: machine, NodePubKey: node, NodeName: "surface-" + string(rune('a'+i)),
			PresentedToken: []byte(token), Pepper: pepBytes, AllocateIPs: ipam.AllocateLowestFree,
			NowUnix: opts.Now().Unix(), RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit: store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", OccurredAt: opts.Now().Unix()},
		})
		if enrollErr != nil {
			t.Fatal(enrollErr)
		}
		nodes = append(nodes, enrolled.Node.Node.NodeID.String())
		listed := run(admin.ExitOK, "admin", "preauth-key", "list", "--network", "surface")
		if strings.Contains(listed+diagnostic.String(), token) {
			t.Fatal("issued key leaked after creation")
		}
	}
	grant := func(want int, verb string) string {
		t.Helper()
		return run(want, "admin", "grant", verb, "--network", "surface", "--source", nodes[0], "--dest", nodes[1])
	}
	listed := func() string {
		t.Helper()
		return run(admin.ExitOK, "admin", "grant", "list", "--network", "surface")
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	setFault := func(enabled bool) {
		t.Helper()
		query := "DROP TRIGGER surface_audit_fault"
		if enabled {
			query = `CREATE TRIGGER surface_audit_fault BEFORE INSERT ON audit_events
			WHEN NEW.action IN ('grant.create', 'grant.revoke')
			BEGIN SELECT RAISE(ABORT, 'U220_AUDIT_CANARY'); END`
		}
		if _, err := raw.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	assertState := func(wantCount int, revision uint64) {
		t.Helper()
		page, err := repo.ListEchoGrants(ctx, network.NetworkID, store.PageRequest{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		n, err := repo.GetNetwork(ctx, network.NetworkID)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) != wantCount || n.PolicyRevision != revision {
			t.Fatal("failed audit changed grant or revision")
		}
		if out.Len() != 0 || strings.Contains(diagnostic.String(), "U220_AUDIT_CANARY") {
			t.Fatal("failed mutation disclosed success or storage internals")
		}
	}
	before, err := repo.GetNetwork(ctx, network.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	setFault(true)
	grant(admin.ExitError, "create")
	assertState(0, before.PolicyRevision)
	setFault(false)
	created := grant(admin.ExitOK, "create")
	if !strings.Contains(created, "source_node_id="+nodes[0]) || !strings.Contains(listed(), "dest_node_id="+nodes[1]) {
		t.Fatal("grant create/list contract failed")
	}
	before, err = repo.GetNetwork(ctx, network.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	setFault(true)
	grant(admin.ExitError, "revoke")
	assertState(1, before.PolicyRevision)
	setFault(false)
	grant(admin.ExitOK, "revoke")
	if listed() != "" {
		t.Fatal("revoked grant remains listed")
	}
	audits, err := repo.ListAuditEvents(ctx, &network.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range audits.Items {
		if strings.HasPrefix(event.Action, "grant.") {
			counts[event.Action]++
			if event.Actor != "host command: admin "+strings.ReplaceAll(event.Action, ".", " ") {
				t.Fatal("wrong host command actor")
			}
		}
	}
	if counts["grant.create"] != 1 || counts["grant.revoke"] != 1 {
		t.Fatal("grant audit count differs from committed mutations")
	}

	// After a policy is published, the host commands may not add or remove access.
	grant(admin.ExitOK, "create")
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PublishPolicy(ctx, store.PublishPolicyParams{
		NetworkID: network.NetworkID, DocumentID: id, UserID: store.ID{1}, Actor: "user:test", NowUnix: opts.Now().Unix(),
		Document: []byte(`{"version":1,"groups":[],"allow":[{"sources":["node:` + nodes[0] + `"],"destinations":["node:` + nodes[1] + `"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`),
	}); err != nil {
		t.Fatal(err)
	}
	grant(admin.ExitConflict, "create")
	grant(admin.ExitConflict, "revoke")
}

// AB-01/AB-21: credential issuance must not disclose an unusable secret after
// audit rollback, and failed revocation must leave the existing key usable.
func TestAB01_AB21_AdminCredentialAuditRollback(t *testing.T) {
	ctx := t.Context()
	dbPath := initTestDB(t)
	opts := testOpts(0)
	pepperPath := writeTestPepperFile(t, filepath.Join(t.TempDir(), "secrets"))
	var out, diagnostic bytes.Buffer
	run := func(want int, args ...string) string {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		if code := admin.RunWithOptions(ctx, append(args, "--db", dbPath), &out, &diagnostic, "test", opts); code != want {
			t.Fatalf("admin exit=%d want=%d", code, want)
		}
		return out.String()
	}
	run(admin.ExitOK, "admin", "network", "create", "--name", "credentials", "--ipv4-prefix", "10.67.0.0/24")
	issued := run(admin.ExitOK, "admin", "preauth-key", "create", "--network", "credentials", "--pepper-file", pepperPath)
	var id, token string
	for _, field := range strings.Fields(issued) {
		if strings.HasPrefix(field, "credential_id=") {
			id = strings.TrimPrefix(field, "credential_id=")
		}
		if strings.HasPrefix(field, "key=") {
			token = strings.TrimPrefix(field, "key=")
		}
	}
	if id == "" || token == "" {
		t.Fatal("issuance missing result")
	}
	repo, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	network, err := repo.GetNetworkByName(ctx, "credentials")
	if err != nil {
		t.Fatal(err)
	}
	before, err := repo.ListAuditEvents(ctx, &network.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER credential_audit_fault BEFORE INSERT ON audit_events
		BEGIN SELECT RAISE(ABORT, 'U220_CREDENTIAL_AUDIT_CANARY'); END`); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"admin", "preauth-key", "create", "--network", "credentials", "--pepper-file", pepperPath},
		{"admin", "preauth-key", "revoke", id, "--network", "credentials"},
	} {
		run(admin.ExitError, args...)
		if out.Len() != 0 || strings.Contains(diagnostic.String(), token) || strings.Contains(diagnostic.String(), "U220_CREDENTIAL_AUDIT_CANARY") {
			t.Fatal("failed credential mutation leaked secret, success output or internals")
		}
	}
	page, err := repo.ListPreAuthCredentials(ctx, network.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].RevokedAt != nil {
		t.Fatal("audit failure changed credentials")
	}
	after, err := repo.ListAuditEvents(ctx, &network.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Items) != len(before.Items) {
		t.Fatal("failed mutation wrote an audit event")
	}
}
