package abuse

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestAB01_AB21_AdminNetworkID_CreateAndPaginatedList(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)
	ids := []string{"a1b2c3d4-1234-4234-8234-123456789abc", "fedcba98-7654-4321-8123-abcdef012345"}
	for i, name := range []string{"first-network", "second-network"} {
		id, err := store.ParseID(ids[i])
		if err != nil {
			t.Fatal(err)
		}
		opts.NewID = func() (store.ID, error) { return id, nil }
		var out, diagnostic bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{"admin", "network", "create", "--db", dbPath,
			"--name", name, "--ipv4-prefix", "100.64.90.0/24"}, &out, &diagnostic, "dev", opts)
		if code != admin.ExitOK || diagnostic.Len() != 0 {
			t.Fatalf("create exit=%d diagnostic=%q", code, diagnostic.String())
		}
		// ADR-107: the first field must remain copyable even with an overlap
		// advisory after the network summary (P1-03).
		if !strings.HasPrefix(out.String(), "id="+ids[i]+" name="+name+" ") {
			t.Fatalf("missing canonical network ID in create summary: %q", out.String())
		}
		s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		n, getErr := s.GetNetwork(ctx, id)
		closeErr := s.Close()
		if getErr != nil || closeErr != nil || n.Name != name {
			t.Fatalf("reported ID does not identify created network: get=%v close=%v", getErr, closeErr)
		}
	}

	seen := make(map[string]bool)
	cursor := ""
	for page := 0; page < 2; page++ {
		args := []string{"admin", "network", "list", "--db", dbPath, "--limit", "1"}
		if cursor != "" {
			args = append(args, "--cursor", cursor)
		}
		var out, diagnostic bytes.Buffer
		if code := admin.RunWithOptions(ctx, args, &out, &diagnostic, "dev", opts); code != admin.ExitOK || diagnostic.Len() != 0 {
			t.Fatalf("list exit=%d diagnostic=%q", code, diagnostic.String())
		}
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		fields := strings.Fields(lines[0])
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "id=") {
			t.Fatalf("list missing leading ID: %q", out.String())
		}
		id := strings.TrimPrefix(fields[0], "id=")
		if (id != ids[0] && id != ids[1]) || seen[id] {
			t.Fatalf("list returned unknown or repeated ID: %q", id)
		}
		seen[id] = true
		cursor = ""
		if page == 0 {
			if len(lines) != 2 || !strings.HasPrefix(lines[1], "next_cursor=") {
				t.Fatalf("missing pagination cursor: %q", out.String())
			}
			cursor = strings.TrimPrefix(lines[1], "next_cursor=")
			if cursor == "" {
				t.Fatal("empty next cursor")
			}
		} else if len(lines) != 1 {
			t.Fatalf("unexpected trailing list output: %q", out.String())
		}
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(audits.Items) != 2 {
		t.Fatalf("want one audit per create and none per list, got %d", len(audits.Items))
	}
	for _, event := range audits.Items {
		if event.Action != store.AuditActionNetworkCreate || event.Outcome != "success" || len(event.TargetID) != 16 {
			t.Fatal("network creation missing successful targeted audit")
		}
		var target store.ID
		copy(target[:], event.TargetID)
		if !seen[target.String()] {
			t.Fatal("audit target does not match an emitted network ID")
		}
		delete(seen, target.String())
	}
}

func TestAB01_AB21_AdminNetworkID_FailuresDoNotAdvertiseIDs(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	const canary = "synthetic-admin-network-id-canary"
	for _, tc := range []struct {
		name   string
		args   []string
		euid   int
		failID bool
		want   int
	}{
		{name: "denied create", args: []string{"create", "--name", "denied", "--ipv4-prefix", "100.64.91.0/24"}, euid: 1000, want: admin.ExitDenied},
		{name: "denied list", args: []string{"list"}, euid: 1000, want: admin.ExitDenied},
		{name: "invalid prefix", args: []string{"create", "--name", "invalid", "--ipv4-prefix", canary}, want: admin.ExitUsage},
		{name: "invalid cursor", args: []string{"list", "--cursor", canary}, want: admin.ExitUsage},
		{name: "ID generation failure", args: []string{"create", "--name", "failed", "--ipv4-prefix", "100.64.91.0/24"}, failID: true, want: admin.ExitError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := adminTestOpts(tc.euid)
			if tc.failID {
				opts.NewID = func() (store.ID, error) { return store.ID{}, errors.New(canary) }
			}
			args := append([]string{"admin", "network"}, tc.args...)
			args = append(args, "--db", dbPath)
			var out, diagnostic bytes.Buffer
			code := admin.RunWithOptions(ctx, args, &out, &diagnostic, "dev", opts)
			if code != tc.want || out.Len() != 0 || diagnostic.Len() == 0 {
				t.Fatalf("exit=%d want=%d stdout=%q diagnostic=%q", code, tc.want, out.String(), diagnostic.String())
			}
			if strings.Contains(diagnostic.String(), canary) || strings.Contains(diagnostic.String(), dbPath) {
				t.Fatal("admin failure exposed raw input or storage path")
			}
		})
	}
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	networks, err := s.ListNetworks(ctx, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(networks.Items) != 0 || len(audits.Items) != 0 {
		t.Fatal("failed command persisted network or success audit")
	}
}

func TestAB01_AB21_AdminNetworkID_AuditFailureDoesNotAdvertiseOrPersistID(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	// AB-01/AB-21: inject an audit failure below the real admin transaction;
	// neither the uncommitted ID nor storage diagnostics may reach the operator.
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER ab_admin_id_audit_failure BEFORE INSERT ON audit_events
		BEGIN SELECT RAISE(ABORT, 'synthetic-admin-audit-canary'); END;`); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{"admin", "network", "create", "--db", dbPath,
		"--name", "audit-failure", "--ipv4-prefix", "100.64.92.0/24"}, &out, &diagnostic, "dev", adminTestOpts(0))
	if code != admin.ExitError || out.Len() != 0 || diagnostic.Len() == 0 {
		t.Fatalf("exit=%d stdout=%q diagnostic=%q", code, out.String(), diagnostic.String())
	}
	if strings.Contains(diagnostic.String(), "synthetic-admin-audit-canary") || strings.Contains(diagnostic.String(), "audit_events") {
		t.Fatal("audit failure exposed storage internals")
	}
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	networks, err := s.ListNetworks(ctx, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(networks.Items) != 0 || len(audits.Items) != 0 {
		t.Fatal("audit failure left partial network creation")
	}
}
