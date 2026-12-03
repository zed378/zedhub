package abuse

import (
	"bytes"
	"context"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestAB20_AdminCLI_NonZeroEUIDDeniedBeforeDBAccess(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	nonRootOpts := adminTestOpts(1000)

	commands := [][]string{
		{"admin", "bootstrap", "--db", dbPath},
		{"admin", "network", "create", "--db", dbPath, "--name", "denied-net", "--ipv4-prefix", "100.64.70.0/24"},
		{"admin", "network", "list", "--db", dbPath},
		{"admin", "network", "get", "denied-net", "--db", dbPath},
		{"admin", "network", "update", "denied-net", "--db", dbPath, "--name", "x"},
		{"admin", "network", "delete", "denied-net", "--db", dbPath},
	}
	for _, args := range commands {
		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", nonRootOpts)
		if code != admin.ExitDenied {
			t.Fatalf("non-root RunWithOptions(%v) exit = %d, want %d", args, code, admin.ExitDenied)
		}
		if stdout.Len() != 0 {
			t.Fatalf("non-root RunWithOptions(%v) wrote stdout: %q", args, stdout.String())
		}
	}

	// Verify DB remains completely untouched (unbootstrapped, 0 networks, 0 audits).
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.GetInstallation(ctx); err == nil {
		t.Fatal("non-root invocation mutated installation state")
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil || len(audits.Items) != 0 {
		t.Fatalf("non-root invocation wrote audit events: %d (err=%v)", len(audits.Items), err)
	}
}
