package abuse

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func openAdminTestDB(t *testing.T) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "state", "controller.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	_ = s.Close()
	return dbPath
}

func adminTestOpts(euid int) admin.Options {
	fixed := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	return admin.Options{
		HostGuard:     admin.NewHostGuardForTesting(func() int { return euid }),
		Now:           func() time.Time { return fixed },
		LocalPrefixes: func() ([]netip.Prefix, error) { return nil, nil },
	}
}

func TestAB01_AdminBootstrapCLI_OneTimeConcurrent(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)

	const racers = 8
	var wins atomic.Int32
	var conflicts atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out, errBuf bytes.Buffer
			<-start
			code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &out, &errBuf, "dev", opts)
			switch code {
			case admin.ExitOK:
				wins.Add(1)
			case admin.ExitConflict:
				conflicts.Add(1)
			default:
				t.Errorf("unexpected bootstrap exit %d (stderr=%q)", code, errBuf.String())
			}
		}()
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || conflicts.Load() != racers-1 {
		t.Fatalf("concurrent CLI bootstrap wins=%d conflicts=%d, want 1 and %d", wins.Load(), conflicts.Load(), racers-1)
	}
}

func TestAB01_Network_UnsupportedApprovalFailsClosed(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)

	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "approval-net",
		"--ipv4-prefix", "100.64.50.0/24",
		"--require-approval",
	}, &stdout, &stderr, "dev", opts)
	if code == admin.ExitOK {
		t.Fatal("network create with --require-approval unexpectedly succeeded")
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	nets, err := s.ListNetworks(ctx, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if len(nets.Items) != 0 {
		t.Fatalf("expected 0 networks persisted after rejected approval create, got %d", len(nets.Items))
	}

	// Create valid network, then verify --require-approval on update also fails closed.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "normal-net",
		"--ipv4-prefix", "100.64.51.0/24",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("valid network create exit = %d, stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "normal-net",
		"--db", dbPath,
		"--require-approval",
	}, &stdout, &stderr, "dev", opts)
	if code == admin.ExitOK {
		t.Fatal("network update with --require-approval unexpectedly succeeded")
	}

	n, err := s.GetNetworkByName(ctx, "normal-net")
	if err != nil {
		t.Fatalf("GetNetworkByName: %v", err)
	}
	if n.RequireApproval {
		t.Fatal("RequireApproval became true after rejected update")
	}
}

func TestAB01_AdminMutation_AuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "rollback-net",
		"--ipv4-prefix", "100.64.60.0/24",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("CreateNetwork setup exit = %d, stderr=%q", code, stderr.String())
	}

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()

	if _, err := raw.ExecContext(ctx, `
		CREATE TRIGGER ab01_fail_admin_audit BEFORE INSERT ON audit_events
		BEGIN
			SELECT RAISE(ABORT, 'injected admin audit failure');
		END;
	`); err != nil {
		t.Fatalf("create audit trigger: %v", err)
	}

	// Fault audit insert on CreateNetwork CLI.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "should-not-exist",
		"--ipv4-prefix", "100.64.61.0/24",
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("expected network create to fail on audit fault")
	}

	// Fault audit insert on UpdateNetwork CLI.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "rollback-net",
		"--db", dbPath,
		"--name", "mutated-name",
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("expected network update to fail on audit fault")
	}

	// Fault audit insert on DeleteNetwork CLI.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "delete", "rollback-net",
		"--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("expected network delete to fail on audit fault")
	}

	if _, err := raw.ExecContext(ctx, `DROP TRIGGER ab01_fail_admin_audit`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()

	if _, gErr := s.GetNetworkByName(ctx, "should-not-exist"); !errors.Is(gErr, store.ErrNotFound) {
		t.Fatalf("rolled-back network GetNetworkByName err = %v, want ErrNotFound", gErr)
	}
	got, err := s.GetNetworkByName(ctx, "rollback-net")
	if err != nil || got.Name != "rollback-net" {
		t.Fatalf("network mutated or deleted despite audit rollback: %+v err=%v", got, err)
	}
}
