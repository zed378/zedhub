package abuse

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

func TestAB01_Bootstrap_OneTimeEnforced(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ab01_bootstrap.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700014000)
	const racers = 12
	var wins atomic.Int32
	var alreadyErrs atomic.Int32
	var winnerID store.ID
	var mu sync.Mutex

	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := newID(t)
			ts := now + int64(idx)
			<-start
			inst, bErr := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
				InstallationID: id,
				BootstrappedAt: ts,
				Audit:          auditFor(store.AuditActionSystemBootstrap, "installation", &id, ts),
			})
			switch {
			case bErr == nil:
				wins.Add(1)
				mu.Lock()
				winnerID = inst.InstallationID
				mu.Unlock()
			case errors.Is(bErr, store.ErrAlreadyBootstrapped):
				alreadyErrs.Add(1)
				if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(bErr.Error())); scanErr != nil {
					t.Errorf("already-bootstrapped error failed diag scan: %v", scanErr)
				}
			default:
				t.Errorf("unexpected bootstrap error: %v", bErr)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || alreadyErrs.Load() != racers-1 {
		t.Fatalf("concurrent bootstrap wins=%d alreadyErrs=%d, want 1 and %d", wins.Load(), alreadyErrs.Load(), racers-1)
	}

	// Sequential repeat after concurrent winner must also fail closed without mutating state.
	repeatID := newID(t)
	if _, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: repeatID,
		BootstrappedAt: now + 999,
		Audit:          auditFor(store.AuditActionSystemBootstrap, "installation", &repeatID, now+999),
	}); !errors.Is(err, store.ErrAlreadyBootstrapped) {
		t.Fatalf("sequential repeat err = %v, want ErrAlreadyBootstrapped", err)
	}

	// Verify exactly one installation row in SQLite and one system.bootstrap audit event.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var rowCount int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM installation`).Scan(&rowCount); err != nil {
		t.Fatalf("count installation rows: %v", err)
	}
	if rowCount != 1 {
		t.Fatalf("installation row count = %d, want 1", rowCount)
	}

	inst, err := s.GetInstallation(ctx)
	if err != nil {
		t.Fatalf("GetInstallation: %v", err)
	}
	if inst.InstallationID != winnerID {
		t.Fatalf("stored InstallationID = %s, want %s", inst.InstallationID, winnerID)
	}

	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(audits.Items) != 1 {
		t.Fatalf("audit event count = %d, want 1", len(audits.Items))
	}
	ev := audits.Items[0]
	if ev.Action != store.AuditActionSystemBootstrap || ev.NetworkID != nil || !bytes.Equal(ev.TargetID, winnerID.Bytes()) {
		t.Fatalf("unexpected bootstrap audit event: %+v", ev)
	}
}

func TestAB01_Bootstrap_AuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ab01_bootstrap_rollback.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Inject a real SQLite failure on audit_events insert via a temporary trigger.
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	if _, err := raw.ExecContext(ctx, `
		CREATE TRIGGER ab01_fail_audit BEFORE INSERT ON audit_events
		BEGIN
			SELECT RAISE(ABORT, 'injected audit write failure');
		END;
	`); err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}

	now := int64(1700015000)
	instID := newID(t)
	_, bErr := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now,
		Audit:          auditFor(store.AuditActionSystemBootstrap, "installation", &instID, now),
	})
	if bErr == nil {
		t.Fatal("expected injected audit failure to fail bootstrap")
	}
	if strings.Contains(bErr.Error(), "injected audit write failure") {
		t.Fatalf("repository error leaked SQLite trigger detail: %v", bErr)
	}

	if _, err := s.GetInstallation(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetInstallation after audit failure err = %v, want ErrNotFound", err)
	}
	var rowCount int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM installation`).Scan(&rowCount); err != nil {
		t.Fatalf("count installation rows: %v", err)
	}
	if rowCount != 0 {
		t.Fatalf("installation row count after rollback = %d, want 0", rowCount)
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(audits.Items) != 0 {
		t.Fatalf("audit count after rollback = %d, want 0", len(audits.Items))
	}

	// Removing the fault allows bootstrap to succeed cleanly.
	if _, err := raw.ExecContext(ctx, `DROP TRIGGER ab01_fail_audit`); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	if _, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now + 1,
		Audit:          auditFor(store.AuditActionSystemBootstrap, "installation", &instID, now+1),
	}); err != nil {
		t.Fatalf("BootstrapInstallation after fault cleared: %v", err)
	}
}
