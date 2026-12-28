package sqlite

import (
	"context"
	"database/sql"
	"io/fs"

	moderncsqlite "modernc.org/sqlite"

	"github.com/zed378/zedhub/internal/controller/store"
)

// FaultStep identifies a test-only fault-injection point inside write transactions.
type FaultStep string

const (
	FaultRevisionBump FaultStep = "revision_bump"
	FaultAuditInsert  FaultStep = "audit_insert"
	FaultOutboxInsert FaultStep = "outbox_insert"
	FaultPolicyInsert FaultStep = "policy_insert"
	FaultPolicyHead   FaultStep = "policy_head"
	FaultCommit       FaultStep = "commit"
	FaultNodeTags     FaultStep = "node_tags"
	FaultJoinClose    FaultStep = "join_close"
	FaultTokenBind    FaultStep = "token_bindings"
	FaultTokenRevoke  FaultStep = "token_revoke"
)

// RawDBForTesting exposes the underlying *sql.DB exclusively for sqlite package tests.
func (s *Store) RawDBForTesting() *sql.DB {
	return s.db
}

// SetFaultHookForTesting injects or clears a deterministic failure point in write transactions.
func (s *Store) SetFaultHookForTesting(step FaultStep) {
	s.faultMu.Lock()
	s.faultStep = string(step)
	s.faultMu.Unlock()
}

// OpenWithMigrationsForTesting opens a SQLite store using a caller-supplied migration FS.
func OpenWithMigrationsForTesting(ctx context.Context, cfg Config, migrationsFS fs.FS) (*Store, error) {
	return openWithMigrations(ctx, cfg, migrationsFS, true)
}

// EnsureWALModeForTesting exposes ensureWALMode for deterministic WAL retry cancellation tests (ADR-074).
func EnsureWALModeForTesting(ctx context.Context, conn moderncsqlite.ExecQuerierContext) error {
	return ensureWALMode(ctx, conn)
}

// ApprovedRoutesForTesting exposes approvedRoutesTx for sqlite package tests.
func (s *Store) ApprovedRoutesForTesting(ctx context.Context, networkID store.ID) ([]store.SubnetRoute, error) {
	var out []store.SubnetRoute
	err := s.withReadTx(ctx, "approved routes for testing", func(tx *sql.Tx) (err error) {
		out, err = approvedRoutesTx(ctx, tx, networkID)
		return err
	})
	return out, err
}
