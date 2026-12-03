package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

// BootstrapInstallation records the single-row installation state and its system.bootstrap
// audit event in one immediate write transaction (ADR-069, ADR-071, Hard rule 8).
// A repeat invocation returns store.ErrAlreadyBootstrapped without modifying any table.
func (s *Store) BootstrapInstallation(ctx context.Context, params store.BootstrapInstallationParams) (*store.Installation, error) {
	if params.InstallationID.IsZero() {
		return nil, fmt.Errorf("%w: installation_id is required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	if params.Audit.Action != store.AuditActionSystemBootstrap {
		return nil, fmt.Errorf("%w: bootstrap audit action must be %s", store.ErrInvalidInput, store.AuditActionSystemBootstrap)
	}

	audit := params.Audit
	instID := params.InstallationID
	if audit.TargetID == nil {
		audit.TargetID = &instID
	} else if *audit.TargetID != instID {
		return nil, fmt.Errorf("%w: audit target_id must match installation_id", store.ErrInvalidInput)
	}

	var out store.Installation
	err := s.withWriteTx(ctx, "bootstrap installation", func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM installation`).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			return store.ErrAlreadyBootstrapped
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (1, ?, ?)`,
			instID.String(), params.BootstrappedAt,
		); err != nil {
			return err
		}

		if err := s.insertAuditEvent(ctx, tx, nil, audit); err != nil {
			return err
		}

		out = store.Installation{
			InstallationID: instID,
			BootstrappedAt: params.BootstrappedAt,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// GetInstallation reads the persisted one-time bootstrap state, returning store.ErrNotFound
// if the installation has not been bootstrapped yet (ADR-071).
func (s *Store) GetInstallation(ctx context.Context) (*store.Installation, error) {
	var out *store.Installation
	err := s.withReadTx(ctx, "get installation", func(tx *sql.Tx) error {
		var idStr string
		var bootstrappedAt int64
		if err := tx.QueryRowContext(
			ctx,
			`SELECT installation_id, bootstrapped_at FROM installation WHERE singleton_key = 1`,
		).Scan(&idStr, &bootstrappedAt); err != nil {
			return err
		}
		id, err := store.ParseID(idStr)
		if err != nil {
			return store.ErrStorage
		}
		out = &store.Installation{
			InstallationID: id,
			BootstrappedAt: bootstrappedAt,
		}
		return nil
	})
	return out, err
}
