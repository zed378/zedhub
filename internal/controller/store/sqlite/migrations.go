package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/zed378/zedhub/internal/controller/store"
)

//go:embed migrations/*.sql
var embeddedMigrationsFS embed.FS

var requiredApplicationTables = []string{
	"networks",
	"nodes",
	"node_public_keys",
	"address_allocations",
	"preauth_credentials",
	"enrollment_retry_bindings",
	"audit_events",
	"netmap_outbox",
	"echo_grants",
	"installation",
}

// laterApplicationTables are required only once the migration that creates
// them is applied, so a schema opened at an older version still validates.
var laterApplicationTables = map[string]int64{
	"history_epoch":             6,  // ADR-114
	"node_address_reservations": 7,  // ADR-142
	"relays":                    8,  // P2-04
	"relay_map_state":           8,  // P2-04
	"relay_signing_keys":        8,  // P2-04
	"relay_revocations":         8,  // P2-04
	"users":                     9,  // P3-01
	"totp_credentials":          9,  // P3-01
	"totp_recovery_codes":       9,  // P3-01
	"role_bindings":             9,  // P3-01
	"login_throttle":            9,  // P3-01
	"sessions":                  10, // P3-02
	"management_replays":        11, // P3-04
	"policy_revisions":          12, // P3-05
	"tags":                      14, // P3-08
	"node_tags":                 14, // P3-08
	"preauth_credential_tags":   14, // P3-08
	"join_requests":             15, // P3-08
	"dns_settings":              16, // P3-09
	"network_dns":               16, // P3-09
	"api_tokens":                17, // P4-01
	"api_token_bindings":        17, // P4-01
	"subnet_routes":             18, // P4-04
	"exit_routes":               19, // P4-05
}

// fileMigrationLocker implements goose/lock.Locker using an in-process gate plus
// an OS advisory file lock on <dbPath>.migrate.lock so concurrent processes serialize
// startup migrations without adding unapproved tables to the SQLite schema (ADR-036).
type fileMigrationLocker struct {
	lockPath string
	timeout  time.Duration

	gate chan struct{}
	file *os.File
}

var _ lock.Locker = (*fileMigrationLocker)(nil)

func newFileMigrationLocker(dbPath string, timeout time.Duration) *fileMigrationLocker {
	if timeout <= 0 {
		timeout = 5 * time.Second // initial value matching busy_timeout
	}
	return &fileMigrationLocker{
		lockPath: dbPath + ".migrate.lock",
		timeout:  timeout,
		gate:     make(chan struct{}, 1),
	}
}

func (l *fileMigrationLocker) Lock(ctx context.Context, _ *sql.DB) error {
	// P1-01/ADR-036: cancellation also bounds the wait for a local owner, and
	// must be checked before creating files or acquiring an available OS lock.
	select {
	case l.gate <- struct{}{}:
	case <-ctx.Done():
		return errors.Join(store.ErrMigrationLock, ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		<-l.gate
		return errors.Join(store.ErrMigrationLock, err)
	}

	if err := os.MkdirAll(filepath.Dir(l.lockPath), 0o700); err != nil {
		<-l.gate
		return fmt.Errorf("create lock dir: %w", store.ErrMigrationLock)
	}

	// #nosec G304 -- lockPath is derived strictly from the operator-configured DB path.
	f, err := os.OpenFile(l.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		<-l.gate
		return fmt.Errorf("open migration lock: %w", store.ErrMigrationLock)
	}

	deadline := time.Now().Add(l.timeout)
	for {
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			<-l.gate
			return errors.Join(store.ErrMigrationLock, err)
		}
		acquired, lockErr := tryFlock(f)
		if lockErr != nil {
			_ = f.Close()
			<-l.gate
			return fmt.Errorf("acquire migration lock: %w", store.ErrMigrationLock)
		}
		if acquired {
			l.file = f
			return nil
		}
		if err := ctx.Err(); err != nil {
			_ = f.Close()
			<-l.gate
			return errors.Join(store.ErrMigrationLock, err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			<-l.gate
			return store.ErrMigrationLock
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			_ = f.Close()
			<-l.gate
			return errors.Join(store.ErrMigrationLock, ctx.Err())
		case <-timer.C:
		}
	}
}

func (l *fileMigrationLocker) Unlock(_ context.Context, _ *sql.DB) error {
	f := l.file
	l.file = nil
	var err error
	if f != nil {
		err = unlockFlock(f)
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}
	<-l.gate
	if err != nil {
		// AB-21: OS unlock/close diagnostics must not escape the lock boundary.
		return fmt.Errorf("release migration lock: %w", store.ErrMigrationLock)
	}
	return nil
}

func runMigrationsAndValidate(ctx context.Context, db *sql.DB, dbPath string, migrationsFS fs.FS, lockTimeout time.Duration) error {
	locker := newFileMigrationLocker(dbPath, lockTimeout)

	provider, err := goose.NewProvider(
		goose.DialectSQLite3,
		db,
		migrationsFS,
		goose.WithLocker(locker),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return mapSQLiteError("init migration provider", err)
	}

	sources := provider.ListSources()
	if len(sources) == 0 {
		return fmt.Errorf("no embedded migrations: %w", store.ErrStorage)
	}
	knownVersions := make(map[int64]struct{}, len(sources))
	var maxEmbedded int64
	for _, src := range sources {
		knownVersions[src.Version] = struct{}{}
		if src.Version > maxEmbedded {
			maxEmbedded = src.Version
		}
	}

	// Acquire the migration lock across pre-flight inspection, Goose Up, and post-flight validation
	// so concurrent processes cannot interleave inspection and DDL (ADR-036, ADR-061).
	if err := locker.Lock(ctx, db); err != nil {
		return err
	}
	_, _, preErr := inspectGooseState(ctx, db, knownVersions, maxEmbedded)
	if unlockErr := locker.Unlock(ctx, db); unlockErr != nil && preErr == nil {
		preErr = unlockErr
	}
	if preErr != nil {
		return preErr
	}

	if _, err := provider.Up(ctx); err != nil {
		return mapSQLiteError("apply migrations", err)
	}

	if err := locker.Lock(ctx, db); err != nil {
		return err
	}
	defer func() {
		_ = locker.Unlock(ctx, db)
	}()

	if _, _, err := inspectGooseState(ctx, db, knownVersions, maxEmbedded); err != nil {
		return err
	}
	if err := validatePostMigrationDB(ctx, db); err != nil {
		return err
	}
	return nil
}

// verifyExistingSchema verifies that the database is already migrated to the exact embedded
// schema version without running any migrations or altering schema state (ADR-070, ADR-080).
func verifyExistingSchema(ctx context.Context, db *sql.DB, dbPath string, migrationsFS fs.FS, lockTimeout time.Duration) error {
	locker := newFileMigrationLocker(dbPath, lockTimeout)

	provider, err := goose.NewProvider(
		goose.DialectSQLite3,
		db,
		migrationsFS,
		goose.WithLocker(locker),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return mapSQLiteError("init migration provider", err)
	}

	sources := provider.ListSources()
	if len(sources) == 0 {
		return fmt.Errorf("no embedded migrations: %w", store.ErrStorage)
	}
	knownVersions := make(map[int64]struct{}, len(sources))
	var maxEmbedded int64
	for _, src := range sources {
		knownVersions[src.Version] = struct{}{}
		if src.Version > maxEmbedded {
			maxEmbedded = src.Version
		}
	}

	if err := locker.Lock(ctx, db); err != nil {
		return err
	}
	defer func() {
		_ = locker.Unlock(ctx, db)
	}()

	tableExists, maxApplied, err := inspectGooseState(ctx, db, knownVersions, maxEmbedded)
	if err != nil {
		return err
	}
	if !tableExists {
		return store.ErrSchemaUninitialized
	}
	if maxApplied < maxEmbedded {
		return store.ErrSchemaTooOld
	}
	return validatePostMigrationDB(ctx, db)
}

// inspectGooseState enforces ADR-061's strict dirty-migration and newer-schema rules
// before serving. Goose itself ignores is_applied=0 and newer DB versions in UpVersions,
// so we check goose_db_version directly and fail closed without altering it.
func inspectGooseState(ctx context.Context, db *sql.DB, knownVersions map[int64]struct{}, maxEmbedded int64) (bool, int64, error) {
	var tableExists int
	if err := db.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`,
		goose.DefaultTablename,
	).Scan(&tableExists); err != nil {
		return false, 0, mapSQLiteError("check migration table", err)
	}
	if tableExists == 0 {
		return false, 0, nil
	}

	rows, err := db.QueryContext(ctx, `SELECT version_id, is_applied FROM goose_db_version ORDER BY id ASC`)
	if err != nil {
		return true, 0, mapSQLiteError("read migration state", err)
	}
	defer func() { _ = rows.Close() }()

	rowCount := 0
	hasZero := false
	var maxApplied int64
	applied := make(map[int64]struct{}, len(knownVersions))
	for rows.Next() {
		var versionID int64
		var isApplied int
		if err := rows.Scan(&versionID, &isApplied); err != nil {
			return true, 0, mapSQLiteError("scan migration state", err)
		}
		rowCount++
		if isApplied != 1 {
			return true, 0, store.ErrDirtyMigration
		}
		if versionID == 0 {
			if hasZero {
				return true, 0, store.ErrDirtyMigration
			}
			hasZero = true
			continue
		}
		if versionID > maxEmbedded {
			return true, 0, store.ErrSchemaTooNew
		}
		if _, ok := knownVersions[versionID]; !ok {
			return true, 0, store.ErrDirtyMigration
		}
		if _, dup := applied[versionID]; dup {
			return true, 0, store.ErrDirtyMigration
		}
		applied[versionID] = struct{}{}
		if versionID > maxApplied {
			maxApplied = versionID
		}
	}
	if err := rows.Err(); err != nil {
		return true, 0, mapSQLiteError("iterate migration state", err)
	}
	if rowCount == 0 || !hasZero {
		return true, 0, store.ErrDirtyMigration
	}
	// Reject skipped intermediate migrations before Goose runs out-of-order DDL
	// or OpenExisting treats an incomplete schema as current (ADR-036, ADR-061).
	for v := range knownVersions {
		if v < maxApplied {
			if _, ok := applied[v]; !ok {
				return true, 0, store.ErrDirtyMigration
			}
		}
	}
	return true, maxApplied, nil
}

func validatePostMigrationDB(ctx context.Context, db *sql.DB) error {
	required := append([]string(nil), requiredApplicationTables...)
	var version sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&version); err != nil {
		return mapSQLiteError("validate schema version", err)
	}
	for table, since := range laterApplicationTables {
		if version.Int64 >= since {
			required = append(required, table)
		}
	}
	for _, table := range required {
		var count int
		if err := db.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`,
			table,
		).Scan(&count); err != nil {
			return mapSQLiteError("validate schema tables", err)
		}
		if count != 1 {
			return fmt.Errorf("missing required table: %w", store.ErrDirtyMigration)
		}
	}
	if version.Valid && version.Int64 >= 6 {
		var epochRows int
		if err := db.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM history_epoch WHERE singleton_key = 1`,
		).Scan(&epochRows); err != nil {
			return mapSQLiteError("validate history epoch row", err)
		}
		if epochRows != 1 {
			return fmt.Errorf("missing history_epoch singleton row: %w", store.ErrDirtyMigration)
		}
	}
	if version.Valid && version.Int64 >= 8 {
		var relayStateRows int
		if err := db.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM relay_map_state WHERE singleton_key = 1`,
		).Scan(&relayStateRows); err != nil {
			return mapSQLiteError("validate relay map state row", err)
		}
		if relayStateRows != 1 {
			return fmt.Errorf("missing relay_map_state singleton row: %w", store.ErrDirtyMigration)
		}
	}

	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil {
		return mapSQLiteError("integrity check", err)
	}
	if integrity != "ok" {
		return fmt.Errorf("integrity check failed: %w", store.ErrDirtyMigration)
	}

	fkRows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return mapSQLiteError("foreign key check", err)
	}
	defer func() { _ = fkRows.Close() }()
	if fkRows.Next() {
		return fmt.Errorf("foreign key check failed: %w", store.ErrForeignKey)
	}
	if err := fkRows.Err(); err != nil {
		return mapSQLiteError("foreign key check iterate", err)
	}
	return nil
}
