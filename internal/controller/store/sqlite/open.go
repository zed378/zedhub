package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// DefaultBusyTimeoutMS is the ADR-061 per-connection busy timeout (initial value).
	DefaultBusyTimeoutMS = 5000
	// DefaultMaxOpenConns is an initial value for PG-12; must stay >= 2 so readers and
	// Goose migration locking do not contend for a single pool slot.
	DefaultMaxOpenConns = 4
	// DefaultMaxIdleConns is an initial value for PG-12.
	DefaultMaxIdleConns = 4
)

// Config configures opening the SQLite WAL repository.
type Config struct {
	Path                 string
	MaxOpenConns         int
	MaxIdleConns         int
	MigrationLockTimeout time.Duration
}

// Store implements store.Repository backed by SQLite in WAL mode (ADR-004, ADR-061, ADR-066).
type Store struct {
	*shared
	guard *guard
}

// shared is the state that every view of one open database uses.
type shared struct {
	db        *sql.DB
	writeGate chan struct{}

	lockMu        sync.Mutex
	lifecycleLock *os.File

	// Test-only fault hook (always nil in production builds).
	faultMu   sync.Mutex
	faultStep string
}

var _ store.Repository = (*Store)(nil)

type sqliteConnector struct {
	drv *sqlite.Driver
	dsn string
}

func (c *sqliteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	execConn, ok := conn.(sqlite.ExecQuerierContext)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("unexpected sqlite connection type: %w", store.ErrStorage)
	}
	if err := configureAndVerifyConnection(ctx, execConn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *sqliteConnector) Driver() driver.Driver {
	return c.drv
}

// Open opens and verifies the SQLite WAL database, applies embedded Goose migrations under lock,
// and returns a ready Repository. Startup fails closed on pragma verification failure, dirty
// migrations, newer schemas, or integrity/foreign-key errors (ADR-036, ADR-061, ADR-066).
func Open(ctx context.Context, cfg Config) (*Store, error) {
	migrations, err := fs.Sub(embeddedMigrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("load embedded migrations: %w", store.ErrStorage)
	}
	return openWithMigrations(ctx, cfg, migrations, true)
}

// OpenExisting opens an already-initialized SQLite WAL database without running any migrations,
// failing closed if the database is missing/uninitialized or has an older, dirty, or newer schema
// (ADR-070, ADR-080). Intended for zedhub-controller admin CLI commands.
func OpenExisting(ctx context.Context, cfg Config) (*Store, error) {
	migrations, err := fs.Sub(embeddedMigrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("load embedded migrations: %w", store.ErrStorage)
	}
	return openWithMigrations(ctx, cfg, migrations, false)
}

func openWithMigrations(ctx context.Context, cfg Config, migrationsFS fs.FS, migrate bool) (*Store, error) {
	if strings.TrimSpace(cfg.Path) == "" {
		return nil, fmt.Errorf("%w: database path is required", store.ErrInvalidInput)
	}
	absPath, err := filepath.Abs(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid database path", store.ErrInvalidInput)
	}
	if strings.ContainsRune(absPath, '?') {
		return nil, fmt.Errorf("%w: invalid database path character", store.ErrInvalidInput)
	}
	if !migrate {
		dirInfo, dirErr := os.Stat(filepath.Dir(absPath))
		if dirErr != nil {
			if errors.Is(dirErr, os.ErrNotExist) {
				return nil, store.ErrSchemaUninitialized
			}
			return nil, fmt.Errorf("stat database directory: %w", store.ErrStorage)
		}
		if !dirInfo.IsDir() {
			return nil, fmt.Errorf("%w: database parent path is not a directory", store.ErrInvalidInput)
		}
	}

	// Hold the shared lifecycle lock before checking the restore marker or opening SQLite,
	// so restore cannot acquire the exclusive lock and swap files in between (ADR-232).
	lifecycleFile, err := acquireSharedLifecycleLock(ctx, absPath, migrate)
	if err != nil {
		return nil, err
	}
	releaseLock := true
	defer func() {
		if releaseLock {
			_ = releaseLifecycleLockFile(lifecycleFile)
		}
	}()

	if err := checkRestoreMarker(absPath); err != nil {
		return nil, err
	}

	if !migrate {
		info, statErr := os.Stat(absPath)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				return nil, store.ErrSchemaUninitialized
			}
			return nil, fmt.Errorf("stat database: %w", store.ErrStorage)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("%w: database path is a directory", store.ErrInvalidInput)
		}
	}

	drv := &sqlite.Driver{}

	// _txlock=immediate ensures every read-write BeginTx executes BEGIN IMMEDIATE (ADR-061, ADR-066);
	// ReadOnly BeginTx still uses deferred WAL read snapshots.
	dsn := absPath + "?_txlock=immediate&_error_rc=1"
	db := sql.OpenDB(&sqliteConnector{drv: drv, dsn: dsn})

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = DefaultMaxOpenConns
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = DefaultMaxIdleConns
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, mapSQLiteError("open sqlite", err)
	}

	var checkErr error
	if migrate {
		checkErr = runMigrationsAndValidate(ctx, db, absPath, migrationsFS, cfg.MigrationLockTimeout)
	} else {
		checkErr = verifyExistingSchema(ctx, db, absPath, migrationsFS, cfg.MigrationLockTimeout)
	}
	if checkErr != nil {
		_ = db.Close()
		return nil, checkErr
	}

	releaseLock = false
	return &Store{shared: &shared{
		db:            db,
		writeGate:     make(chan struct{}, 1),
		lifecycleLock: lifecycleFile,
	}}, nil
}

// configureAndVerifyConnection enforces and verifies all four ADR-061 settings on every
// newly opened physical pool connection, failing initialization if any cannot be confirmed.
func configureAndVerifyConnection(ctx context.Context, conn sqlite.ExecQuerierContext) error {
	// Set busy_timeout first so subsequent persistent WAL pragma changes respect it.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", DefaultBusyTimeoutMS), nil); err != nil {
		return err
	}
	if err := verifyIntPragma(ctx, conn, "PRAGMA busy_timeout", DefaultBusyTimeoutMS); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys = ON", nil); err != nil {
		return err
	}
	if err := verifyIntPragma(ctx, conn, "PRAGMA foreign_keys", 1); err != nil {
		return err
	}

	if err := ensureWALMode(ctx, conn); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, "PRAGMA synchronous = FULL", nil); err != nil {
		return err
	}
	if err := verifyIntPragma(ctx, conn, "PRAGMA synchronous", 2); err != nil {
		return err
	}
	return nil
}

var errTextPragmaMismatch = errors.New("text pragma mismatch")

func walSetupBusy(err error) bool {
	var sqErr *sqlite.Error
	return errors.As(err, &sqErr) && sqErr.Code()&0xff == sqlite3.SQLITE_BUSY
}

func ensureWALMode(ctx context.Context, conn sqlite.ExecQuerierContext) error {
	if err := verifyTextPragma(ctx, conn, "PRAGMA journal_mode", "wal"); !errors.Is(err, errTextPragmaMismatch) && !walSetupBusy(err) {
		return err
	}

	// ADR-074: Only the switch to WAL mode at connection setup may retry on SQLITE_BUSY
	// (15 ms steps bounded by busy_timeout), because SQLite can return busy immediately
	// without waiting for busy_timeout when connections race to upgrade a new database
	// from DELETE to WAL mode.
	deadline := time.Now().Add(DefaultBusyTimeoutMS * time.Millisecond)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "PRAGMA journal_mode = WAL", nil)
		if err == nil {
			return verifyTextPragma(ctx, conn, "PRAGMA journal_mode", "wal")
		}
		if !walSetupBusy(err) {
			return err
		}
		if checkErr := verifyTextPragma(ctx, conn, "PRAGMA journal_mode", "wal"); !errors.Is(checkErr, errTextPragmaMismatch) && !walSetupBusy(checkErr) {
			return checkErr
		}
		if time.Now().After(deadline) {
			return err
		}
		timer := time.NewTimer(15 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func verifyIntPragma(ctx context.Context, conn sqlite.ExecQuerierContext, query string, want int64) error {
	rows, err := conn.QueryContext(ctx, query, nil)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	vals := make([]driver.Value, 1)
	if err := rows.Next(vals); err != nil {
		return err
	}
	got, ok := vals[0].(int64)
	if !ok || got != want {
		return fmt.Errorf("pragma mismatch: got %v, want %d", vals[0], want)
	}
	return nil
}

func verifyTextPragma(ctx context.Context, conn sqlite.ExecQuerierContext, query string, want string) error {
	rows, err := conn.QueryContext(ctx, query, nil)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	vals := make([]driver.Value, 1)
	if err := rows.Next(vals); err != nil {
		return err
	}
	got, ok := vals[0].(string)
	if !ok {
		return store.ErrStorage
	}
	if !strings.EqualFold(got, want) {
		return errTextPragmaMismatch
	}
	return nil
}

// Ping verifies database connectivity and pool pragma health.
func (s *Store) Ping(ctx context.Context) error {
	return mapSQLiteError("ping", s.db.PingContext(ctx))
}

// SchemaVersion returns the highest applied migration version from goose_db_version.
func (s *Store) SchemaVersion(ctx context.Context) (int64, error) {
	var ver sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&ver); err != nil {
		return 0, mapSQLiteError("schema version", err)
	}
	if !ver.Valid {
		return 0, store.ErrDirtyMigration
	}
	return ver.Int64, nil
}

// Close closes the underlying SQLite database pool and releases the lifecycle lock.
func (s *Store) Close() error {
	var dbErr error
	if s.db != nil {
		dbErr = mapSQLiteError("close", s.db.Close())
	}
	s.lockMu.Lock()
	f := s.lifecycleLock
	s.lifecycleLock = nil
	s.lockMu.Unlock()
	lockErr := releaseLifecycleLockFile(f)
	if dbErr != nil {
		return dbErr
	}
	return lockErr
}

// withWriteTx executes fn inside a serialized BEGIN IMMEDIATE transaction.
// Every state-changing repository method runs through this boundary.
func (s *Store) withWriteTx(ctx context.Context, op string, fn func(tx *sql.Tx) error) error {
	// P1-01: a queued request must be cancellable without waiting for another
	// transaction's disk I/O; retain ADR-069's single-writer serialization.
	if err := ctx.Err(); err != nil {
		return mapSQLiteError(op, err)
	}
	select {
	case s.writeGate <- struct{}{}:
		defer func() { <-s.writeGate }()
	case <-ctx.Done():
		return mapSQLiteError(op, ctx.Err())
	}
	// P1-01/AB-21: select may acquire a ready gate after cancellation; do not
	// begin database work or mask cancellation with a pool shutdown error.
	if err := ctx.Err(); err != nil {
		return mapSQLiteError(op, err)
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: false})
	if err != nil {
		return mapSQLiteError(op, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	userID, err := s.guard.beforeWrite(ctx, tx)
	if err != nil {
		return mapTxError(ctx, op, err)
	}
	if err := fn(tx); err != nil {
		return mapTxError(ctx, op, err)
	}
	if err := s.guard.afterWrite(ctx, tx, userID); err != nil {
		return mapTxError(ctx, op, err)
	}
	if err := s.checkFault("commit"); err != nil {
		return mapSQLiteError(op, err)
	}
	if err := tx.Commit(); err != nil {
		return mapTxError(ctx, op, err)
	}
	committed = true
	return nil
}

// mapTxError reports a transaction that database/sql rolled back on
// cancellation as that cancellation, not as a storage fault that would fail a
// clean controller stop.
func mapTxError(ctx context.Context, op string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, sql.ErrTxDone) {
		err = ctxErr
	}
	return mapSQLiteError(op, err)
}

// withReadTx executes fn inside a consistent WAL read-only snapshot transaction.
func (s *Store) withReadTx(ctx context.Context, op string, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return mapSQLiteError(op, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if _, err := s.guard.check(ctx, tx); err != nil {
		return mapTxError(ctx, op, err)
	}
	if err := fn(tx); err != nil {
		return mapTxError(ctx, op, err)
	}
	return nil
}
