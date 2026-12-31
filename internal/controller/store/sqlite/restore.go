package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/pressly/goose/v3"
	"modernc.org/sqlite"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// RestoreEpochAdvance raises the 32-bit history_epoch base on restore (ADR-161, initial value).
	RestoreEpochAdvance int64 = 1 << 20 // 1,048,576
	// RestoreRevisionAdvance raises policy, relay-map, and relay-feed revisions on restore
	// so agents and relays do not reject restored state against stored floors (ADR-161, ADR-232).
	RestoreRevisionAdvance int64 = 1 << 32 // 4,294,967,296
)

// CandidateSummary describes a validated backup candidate without mutating it.
type CandidateSummary struct {
	InstallationID store.ID
	SchemaVersion  int64
	Networks       int64
	Nodes          store.NetworkNodeCounts
	Users          int64
	NewestAuditAt  *int64
}

// RestoreSummary reports the counters committed by PrepareRestore (ADR-161, ADR-232).
type RestoreSummary struct {
	InstallationID          store.ID
	HistoryEpochBefore      int64
	HistoryEpochAfter       int64
	RelayMapRevisionBefore  int64
	RelayMapRevisionAfter   int64
	RelayFeedRevisionBefore int64
	RelayFeedRevisionAfter  int64
	Networks                int64
	DisabledNodes           int64
	RevokedPreAuthKeys      int64
	VoidedJoinRequests      int64
	RevokedSessions         int64
	RevokedAPITokens        int64
	DeletedReplays          int64
	DeletedLoginThrottles   int64
	DeletedOutboxRows       int64
}

// CheckCandidate validates a single-file SQLite candidate without writing to it:
// integrity_check, foreign_key_check, schema version, dirty state, required tables,
// and singleton rows. It accepts the current schema or any older embedded schema.
func CheckCandidate(ctx context.Context, path string) (*CandidateSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absPath, err := normalizeDBPath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, store.ErrSchemaUninitialized
		}
		return nil, fmt.Errorf("stat candidate: %w", store.ErrStorage)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: candidate path is a directory", store.ErrInvalidInput)
	}

	// Refuse a candidate that still has a WAL sidecar so immutable=1 can never ignore committed frames.
	if _, walErr := os.Stat(absPath + "-wal"); walErr == nil {
		return nil, fmt.Errorf("candidate has wal sidecar: %w", store.ErrDirtyMigration)
	} else if !errors.Is(walErr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat candidate wal: %w", store.ErrStorage)
	}

	migrationsFS, err := fs.Sub(embeddedMigrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("load embedded migrations: %w", store.ErrStorage)
	}
	db, err := openReadOnlyCandidate(ctx, absPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	knownVersions, maxEmbedded, err := embeddedMigrationVersions(db, migrationsFS)
	if err != nil {
		return nil, err
	}

	if err := checkIntegrityAndForeignKeys(ctx, db); err != nil {
		return nil, err
	}

	tableExists, maxApplied, err := inspectGooseState(ctx, db, knownVersions, maxEmbedded)
	if err != nil {
		return nil, err
	}
	if !tableExists {
		return nil, store.ErrSchemaUninitialized
	}
	if err := checkTablesAndSingletons(ctx, db, maxApplied); err != nil {
		return nil, err
	}

	summary := &CandidateSummary{SchemaVersion: maxApplied}
	var instRaw string
	if err := db.QueryRowContext(ctx, `SELECT installation_id FROM installation LIMIT 1`).Scan(&instRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("missing installation row: %w", store.ErrDirtyMigration)
		}
		return nil, mapSQLiteError("read installation", err)
	}
	summary.InstallationID, err = store.ParseID(instRaw)
	if err != nil {
		return nil, err
	}

	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM networks`).Scan(&summary.Networks); err != nil {
		return nil, mapSQLiteError("count networks", err)
	}

	nodeRows, err := db.QueryContext(ctx, `SELECT state, COUNT(*) FROM nodes GROUP BY state`)
	if err != nil {
		return nil, mapSQLiteError("count nodes", err)
	}
	defer func() { _ = nodeRows.Close() }()
	for nodeRows.Next() {
		var state string
		var cnt int64
		if err := nodeRows.Scan(&state, &cnt); err != nil {
			return nil, mapSQLiteError("scan node counts", err)
		}
		summary.Nodes.Total += cnt
		switch store.NodeState(state) {
		case store.NodeStateActive:
			summary.Nodes.Active += cnt
		case store.NodeStateDisabled:
			summary.Nodes.Disabled += cnt
		case store.NodeStateExpired:
			summary.Nodes.Expired += cnt
		case store.NodeStateRemoved:
			summary.Nodes.Removed += cnt
		}
	}
	if err := nodeRows.Err(); err != nil {
		return nil, mapSQLiteError("iterate node counts", err)
	}

	if maxApplied >= 9 {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE state <> 'deleted'`).Scan(&summary.Users); err != nil {
			return nil, mapSQLiteError("count users", err)
		}
	}

	var newest sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(occurred_at) FROM audit_events`).Scan(&newest); err != nil {
		return nil, mapSQLiteError("newest audit event", err)
	}
	if newest.Valid {
		v := newest.Int64
		summary.NewestAuditAt = &v
	}

	return summary, nil
}

// PrepareRestore migrates an older schema candidate forward, refuses a newer or dirty
// schema, applies all ADR-161 and ADR-232 point 6 mutations plus audit events in one
// transaction, checkpoints and switches out of WAL mode, and fsyncs the resulting
// single-file candidate.
func PrepareRestore(ctx context.Context, path string, nowUnix int64) (*RestoreSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absPath, err := normalizeDBPath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, store.ErrSchemaUninitialized
		}
		return nil, fmt.Errorf("stat candidate: %w", store.ErrStorage)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%w: candidate path is a directory", store.ErrInvalidInput)
	}

	s, err := Open(ctx, Config{Path: absPath, MaxOpenConns: 2, MaxIdleConns: 2})
	if err != nil {
		return nil, err
	}
	summary, txErr := s.prepareRestore(ctx, nowUnix)
	closeErr := s.Close()
	if txErr != nil {
		return nil, txErr
	}
	if closeErr != nil {
		return nil, closeErr
	}

	if err := flattenCandidateToSingleFile(ctx, absPath); err != nil {
		return nil, err
	}
	return summary, nil
}

func (s *Store) prepareRestore(ctx context.Context, nowUnix int64) (*RestoreSummary, error) {
	var summary RestoreSummary
	err := s.withWriteTx(ctx, "prepare restore", func(tx *sql.Tx) error {
		var instRaw string
		if err := tx.QueryRowContext(ctx, `SELECT installation_id FROM installation LIMIT 1`).Scan(&instRaw); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrDirtyMigration
			}
			return err
		}
		instID, err := store.ParseID(instRaw)
		if err != nil {
			return err
		}
		summary.InstallationID = instID

		var epoch int64
		if err := tx.QueryRowContext(ctx, `SELECT value FROM history_epoch WHERE singleton_key = 1`).Scan(&epoch); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrDirtyMigration
			}
			return err
		}
		// Refuse when value + RestoreEpochAdvance reaches MaxUint32 because NextHistoryEpoch
		// must still be able to increment by 1 at the next serve start (ADR-161).
		if epoch < 0 || epoch >= math.MaxUint32-RestoreEpochAdvance {
			return store.ErrHistoryEpochExhausted
		}
		summary.HistoryEpochBefore = epoch
		summary.HistoryEpochAfter = epoch + RestoreEpochAdvance
		if _, err := tx.ExecContext(ctx, `UPDATE history_epoch SET value = ? WHERE singleton_key = 1`, summary.HistoryEpochAfter); err != nil {
			return err
		}

		var mapRev, feedRev int64
		var existingCutoff sql.NullInt64
		if err := tx.QueryRowContext(
			ctx,
			`SELECT revision, feed_revision, revoked_before_unix_s FROM relay_map_state WHERE singleton_key = 1`,
		).Scan(&mapRev, &feedRev, &existingCutoff); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrDirtyMigration
			}
			return err
		}
		if mapRev < 0 || mapRev > math.MaxInt64-RestoreRevisionAdvance {
			return store.ErrRevisionExhausted
		}
		if feedRev < 0 || feedRev > math.MaxInt64-RestoreRevisionAdvance {
			return store.ErrRevisionExhausted
		}
		summary.RelayMapRevisionBefore = mapRev
		summary.RelayMapRevisionAfter = mapRev + RestoreRevisionAdvance
		summary.RelayFeedRevisionBefore = feedRev
		summary.RelayFeedRevisionAfter = feedRev + RestoreRevisionAdvance
		cutoff := nowUnix
		if existingCutoff.Valid && existingCutoff.Int64 > cutoff {
			cutoff = existingCutoff.Int64
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_map_state SET revision = ?, feed_revision = ?, revoked_before_unix_s = ? WHERE singleton_key = 1`,
			summary.RelayMapRevisionAfter, summary.RelayFeedRevisionAfter, cutoff,
		); err != nil {
			return err
		}

		type netRow struct {
			id  store.ID
			rev int64
		}
		rows, err := tx.QueryContext(ctx, `SELECT network_id, policy_revision FROM networks ORDER BY network_id ASC`)
		if err != nil {
			return err
		}
		var nets []netRow
		for rows.Next() {
			var raw []byte
			var rev int64
			if err := rows.Scan(&raw, &rev); err != nil {
				_ = rows.Close()
				return err
			}
			id, err := bytesToID(raw)
			if err != nil {
				_ = rows.Close()
				return err
			}
			nets = append(nets, netRow{id: id, rev: rev})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}

		for _, n := range nets {
			if n.rev < 0 || n.rev > math.MaxInt64-RestoreRevisionAdvance {
				return store.ErrRevisionExhausted
			}
			newRev := n.rev + RestoreRevisionAdvance
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE networks SET policy_revision = ?, updated_at = ? WHERE network_id = ?`,
				newRev, nowUnix, n.id[:],
			); err != nil {
				return err
			}

			disabledRes, err := tx.ExecContext(
				ctx,
				`UPDATE nodes SET state = 'disabled', updated_at = ? WHERE network_id = ? AND state = 'active'`,
				nowUnix, n.id[:],
			)
			if err != nil {
				return err
			}
			disabledCount, err := disabledRes.RowsAffected()
			if err != nil {
				return err
			}

			preAuthRes, err := tx.ExecContext(
				ctx,
				`UPDATE preauth_credentials SET revoked_at = ? WHERE network_id = ? AND revoked_at IS NULL`,
				nowUnix, n.id[:],
			)
			if err != nil {
				return err
			}
			preAuthCount, err := preAuthRes.RowsAffected()
			if err != nil {
				return err
			}

			// Keep join_requests CHECK constraints valid: closed rows require outcome, closed_at,
			// and NULL code_hmac (same transition as closeJoinRequestTx).
			joinRes, err := tx.ExecContext(
				ctx,
				`UPDATE join_requests
				 SET state = 'closed', outcome = ?, code_hmac = NULL, updated_at = ?, closed_at = ?
				 WHERE network_id = ? AND state <> 'closed'`,
				string(store.JoinOutcomeVoided), nowUnix, nowUnix, n.id[:],
			)
			if err != nil {
				return err
			}
			joinCount, err := joinRes.RowsAffected()
			if err != nil {
				return err
			}

			outboxRes, err := tx.ExecContext(ctx, `DELETE FROM netmap_outbox WHERE network_id = ?`, n.id[:])
			if err != nil {
				return err
			}
			outboxCount, err := outboxRes.RowsAffected()
			if err != nil {
				return err
			}

			netMeta, err := json.Marshal(map[string]any{
				"policyRevisionBefore": n.rev,
				"policyRevisionAfter":  newRev,
				"disabledNodes":        disabledCount,
				"revokedPreAuthKeys":   preAuthCount,
				"voidedJoinRequests":   joinCount,
				"deletedOutboxRows":    outboxCount,
			})
			if err != nil {
				return store.ErrStorage
			}
			netID := n.id
			if err := s.insertAuditEvent(ctx, tx, &netID, store.AuditInput{
				Actor:        store.AuditActorRestore,
				Action:       store.AuditActionNetworkRestore,
				TargetType:   "network",
				TargetID:     &netID,
				Outcome:      "success",
				MetadataJSON: string(netMeta),
				OccurredAt:   nowUnix,
			}); err != nil {
				return err
			}

			summary.Networks++
			summary.DisabledNodes += disabledCount
			summary.RevokedPreAuthKeys += preAuthCount
			summary.VoidedJoinRequests += joinCount
			summary.DeletedOutboxRows += outboxCount
		}

		sessRes, err := tx.ExecContext(
			ctx,
			`UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE revoked_at IS NULL`,
			nowUnix, string(store.SessionRevokeRestore),
		)
		if err != nil {
			return err
		}
		summary.RevokedSessions, err = sessRes.RowsAffected()
		if err != nil {
			return err
		}

		tokRes, err := tx.ExecContext(
			ctx,
			`UPDATE api_tokens SET revoked_at = ?, revoked_reason = ? WHERE revoked_at IS NULL`,
			nowUnix, string(store.SessionRevokeRestore),
		)
		if err != nil {
			return err
		}
		summary.RevokedAPITokens, err = tokRes.RowsAffected()
		if err != nil {
			return err
		}

		replayRes, err := tx.ExecContext(ctx, `DELETE FROM management_replays`)
		if err != nil {
			return err
		}
		summary.DeletedReplays, err = replayRes.RowsAffected()
		if err != nil {
			return err
		}

		throttleRes, err := tx.ExecContext(ctx, `DELETE FROM login_throttle`)
		if err != nil {
			return err
		}
		summary.DeletedLoginThrottles, err = throttleRes.RowsAffected()
		if err != nil {
			return err
		}

		sysMeta, err := json.Marshal(map[string]any{
			"historyEpochBefore":      summary.HistoryEpochBefore,
			"historyEpochAfter":       summary.HistoryEpochAfter,
			"relayMapRevisionBefore":  summary.RelayMapRevisionBefore,
			"relayMapRevisionAfter":   summary.RelayMapRevisionAfter,
			"relayFeedRevisionBefore": summary.RelayFeedRevisionBefore,
			"relayFeedRevisionAfter":  summary.RelayFeedRevisionAfter,
			"networks":                summary.Networks,
			"disabledNodes":           summary.DisabledNodes,
			"revokedPreAuthKeys":      summary.RevokedPreAuthKeys,
			"voidedJoinRequests":      summary.VoidedJoinRequests,
			"revokedSessions":         summary.RevokedSessions,
			"revokedAPITokens":        summary.RevokedAPITokens,
			"deletedReplays":          summary.DeletedReplays,
			"deletedLoginThrottles":   summary.DeletedLoginThrottles,
			"deletedOutboxRows":       summary.DeletedOutboxRows,
		})
		if err != nil {
			return store.ErrStorage
		}
		return s.insertAuditEvent(ctx, tx, nil, store.AuditInput{
			Actor:        store.AuditActorRestore,
			Action:       store.AuditActionSystemRestore,
			TargetType:   "installation",
			TargetID:     &instID,
			Outcome:      "success",
			MetadataJSON: string(sysMeta),
			OccurredAt:   nowUnix,
		})
	})
	if err != nil {
		return nil, err
	}
	return &summary, nil
}

func flattenCandidateToSingleFile(ctx context.Context, absPath string) error {
	dsn := absPath + "?_error_rc=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return mapSQLiteError("open candidate for checkpoint", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	var checkpointErr error
	if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout = 5000`); err != nil {
		checkpointErr = err
	} else if _, err := db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		checkpointErr = err
	} else {
		var mode string
		if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = DELETE`).Scan(&mode); err != nil {
			checkpointErr = err
		} else if mode != "delete" {
			checkpointErr = store.ErrStorage
		}
	}
	closeErr := db.Close()
	if checkpointErr != nil {
		return mapSQLiteError("checkpoint candidate", checkpointErr)
	}
	if closeErr != nil {
		return mapSQLiteError("close candidate", closeErr)
	}

	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(absPath + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove candidate sidecar: %w", store.ErrStorage)
		}
	}
	if err := fsyncFile(absPath); err != nil {
		return fmt.Errorf("sync candidate: %w", store.ErrStorage)
	}
	return nil
}

func openReadOnlyCandidate(ctx context.Context, absPath string) (*sql.DB, error) {
	uriPath := filepath.ToSlash(absPath)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{
		Scheme:   "file",
		Path:     uriPath,
		RawQuery: "mode=ro&immutable=1&_error_rc=1",
	}
	dsn := u.String()
	drv := &sqlite.Driver{}
	db := sql.OpenDB(&readOnlyConnector{drv: drv, dsn: dsn})
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, mapSQLiteError("open candidate", err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA query_only = ON`); err != nil {
		_ = db.Close()
		return nil, mapSQLiteError("set query_only", err)
	}
	return db, nil
}

type readOnlyConnector struct {
	drv *sqlite.Driver
	dsn string
}

func (c *readOnlyConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return c.drv.Open(c.dsn)
}

func (c *readOnlyConnector) Driver() driver.Driver {
	return c.drv
}

func embeddedMigrationVersions(db *sql.DB, migrationsFS fs.FS) (map[int64]struct{}, int64, error) {
	provider, err := goose.NewProvider(
		goose.DialectSQLite3,
		db,
		migrationsFS,
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return nil, 0, mapSQLiteError("init migration provider", err)
	}
	sources := provider.ListSources()
	if len(sources) == 0 {
		return nil, 0, fmt.Errorf("no embedded migrations: %w", store.ErrStorage)
	}
	known := make(map[int64]struct{}, len(sources))
	var maxEmbedded int64
	for _, src := range sources {
		known[src.Version] = struct{}{}
		if src.Version > maxEmbedded {
			maxEmbedded = src.Version
		}
	}
	return known, maxEmbedded, nil
}

func checkIntegrityAndForeignKeys(ctx context.Context, db *sql.DB) error {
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

func checkTablesAndSingletons(ctx context.Context, db *sql.DB, version int64) error {
	required := append([]string(nil), requiredApplicationTables...)
	for table, since := range laterApplicationTables {
		if version >= since {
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
			return mapSQLiteError("validate candidate tables", err)
		}
		if count != 1 {
			return fmt.Errorf("missing required table: %w", store.ErrDirtyMigration)
		}
	}
	if version >= 6 {
		if err := checkSingletonRow(ctx, db, `SELECT COUNT(*) FROM history_epoch WHERE singleton_key = 1`); err != nil {
			return err
		}
	}
	if version >= 8 {
		if err := checkSingletonRow(ctx, db, `SELECT COUNT(*) FROM relay_map_state WHERE singleton_key = 1`); err != nil {
			return err
		}
	}
	if version >= 16 {
		if err := checkSingletonRow(ctx, db, `SELECT COUNT(*) FROM dns_settings WHERE singleton_key = 1`); err != nil {
			return err
		}
	}
	return nil
}

func checkSingletonRow(ctx context.Context, db *sql.DB, query string) error {
	var count int
	if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return mapSQLiteError("validate singleton row", err)
	}
	if count != 1 {
		return fmt.Errorf("missing singleton row: %w", store.ErrDirtyMigration)
	}
	return nil
}
