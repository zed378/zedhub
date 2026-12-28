package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/zed378/zedhub/internal/controller/store"
)

// mapSQLiteError translates driver/SQLite errors into safe backend-agnostic store errors
// without exposing SQL syntax, constraint internals, table/column names, file paths, or secrets (AB-21).
func mapSQLiteError(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", op, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", op, context.DeadlineExceeded)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%s: %w", op, store.ErrNotFound)
	}

	var replayed *store.ReplayedError
	if errors.As(err, &replayed) {
		return fmt.Errorf("%s: %w", op, replayed)
	}

	var rejected *store.PolicyRejectedError
	if errors.As(err, &rejected) {
		return fmt.Errorf("%s: %w", op, rejected)
	}

	// AB-21: preserve the category, not a dependency's potentially sensitive
	// wrapper text, even when that wrapper contains a known store sentinel.
	for _, sentinel := range []error{
		// These wrap a general error below, so they come first.
		store.ErrNotDNSLabel,
		store.ErrDNSRouteOverlap,
		store.ErrDNSRouteInvalid,
		store.ErrDNSTooManyRoutes,
		store.ErrNotFound,
		store.ErrConflict,
		store.ErrInvalidInput,
		store.ErrConstraint,
		store.ErrForeignKey,
		store.ErrApprovalUnsupported,
		store.ErrInvalidCredential,
		store.ErrCredentialExpired,
		store.ErrCredentialRevoked,
		store.ErrCredentialConsumed,
		store.ErrRevisionExhausted,
		store.ErrOutboxExhausted,
		store.ErrHistoryEpochExhausted,
		store.ErrInvalidTransition,
		store.ErrDirtyMigration,
		store.ErrSchemaTooNew,
		store.ErrSchemaTooOld,
		store.ErrSchemaUninitialized,
		store.ErrMigrationLock,
		store.ErrPruneDeferred,
		store.ErrAlreadyBootstrapped,
		store.ErrLastOwner,
		store.ErrFactorRejected,
		store.ErrUnauthenticated,
		store.ErrForbidden,
		store.ErrPrecondition,
		store.ErrReplayMismatch,
		store.ErrReplayCapacity,
		store.ErrAPITokenLimit,
		store.ErrSubnetRouteConflict,
		store.ErrSubnetRouteLimit,
		store.ErrExitLimit,
		store.ErrPoolExhausted,
		store.ErrPolicyActive,
		store.ErrLegacyNotConvertible,
		store.ErrLegacyPreview,
		store.ErrUnknownTag,
		store.ErrTagInUse,
		store.ErrTagLimit,
		store.ErrNodeTagged,
		store.ErrMachineKeyUsed,
		store.ErrJoinRequestLimit,
		store.ErrBusy,
		store.ErrReadOnly,
		store.ErrStorage,
	} {
		if errors.Is(err, sentinel) {
			return fmt.Errorf("%s: %w", op, sentinel)
		}
	}

	var sqErr *sqlite.Error
	if errors.As(err, &sqErr) {
		code := sqErr.Code()
		primary := code & 0xff
		switch code {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
			return fmt.Errorf("%s: %w", op, store.ErrConflict)
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			return fmt.Errorf("%s: %w", op, store.ErrForeignKey)
		case sqlite3.SQLITE_CONSTRAINT_CHECK, sqlite3.SQLITE_CONSTRAINT_NOTNULL:
			return fmt.Errorf("%s: %w", op, store.ErrConstraint)
		}
		switch primary {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return fmt.Errorf("%s: %w", op, store.ErrBusy)
		case sqlite3.SQLITE_READONLY:
			return fmt.Errorf("%s: %w", op, store.ErrReadOnly)
		case sqlite3.SQLITE_CONSTRAINT:
			msg := sqErr.Error()
			switch {
			case strings.Contains(msg, "FOREIGN KEY constraint failed"):
				return fmt.Errorf("%s: %w", op, store.ErrForeignKey)
			case strings.Contains(msg, "UNIQUE constraint failed"):
				return fmt.Errorf("%s: %w", op, store.ErrConflict)
			default:
				return fmt.Errorf("%s: %w", op, store.ErrConstraint)
			}
		}
	}

	return fmt.Errorf("%s: %w", op, store.ErrStorage)
}
