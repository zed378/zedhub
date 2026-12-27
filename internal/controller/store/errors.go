package store

import "errors"

// Safe, backend-agnostic sentinel errors returned by Repository implementations (P1-01, AB-21).
// Repository errors never embed raw SQL statements, driver constraint text, file paths, or secrets.
var (
	ErrNotFound              = errors.New("record not found")
	ErrConflict              = errors.New("record conflict")
	ErrInvalidInput          = errors.New("invalid input")
	ErrConstraint            = errors.New("constraint violation")
	ErrForeignKey            = errors.New("foreign key violation")
	ErrApprovalUnsupported   = errors.New("manual node approval is unsupported in P1")
	ErrInvalidCredential     = errors.New("invalid pre-auth credential")
	ErrCredentialExpired     = errors.New("pre-auth credential expired")
	ErrCredentialRevoked     = errors.New("pre-auth credential revoked")
	ErrCredentialConsumed    = errors.New("pre-auth credential already consumed")
	ErrRevisionExhausted     = errors.New("network policy revision exhausted")
	ErrOutboxExhausted       = errors.New("netmap outbox commit position exhausted")
	ErrHistoryEpochExhausted = errors.New("controller history epoch exhausted")
	ErrInvalidTransition     = errors.New("invalid node lifecycle transition")
	ErrDirtyMigration        = errors.New("dirty or incomplete database migration state")
	ErrSchemaTooNew          = errors.New("database schema version is newer than supported binary")
	ErrSchemaTooOld          = errors.New("database schema version is older than supported binary; start controller daemon to migrate")
	ErrSchemaUninitialized   = errors.New("database is not initialized; start controller daemon first")
	ErrMigrationLock         = errors.New("failed to acquire migration lock")
	ErrPruneDeferred         = errors.New("outbox prune deferred while sequencer position is active or unknown")
	ErrAlreadyBootstrapped   = errors.New("installation already bootstrapped")
	ErrPoolExhausted         = errors.New("network IP address pool exhausted")
	ErrBusy                  = errors.New("storage busy timeout exceeded")
	ErrReadOnly              = errors.New("storage is read-only")
	// ErrLastOwner refuses a change that would leave no active owner (ADR-026).
	ErrLastOwner = errors.New("the last active owner cannot be removed")
	// ErrFactorRejected means that a second factor was already used or replaced (AB-25).
	ErrFactorRejected = errors.New("second factor already used or replaced")
	ErrStorage        = errors.New("storage failure")
)
