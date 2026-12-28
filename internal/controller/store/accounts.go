package store

import (
	"context"
	"fmt"
)

// Account limits, all initial values (ADR-137, ADR-195, ADR-196).
const (
	MinUsernameLen      = 3
	MaxUsernameLen      = 64
	MaxDisplayNameLen   = 128
	RecoveryCodeCount   = 10
	MaxSessionsPerUser  = 10
	SessionIdleSeconds  = int64(30 * 60)
	SessionMaxSeconds   = int64(12 * 60 * 60)
	SessionTouchSeconds = int64(60)

	freeLoginFailures   = 3
	lockoutFailures     = 10
	maxLoginDelaySecond = int64(30)
	lockoutSeconds      = int64(15 * 60)
)

// Audit actions of the account and session flows.
const (
	AuditActionUserCreate          = "user.create"
	AuditActionUserUpdate          = "user.update"
	AuditActionUserDisable         = "user.disable"
	AuditActionUserEnable          = "user.enable"
	AuditActionUserDelete          = "user.delete"
	AuditActionUserPasswordChange  = "user.password_change"
	AuditActionUserPasswordReset   = "user.password_reset"
	AuditActionUserUnlock          = "user.unlock"
	AuditActionRoleGrant           = "role.grant"
	AuditActionRoleRevoke          = "role.revoke"
	AuditActionTOTPEnrollStart     = "totp.enroll_start"
	AuditActionTOTPEnroll          = "totp.enroll"
	AuditActionTOTPReset           = "totp.reset"
	AuditActionRecoveryCodesRotate = "totp.recovery_codes_rotate"
	AuditActionSessionCreate       = "session.create"
	AuditActionSessionLogout       = "session.logout"
	AuditActionSessionRevoke       = "session.revoke"
)

// UserState is the lifecycle state of a local account.
type UserState string

const (
	UserStateActive   UserState = "active"
	UserStateDisabled UserState = "disabled"
	// UserStateDeleted is terminal. The row stays so that its name is never reused.
	UserStateDeleted UserState = "deleted"
)

// Role is one administrative role of ADR-026.
type Role string

const (
	RoleOwner          Role = "owner"
	RoleNetworkAdmin   Role = "network-admin"
	RoleNetworkAuditor Role = "network-auditor"
	RoleMember         Role = "member"
)

// IsValid reports whether r is a known role.
func (r Role) IsValid() bool {
	switch r {
	case RoleOwner, RoleNetworkAdmin, RoleNetworkAuditor, RoleMember:
		return true
	default:
		return false
	}
}

// RequiresTOTP reports whether a holder of r needs a second factor (ADR-195).
func (r Role) RequiresTOTP() bool { return r == RoleOwner || r == RoleNetworkAdmin }

// ValidateUsername accepts canonical names only; callers lowercase user input first.
func ValidateUsername(name string) error {
	if len(name) < MinUsernameLen || len(name) > MaxUsernameLen {
		return fmt.Errorf("%w: username must have %d to %d characters", ErrInvalidInput, MinUsernameLen, MaxUsernameLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '@' && c != '-' {
			return fmt.Errorf("%w: username has an unsupported character", ErrInvalidInput)
		}
	}
	return nil
}

// User is the non-secret part of a local account.
type User struct {
	UserID      ID
	Username    string
	DisplayName string
	State       UserState
	CreatedAt   int64
	UpdatedAt   int64
	DisabledAt  *int64
	DeletedAt   *int64
}

// RoleBinding grants one role. NetworkID is nil only for RoleOwner.
type RoleBinding struct {
	BindingID ID
	UserID    ID
	Role      Role
	NetworkID *ID
	CreatedAt int64
	CreatedBy string
}

// RoleGrant names a role to bind. NetworkID is nil only for RoleOwner.
type RoleGrant struct {
	Role      Role
	NetworkID *ID
}

// Validate checks that the scope fits the role.
func (g RoleGrant) Validate() error {
	if !g.Role.IsValid() {
		return fmt.Errorf("%w: unknown role", ErrInvalidInput)
	}
	hasNetwork := g.NetworkID != nil && !g.NetworkID.IsZero()
	if (g.Role == RoleOwner) == hasNetwork {
		return fmt.Errorf("%w: role scope does not fit the role", ErrInvalidInput)
	}
	return nil
}

// Principal is an account with its current roles, read fresh for each request.
type Principal struct {
	User                   User
	Roles                  []RoleBinding
	TOTPEnabled            bool
	RemainingRecoveryCodes int
	// Token is set when the request came with an API token. Roles then holds only
	// the bindings that existed when the token was made.
	Token *TokenLimit
}

// TOTPRequired reports whether any role needs a second factor (ADR-195).
func (p Principal) TOTPRequired() bool {
	for _, b := range p.Roles {
		if b.Role.RequiresTOTP() {
			return true
		}
	}
	return false
}

// SealedSecret is a TOTP secret encrypted with the key outside the database.
type SealedSecret struct {
	KeyVersion int64
	Nonce      [24]byte
	Ciphertext []byte
}

// TOTPCredential is the stored second factor of a user.
type TOTPCredential struct {
	UserID       ID
	Enabled      bool
	Sealed       SealedSecret
	LastUsedStep *int64
	CreatedAt    int64
	ConfirmedAt  *int64
}

// RecoveryCode is the verifier of one unused recovery code.
type RecoveryCode struct {
	CodeID   ID
	Salt     [32]byte
	Verifier [32]byte
}

// LoginThrottle is the failure state of one account. It survives a restart.
type LoginThrottle struct {
	FailedAttempts int64
	NextAllowedAt  int64
	LockedUntil    int64
}

// BlockedUntil returns the Unix time before which every login is refused.
func (t LoginThrottle) BlockedUntil() int64 { return max(t.NextAllowedAt, t.LockedUntil) }

// AfterFailure returns the state after one more failed login (ADR-195). A lock
// that has ended starts a new count, so an attacker cannot extend it forever
// with one attempt.
func (t LoginThrottle) AfterFailure(nowUnix int64) LoginThrottle {
	if t.LockedUntil != 0 && t.LockedUntil <= nowUnix {
		t = LoginThrottle{}
	}
	t.FailedAttempts++
	if t.FailedAttempts >= lockoutFailures {
		t.LockedUntil = nowUnix + lockoutSeconds
		return t
	}
	if t.FailedAttempts > freeLoginFailures {
		t.NextAllowedAt = nowUnix + min(maxLoginDelaySecond, int64(1)<<(t.FailedAttempts-freeLoginFailures))
	}
	return t
}

// LoginRecord holds everything one login attempt needs, read in one snapshot.
// PasswordHash must never reach a response, a log or an audit event.
type LoginRecord struct {
	Principal     Principal
	PasswordHash  string
	TOTP          *TOTPCredential
	RecoveryCodes []RecoveryCode
	Throttle      LoginThrottle
}

// AuthLevel says which factors a session has proved.
type AuthLevel string

const (
	AuthLevelPassword AuthLevel = "password"
	AuthLevelTOTP     AuthLevel = "totp"
)

// Session is one browser session. It never holds the raw token.
type Session struct {
	SessionID     ID
	UserID        ID
	AuthLevel     AuthLevel
	CreatedAt     int64
	LastSeenAt    int64
	IdleExpiresAt int64
	AbsExpiresAt  int64
}

// SessionRevokeReason is a fixed reason stored with an ended session.
type SessionRevokeReason string

const (
	SessionRevokeLogout          SessionRevokeReason = "logout"
	SessionRevokeRelogin         SessionRevokeReason = "relogin"
	SessionRevokeEvicted         SessionRevokeReason = "evicted"
	SessionRevokePasswordChanged SessionRevokeReason = "password_changed"
	SessionRevokeTOTPChanged     SessionRevokeReason = "totp_changed"
	SessionRevokeRoleChanged     SessionRevokeReason = "role_changed"
	SessionRevokeUserDisabled    SessionRevokeReason = "user_disabled"
	SessionRevokeUserDeleted     SessionRevokeReason = "user_deleted"
	SessionRevokeAdmin           SessionRevokeReason = "admin_revoke"
	SessionRevokeRestore         SessionRevokeReason = "restore"
)

// CreateUserParams creates an account with its first roles.
type CreateUserParams struct {
	UserID       ID
	Username     string
	DisplayName  string
	PasswordHash string
	Grants       []RoleGrant
	// FirstOwnerOnly refuses with ErrConflict when any owner binding exists.
	FirstOwnerOnly bool
	NowUnix        int64
	Audit          AuditInput
}

// UpdateUserParams changes the display name.
type UpdateUserParams struct {
	UserID            ID
	DisplayName       string
	ExpectedUpdatedAt *int64
	NowUnix           int64
	Audit             AuditInput
}

// SetUserStateParams enables, disables or deletes an account.
type SetUserStateParams struct {
	UserID            ID
	State             UserState
	ExpectedUpdatedAt *int64
	NowUnix           int64
	Audit             AuditInput
}

// SetPasswordParams replaces a password hash. ExpectedHash guards a change by
// the user against a reset that was committed in between; empty skips the check.
type SetPasswordParams struct {
	UserID       ID
	PasswordHash string
	ExpectedHash string
	// Factor is consumed in the same transaction when the user has TOTP.
	Factor  SecondFactor
	NowUnix int64
	Audit   AuditInput
}

// SecondFactor is a proof that the caller already verified. The store consumes
// it exactly once. Nonce names the credential that was checked, so a proof for
// a replaced secret is refused.
type SecondFactor struct {
	Kind           SecondFactorKind
	Nonce          [24]byte
	Step           int64
	RecoveryCodeID ID
}

// SecondFactorKind selects the proof in SecondFactor.
type SecondFactorKind int

const (
	SecondFactorNone SecondFactorKind = iota
	SecondFactorTOTP
	SecondFactorRecovery
)

// StartTOTPParams stores a new unconfirmed secret and replaces an older
// unconfirmed one. It refuses with ErrConflict when TOTP is already enabled.
type StartTOTPParams struct {
	UserID  ID
	Sealed  SealedSecret
	NowUnix int64
	Audit   AuditInput
}

// ConfirmTOTPParams enables the secret named by Nonce, stores the recovery
// verifiers and ends all sessions of the user. Session is optional.
type ConfirmTOTPParams struct {
	UserID        ID
	Nonce         [24]byte
	Step          int64
	RecoveryCodes []RecoveryCode
	Session       *NewSession
	NowUnix       int64
	Audit         AuditInput
}

// RotateRecoveryCodesParams replaces all recovery codes after a TOTP proof.
type RotateRecoveryCodesParams struct {
	UserID        ID
	Factor        SecondFactor
	RecoveryCodes []RecoveryCode
	NowUnix       int64
	Audit         AuditInput
}

// UserActionParams names a user for an action without other input.
type UserActionParams struct {
	UserID  ID
	NowUnix int64
	Audit   AuditInput
}

// GrantRoleParams adds one binding.
type GrantRoleParams struct {
	BindingID ID
	UserID    ID
	Grant     RoleGrant
	CreatedBy string
	NowUnix   int64
	Audit     AuditInput
}

// RevokeRoleParams removes one binding and ends all sessions of its user.
type RevokeRoleParams struct {
	BindingID ID
	NowUnix   int64
	Audit     AuditInput
}

// NewSession describes a session to open. PasswordHash is the hash that was
// verified: ErrConflict means that it changed in between.
type NewSession struct {
	SessionID        ID
	TokenHash        [32]byte
	PasswordHash     string
	ReplaceTokenHash *[32]byte
	Audit            AuditInput
}

// CreateSessionParams opens a session after all checks passed. In one
// transaction the store consumes Factor, clears the login failures, ends the
// replaced session and the oldest ones over MaxSessionsPerUser, and writes the
// audit event. ErrFactorRejected means that Factor was used before, or is
// missing for an account that needs one.
type CreateSessionParams struct {
	UserID  ID
	Factor  SecondFactor
	Session NewSession
	NowUnix int64
}

// RevokeSessionParams ends one session.
type RevokeSessionParams struct {
	SessionID ID
	Reason    SessionRevokeReason
	NowUnix   int64
	Audit     AuditInput
}

// AccountRepository persists local accounts, roles and sessions (P3-01, P3-02).
// Every change commits with its audit event. A change that takes rights away
// ends the sessions of the user in the same transaction. The last active owner
// cannot be disabled, deleted or unbound (ErrLastOwner).
type AccountRepository interface {
	CreateUser(ctx context.Context, params CreateUserParams) (*Principal, error)
	GetPrincipal(ctx context.Context, userID ID) (*Principal, error)
	GetPrincipalByUsername(ctx context.Context, username string) (*Principal, error)
	// ListUsers returns accounts that are not deleted. With networkID it returns
	// only users with a binding in that network.
	ListUsers(ctx context.Context, networkID *ID, req PageRequest) (*Page[Principal], error)
	UpdateUser(ctx context.Context, params UpdateUserParams) (*Principal, error)
	SetUserState(ctx context.Context, params SetUserStateParams) (*Principal, error)
	SetPassword(ctx context.Context, params SetPasswordParams) error

	GetLoginRecord(ctx context.Context, username string) (*LoginRecord, error)
	GetLoginRecordByID(ctx context.Context, userID ID) (*LoginRecord, error)
	// RecordLoginFailure counts one failure and returns the new state.
	RecordLoginFailure(ctx context.Context, userID ID, nowUnix int64) (LoginThrottle, error)
	ClearLoginThrottle(ctx context.Context, params UserActionParams) error

	StartTOTP(ctx context.Context, params StartTOTPParams) error
	ConfirmTOTP(ctx context.Context, params ConfirmTOTPParams) (*Session, error)
	RotateRecoveryCodes(ctx context.Context, params RotateRecoveryCodesParams) error
	ResetTOTP(ctx context.Context, params UserActionParams) error

	GrantRole(ctx context.Context, params GrantRoleParams) (*RoleBinding, error)
	RevokeRole(ctx context.Context, params RevokeRoleParams) error
	GetRoleBinding(ctx context.Context, bindingID ID) (*RoleBinding, error)
	ListRoleBindings(ctx context.Context, networkID *ID, req PageRequest) (*Page[RoleBinding], error)

	CreateSession(ctx context.Context, params CreateSessionParams) (*Session, error)
	// AuthenticateSession returns a live session with the current principal, or
	// ErrNotFound for every other case, so callers cannot tell them apart.
	AuthenticateSession(ctx context.Context, tokenHash [32]byte, nowUnix int64) (*Session, *Principal, error)
	// TouchSession extends the idle time, at most once per SessionTouchSeconds.
	TouchSession(ctx context.Context, sessionID ID, nowUnix int64) error
	RevokeSession(ctx context.Context, params RevokeSessionParams) error
	RevokeUserSessions(ctx context.Context, params UserActionParams) (int64, error)
	PruneSessions(ctx context.Context, nowUnix int64, limit int) (int64, error)

	// CreateAPIToken refuses with ErrForbidden a scope that the user does not hold,
	// with ErrFactorRejected a proof that is not valid any more, and with
	// ErrAPITokenLimit one token too many (ADR-213).
	CreateAPIToken(ctx context.Context, params CreateAPITokenParams) (*APIToken, error)
	GetAPIToken(ctx context.Context, tokenID ID) (*APIToken, error)
	// ListAPITokens returns the tokens that the caller may see, also ended ones
	// until they are pruned.
	ListAPITokens(ctx context.Context, req PageRequest) (*Page[APIToken], error)
	// RevokeAPIToken changes nothing when the token was already revoked.
	RevokeAPIToken(ctx context.Context, params RevokeAPITokenParams) error
	// AuthenticateAPIToken answers ErrNotFound for every token that is not usable.
	AuthenticateAPIToken(ctx context.Context, tokenHash [32]byte, nowUnix int64) (*APIToken, *Principal, error)
	TouchAPIToken(ctx context.Context, tokenID ID, nowUnix int64) error
	PruneAPITokens(ctx context.Context, nowUnix int64, limit int) (int64, error)
}
