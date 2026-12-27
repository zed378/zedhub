// Package auth decides who a person is: password, second factor and browser
// session (P3-01, P3-02). It grants no permission; roles are checked by the API.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth/totp"
	"github.com/zed378/zedhub/internal/controller/store"
)

var (
	// ErrInvalidCredentials is the one answer for an unknown, disabled or locked
	// account, a wrong password and a wrong code, so that nobody can probe names.
	ErrInvalidCredentials = errors.New("the supplied credentials are not valid")
	// ErrChallengeInvalid means that the login must start again with the password.
	ErrChallengeInvalid = errors.New("the login step is not valid any more")
	// ErrNoSession covers every missing, ended or unusable session.
	ErrNoSession = errors.New("no valid session")
	// ErrTOTPEnabled refuses an enrollment over an active second factor.
	ErrTOTPEnabled = errors.New("a second factor is already enabled")
)

// LimitedError asks the caller to wait. It never says whether an account exists.
type LimitedError struct{ RetryAfter time.Duration }

func (*LimitedError) Error() string { return "too many attempts" }

// PasswordHasher checks passwords with bounded memory (internal/controller/auth/password).
type PasswordHasher interface {
	Hash(ctx context.Context, password []byte) (string, error)
	Verify(ctx context.Context, password []byte, phc string) (bool, error)
	VerifyUnknown(ctx context.Context, password []byte) error
}

// AttemptLimiter bounds attempts before any costly work (internal/controller/auth/loginlimit).
type AttemptLimiter interface {
	AllowAccount(username string) (time.Duration, bool)
	AllowSource(addr netip.Addr) (time.Duration, bool)
}

// Config holds the parts of a Service. All fields are required except Now.
type Config struct {
	Repo      store.AccountRepository
	Passwords PasswordHasher
	Limits    AttemptLimiter
	Sealer    *totp.Sealer
	Now       func() time.Time
}

// Service runs logins and sessions. It is safe for concurrent use.
type Service struct {
	repo      store.AccountRepository
	passwords PasswordHasher
	limits    AttemptLimiter
	sealer    *totp.Sealer
	now       func() time.Time
	pending   *challenges
}

// New refuses an incomplete configuration, so a missing key cannot turn into a
// login without the second factor.
func New(cfg Config) (*Service, error) {
	if cfg.Repo == nil || cfg.Passwords == nil || cfg.Limits == nil || cfg.Sealer == nil {
		return nil, errors.New("auth service configuration is incomplete")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		repo: cfg.Repo, passwords: cfg.Passwords, limits: cfg.Limits, sealer: cfg.Sealer,
		now: now, pending: newChallenges(now),
	}, nil
}

// Step is the state of a login.
type Step int

const (
	// StepAuthenticated comes with a session.
	StepAuthenticated Step = iota + 1
	// StepTOTP needs a code or a recovery code.
	StepTOTP
	// StepEnroll needs a new second factor before any session exists.
	StepEnroll
)

// Result is the outcome of a successful step. Session is set for
// StepAuthenticated, Challenge for the other steps.
type Result struct {
	Step      Step
	Session   Token
	Challenge Token
	Principal *store.Principal
}

// LoginInput is one password attempt. Source is valid only when the transport
// trusts it. Replace is the session that the browser already sent, if any.
type LoginInput struct {
	Username string
	Password []byte
	Source   netip.Addr
	Replace  Token
}

// Code is a second factor as the user typed it. Exactly one field is set.
type Code struct {
	TOTP     string
	Recovery string
}

func (s *Service) allow(username string, source netip.Addr) error {
	if source.IsValid() {
		if wait, ok := s.limits.AllowSource(source); !ok {
			return &LimitedError{RetryAfter: wait}
		}
	}
	if wait, ok := s.limits.AllowAccount(username); !ok {
		return &LimitedError{RetryAfter: wait}
	}
	return nil
}

// Login checks the password. Every failure costs the same password work and
// returns the same error.
func (s *Service) Login(ctx context.Context, in LoginInput) (Result, error) {
	username := strings.ToLower(in.Username)
	if store.ValidateUsername(username) != nil {
		// A name that cannot exist shares one limit, so it cannot spend memory.
		username = ""
	}
	if err := s.allow(username, in.Source); err != nil {
		return Result{}, err
	}
	var rec *store.LoginRecord
	if username != "" {
		var err error
		if rec, err = s.repo.GetLoginRecord(ctx, username); err != nil && !errors.Is(err, store.ErrNotFound) {
			return Result{}, err
		}
	}
	if rec == nil || rec.Principal.User.State != store.UserStateActive || rec.Throttle.BlockedUntil() > s.now().Unix() {
		if err := s.passwords.VerifyUnknown(ctx, in.Password); err != nil {
			return Result{}, err
		}
		return Result{}, ErrInvalidCredentials
	}
	p := &rec.Principal
	ok, err := s.passwords.Verify(ctx, in.Password, rec.PasswordHash)
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{}, s.fail(ctx, p.User.UserID)
	}
	if p.TOTPEnabled || p.TOTPRequired() {
		t, err := s.pending.begin(p.User.UserID, rec.PasswordHash, !p.TOTPEnabled)
		if err != nil {
			return Result{}, err
		}
		step := StepTOTP
		if !p.TOTPEnabled {
			step = StepEnroll
		}
		return Result{Step: step, Challenge: t}, nil
	}
	return s.openSession(ctx, p.User.UserID, rec.PasswordHash, store.SecondFactor{}, in.Replace)
}

// fail counts one failure. An error of the store must not look like a success,
// so it is returned instead of the normal refusal.
func (s *Service) fail(ctx context.Context, userID store.ID) error {
	if _, err := s.repo.RecordLoginFailure(ctx, userID, s.now().Unix()); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return ErrInvalidCredentials
}

func (s *Service) newSession(userID store.ID, passwordHash, method string, replace Token) (Token, store.NewSession, error) {
	t, err := newToken()
	if err != nil {
		return Token{}, store.NewSession{}, err
	}
	id, err := store.NewID()
	if err != nil {
		return Token{}, store.NewSession{}, err
	}
	in := store.NewSession{
		SessionID: id, TokenHash: t.Hash(), PasswordHash: passwordHash,
		Audit: s.audit(userID, store.AuditActionSessionCreate, `{"method":"`+method+`"}`),
	}
	if !replace.IsZero() {
		h := replace.Hash()
		in.ReplaceTokenHash = &h
	}
	return t, in, nil
}

func (s *Service) openSession(ctx context.Context, userID store.ID, passwordHash string, f store.SecondFactor, replace Token) (Result, error) {
	method := map[store.SecondFactorKind]string{
		store.SecondFactorNone: "password", store.SecondFactorTOTP: "totp", store.SecondFactorRecovery: "recovery_code",
	}[f.Kind]
	t, in, err := s.newSession(userID, passwordHash, method, replace)
	if err != nil {
		return Result{}, err
	}
	if _, err := s.repo.CreateSession(ctx, store.CreateSessionParams{UserID: userID, Factor: f, Session: in, NowUnix: s.now().Unix()}); err != nil {
		if errors.Is(err, store.ErrFactorRejected) || errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
			return Result{}, ErrInvalidCredentials
		}
		return Result{}, err
	}
	return s.authenticated(ctx, userID, t)
}

func (s *Service) authenticated(ctx context.Context, userID store.ID, t Token) (Result, error) {
	p, err := s.repo.GetPrincipal(ctx, userID)
	if err != nil {
		return Result{}, err
	}
	return Result{Step: StepAuthenticated, Session: t, Principal: p}, nil
}

// VerifyCode finishes a login with the second factor.
func (s *Service) VerifyCode(ctx context.Context, t Token, code Code, source netip.Addr, replace Token) (Result, error) {
	c, ok := s.pending.try(t, false)
	if !ok {
		return Result{}, ErrChallengeInvalid
	}
	rec, err := s.repo.GetLoginRecordByID(ctx, c.userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return Result{}, ErrChallengeInvalid
		}
		return Result{}, err
	}
	f, err := s.checkCode(ctx, rec, code, source)
	if err != nil {
		return Result{}, err
	}
	res, err := s.openSession(ctx, c.userID, c.passwordHash, f, replace)
	if err == nil {
		s.pending.end(t)
	}
	return res, err
}

// checkCode applies the limits and matches a code. The caller already proved
// the password, so a wait can be told openly here.
func (s *Service) checkCode(ctx context.Context, rec *store.LoginRecord, code Code, source netip.Addr) (store.SecondFactor, error) {
	if err := s.allowKnown(rec, source); err != nil {
		return store.SecondFactor{}, err
	}
	f, err := s.matchCode(rec, code)
	if errors.Is(err, ErrInvalidCredentials) {
		return store.SecondFactor{}, s.fail(ctx, rec.Principal.User.UserID)
	}
	return f, err
}

func (s *Service) allowKnown(rec *store.LoginRecord, source netip.Addr) error {
	if err := s.allow(rec.Principal.User.Username, source); err != nil {
		return err
	}
	if wait := rec.Throttle.BlockedUntil() - s.now().Unix(); wait > 0 {
		return &LimitedError{RetryAfter: time.Duration(wait) * time.Second}
	}
	return nil
}

func (s *Service) matchCode(rec *store.LoginRecord, code Code) (store.SecondFactor, error) {
	if rec.TOTP == nil || !rec.TOTP.Enabled || (code.TOTP == "") == (code.Recovery == "") {
		return store.SecondFactor{}, ErrInvalidCredentials
	}
	if code.Recovery != "" {
		id, ok := totp.MatchRecoveryCode(code.Recovery, rec.RecoveryCodes)
		if !ok {
			return store.SecondFactor{}, ErrInvalidCredentials
		}
		return store.SecondFactor{Kind: store.SecondFactorRecovery, RecoveryCodeID: id}, nil
	}
	secret, err := s.sealer.Open(rec.Principal.User.UserID, rec.TOTP.Sealed)
	if err != nil {
		// The key file does not fit this database. This is no fault of the user.
		return store.SecondFactor{}, fmt.Errorf("open totp secret: %w", err)
	}
	step, ok := totp.Match(secret, code.TOTP, s.now())
	if !ok || (rec.TOTP.LastUsedStep != nil && step <= *rec.TOTP.LastUsedStep) {
		return store.SecondFactor{}, ErrInvalidCredentials
	}
	return store.SecondFactor{Kind: store.SecondFactorTOTP, Nonce: rec.TOTP.Sealed.Nonce, Step: step}, nil
}

// reauthenticate checks the password of a user with a session again, and the
// second factor when one is enabled. A stolen session alone must not be enough
// to change how the account is protected.
func (s *Service) reauthenticate(ctx context.Context, userID store.ID, password []byte, code Code) (*store.LoginRecord, store.SecondFactor, error) {
	rec, err := s.repo.GetLoginRecordByID(ctx, userID)
	if err != nil {
		return nil, store.SecondFactor{}, err
	}
	if err := s.allowKnown(rec, netip.Addr{}); err != nil {
		return nil, store.SecondFactor{}, err
	}
	ok, err := s.passwords.Verify(ctx, password, rec.PasswordHash)
	if err != nil {
		return nil, store.SecondFactor{}, err
	}
	var f store.SecondFactor
	if ok && rec.Principal.TOTPEnabled {
		if f, err = s.matchCode(rec, code); err != nil && !errors.Is(err, ErrInvalidCredentials) {
			return nil, store.SecondFactor{}, err
		}
		ok = err == nil
	}
	if !ok {
		return nil, store.SecondFactor{}, s.fail(ctx, userID)
	}
	return rec, f, nil
}

// Enrollment shows a new secret. It is shown once and stored encrypted.
type Enrollment struct {
	SecretBase32 string
	URI          string
}

func (s *Service) startEnrollment(ctx context.Context, p *store.Principal) (Enrollment, error) {
	secret, err := totp.NewSecret()
	if err != nil {
		return Enrollment{}, err
	}
	sealed, err := s.sealer.Seal(p.User.UserID, secret)
	if err != nil {
		return Enrollment{}, err
	}
	err = s.repo.StartTOTP(ctx, store.StartTOTPParams{
		UserID: p.User.UserID, Sealed: sealed, NowUnix: s.now().Unix(),
		Audit: s.audit(p.User.UserID, store.AuditActionTOTPEnrollStart, ""),
	})
	if errors.Is(err, store.ErrConflict) {
		return Enrollment{}, ErrTOTPEnabled
	}
	if err != nil {
		return Enrollment{}, err
	}
	return Enrollment{SecretBase32: secret.Base32(), URI: secret.URI(p.User.Username)}, nil
}

// StartEnrollmentAtLogin gives a secret to a user who must enroll before the first session.
func (s *Service) StartEnrollmentAtLogin(ctx context.Context, t Token) (Enrollment, error) {
	c, ok := s.pending.try(t, true)
	if !ok {
		return Enrollment{}, ErrChallengeInvalid
	}
	p, err := s.repo.GetPrincipal(ctx, c.userID)
	if err != nil {
		return Enrollment{}, err
	}
	return s.startEnrollment(ctx, p)
}

// StartEnrollment gives a secret to a user with a session.
func (s *Service) StartEnrollment(ctx context.Context, userID store.ID, password []byte) (Enrollment, error) {
	rec, err := s.repo.GetLoginRecordByID(ctx, userID)
	if err != nil {
		return Enrollment{}, err
	}
	if rec.Principal.TOTPEnabled {
		return Enrollment{}, ErrTOTPEnabled
	}
	if rec, _, err = s.reauthenticate(ctx, userID, password, Code{}); err != nil {
		return Enrollment{}, err
	}
	return s.startEnrollment(ctx, &rec.Principal)
}

// Enrolled holds the recovery codes, shown once, and the new session.
type Enrolled struct {
	Result
	RecoveryCodes []string
}

func (s *Service) confirmEnrollment(ctx context.Context, userID store.ID, passwordHash, code string, source netip.Addr) (Enrolled, error) {
	rec, err := s.repo.GetLoginRecordByID(ctx, userID)
	if err != nil {
		return Enrolled{}, err
	}
	if rec.TOTP == nil {
		return Enrolled{}, ErrChallengeInvalid
	}
	if rec.TOTP.Enabled {
		return Enrolled{}, ErrTOTPEnabled
	}
	if err := s.allowKnown(rec, source); err != nil {
		return Enrolled{}, err
	}
	secret, err := s.sealer.Open(userID, rec.TOTP.Sealed)
	if err != nil {
		return Enrolled{}, fmt.Errorf("open totp secret: %w", err)
	}
	step, ok := totp.Match(secret, code, s.now())
	if !ok {
		// No guess at a stored secret is possible here, because the caller has
		// just received it. The attempt limit is enough.
		return Enrolled{}, ErrInvalidCredentials
	}
	codes, verifiers, err := totp.NewRecoveryCodes()
	if err != nil {
		return Enrolled{}, err
	}
	if passwordHash == "" {
		passwordHash = rec.PasswordHash
	}
	t, sess, err := s.newSession(userID, passwordHash, "totp", Token{})
	if err != nil {
		return Enrolled{}, err
	}
	if _, err := s.repo.ConfirmTOTP(ctx, store.ConfirmTOTPParams{
		UserID: userID, Nonce: rec.TOTP.Sealed.Nonce, Step: step, RecoveryCodes: verifiers, Session: &sess,
		NowUnix: s.now().Unix(), Audit: s.audit(userID, store.AuditActionTOTPEnroll, ""),
	}); err != nil {
		if errors.Is(err, store.ErrFactorRejected) || errors.Is(err, store.ErrConflict) {
			return Enrolled{}, ErrChallengeInvalid
		}
		return Enrolled{}, err
	}
	res, err := s.authenticated(ctx, userID, t)
	if err != nil {
		return Enrolled{}, err
	}
	return Enrolled{Result: res, RecoveryCodes: codes}, nil
}

// ConfirmEnrollmentAtLogin enables the new factor and opens the first session.
func (s *Service) ConfirmEnrollmentAtLogin(ctx context.Context, t Token, code string, source netip.Addr) (Enrolled, error) {
	c, ok := s.pending.try(t, true)
	if !ok {
		return Enrolled{}, ErrChallengeInvalid
	}
	out, err := s.confirmEnrollment(ctx, c.userID, c.passwordHash, code, source)
	if err == nil {
		s.pending.end(t)
	}
	return out, err
}

// ConfirmEnrollment enables the new factor of a user with a session. All
// sessions end and one new session replaces them.
func (s *Service) ConfirmEnrollment(ctx context.Context, userID store.ID, code string) (Enrolled, error) {
	return s.confirmEnrollment(ctx, userID, "", code, netip.Addr{})
}

// RotateRecoveryCodes replaces all recovery codes and returns the new ones once.
func (s *Service) RotateRecoveryCodes(ctx context.Context, userID store.ID, password []byte, totpCode string) ([]string, error) {
	_, f, err := s.reauthenticate(ctx, userID, password, Code{TOTP: totpCode})
	if err != nil {
		return nil, err
	}
	if f.Kind != store.SecondFactorTOTP {
		return nil, ErrInvalidCredentials
	}
	codes, verifiers, err := totp.NewRecoveryCodes()
	if err != nil {
		return nil, err
	}
	err = s.repo.RotateRecoveryCodes(ctx, store.RotateRecoveryCodesParams{
		UserID: userID, Factor: f, RecoveryCodes: verifiers, NowUnix: s.now().Unix(),
		Audit: s.audit(userID, store.AuditActionRecoveryCodesRotate, ""),
	})
	if errors.Is(err, store.ErrFactorRejected) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// HashPassword checks and hashes the password that an administrator sets for a user.
func (s *Service) HashPassword(ctx context.Context, password []byte) (string, error) {
	return s.passwords.Hash(ctx, password)
}

// ChangePassword replaces the password of a user and ends all sessions.
func (s *Service) ChangePassword(ctx context.Context, userID store.ID, current, next []byte, code Code) error {
	rec, f, err := s.reauthenticate(ctx, userID, current, code)
	if err != nil {
		return err
	}
	hash, err := s.passwords.Hash(ctx, next)
	if err != nil {
		return err
	}
	err = s.repo.SetPassword(ctx, store.SetPasswordParams{
		UserID: userID, PasswordHash: hash, ExpectedHash: rec.PasswordHash, Factor: f, NowUnix: s.now().Unix(),
		Audit: s.audit(userID, store.AuditActionUserPasswordChange, ""),
	})
	if errors.Is(err, store.ErrFactorRejected) || errors.Is(err, store.ErrConflict) {
		return ErrInvalidCredentials
	}
	return err
}

// Authenticate resolves a session cookie to the session and the current roles.
func (s *Service) Authenticate(ctx context.Context, t Token) (*store.Session, *store.Principal, error) {
	if t.IsZero() {
		return nil, nil, ErrNoSession
	}
	now := s.now().Unix()
	sess, p, err := s.repo.AuthenticateSession(ctx, t.Hash(), now)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNoSession
	}
	if err != nil {
		return nil, nil, err
	}
	if now-sess.LastSeenAt >= store.SessionTouchSeconds {
		// A busy database must not refuse a valid session. The next request tries again.
		if err := s.repo.TouchSession(ctx, sess.SessionID, now); err != nil && !errors.Is(err, store.ErrBusy) {
			return nil, nil, err
		}
	}
	return sess, p, nil
}

// Logout ends one session.
func (s *Service) Logout(ctx context.Context, sess *store.Session) error {
	audit := s.audit(sess.UserID, store.AuditActionSessionLogout, "")
	audit.TargetType, audit.TargetID = "session", &sess.SessionID
	err := s.repo.RevokeSession(ctx, store.RevokeSessionParams{
		SessionID: sess.SessionID, Reason: store.SessionRevokeLogout, NowUnix: s.now().Unix(), Audit: audit,
	})
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// Actor names a user in audit events by ID, because names can carry personal data.
func Actor(userID store.ID) string { return "user:" + userID.String() }

func (s *Service) audit(userID store.ID, action, metadata string) store.AuditInput {
	return store.AuditInput{
		Actor: Actor(userID), Action: action, TargetType: "user", TargetID: &userID,
		Outcome: "success", MetadataJSON: metadata, OccurredAt: s.now().Unix(),
	}
}
