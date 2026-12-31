package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

// revokedSessionRetentionSeconds keeps an ended session for a day, so its
// reason can still be read during an investigation (initial value).
const revokedSessionRetentionSeconds = int64(24 * 60 * 60)

func loadTOTPTx(ctx context.Context, tx *sql.Tx, userID store.ID) (*store.TOTPCredential, error) {
	c := store.TOTPCredential{UserID: userID}
	var state string
	var nonce []byte
	var lastStep, confirmedAt sql.NullInt64
	err := tx.QueryRowContext(ctx,
		`SELECT state, key_version, nonce, secret_ciphertext, last_used_step, created_at, confirmed_at
		 FROM totp_credentials WHERE user_id = ?`, userID[:]).
		Scan(&state, &c.Sealed.KeyVersion, &nonce, &c.Sealed.Ciphertext, &lastStep, &c.CreatedAt, &confirmedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(nonce) != len(c.Sealed.Nonce) {
		return nil, store.ErrStorage
	}
	copy(c.Sealed.Nonce[:], nonce)
	c.Enabled = state == "enabled"
	c.LastUsedStep, c.ConfirmedAt = nullableInt(lastStep), nullableInt(confirmedAt)
	return &c, nil
}

func loadRecoveryCodesTx(ctx context.Context, tx *sql.Tx, userID store.ID) ([]store.RecoveryCode, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT code_id, salt, verifier FROM totp_recovery_codes WHERE user_id = ? AND used_at IS NULL ORDER BY code_id LIMIT ?`,
		userID[:], store.RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.RecoveryCode
	for rows.Next() {
		var c store.RecoveryCode
		var id, salt, verifier []byte
		if err := rows.Scan(&id, &salt, &verifier); err != nil {
			return nil, err
		}
		if c.CodeID, err = bytesToID(id); err != nil {
			return nil, err
		}
		if c.Salt, err = bytesTo32(salt); err != nil {
			return nil, err
		}
		if c.Verifier, err = bytesTo32(verifier); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// StartTOTP stores a new unconfirmed secret. It never replaces an enabled one.
func (s *Store) StartTOTP(ctx context.Context, params store.StartTOTPParams) error {
	_, err := s.changeUser(ctx, "start totp enrollment", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if u.State != store.UserStateActive {
			return store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO totp_credentials (user_id, state, key_version, nonce, secret_ciphertext, created_at)
			 VALUES (?, 'pending', ?, ?, ?, ?)
			 ON CONFLICT(user_id) DO UPDATE SET key_version = excluded.key_version, nonce = excluded.nonce,
			     secret_ciphertext = excluded.secret_ciphertext, created_at = excluded.created_at
			 WHERE totp_credentials.state = 'pending'`,
			u.UserID[:], params.Sealed.KeyVersion, params.Sealed.Nonce[:], params.Sealed.Ciphertext, params.NowUnix)
		if err := mustAffectOne(res, err, store.ErrConflict); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
	return err
}

func insertRecoveryCodesTx(ctx context.Context, tx *sql.Tx, userID store.ID, codes []store.RecoveryCode, nowUnix int64) error {
	if len(codes) != store.RecoveryCodeCount {
		return fmt.Errorf("%w: wrong number of recovery codes", store.ErrInvalidInput)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_recovery_codes WHERE user_id = ?`, userID[:]); err != nil {
		return err
	}
	for _, c := range codes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO totp_recovery_codes (code_id, user_id, salt, verifier, created_at) VALUES (?, ?, ?, ?, ?)`,
			c.CodeID[:], userID[:], c.Salt[:], c.Verifier[:], nowUnix); err != nil {
			return err
		}
	}
	return nil
}

// ConfirmTOTP enables the pending secret. With Session set it also opens the
// first session with both factors, because the code that confirmed the secret
// cannot be used a second time.
func (s *Store) ConfirmTOTP(ctx context.Context, params store.ConfirmTOTPParams) (*store.Session, error) {
	var out *store.Session
	_, err := s.changeUser(ctx, "confirm totp enrollment", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if u.State != store.UserStateActive {
			return store.ErrConflict
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE totp_credentials SET state = 'enabled', last_used_step = ?, confirmed_at = ?
			 WHERE user_id = ? AND state = 'pending' AND nonce = ?`,
			params.Step, params.NowUnix, u.UserID[:], params.Nonce[:])
		if err := mustAffectOne(res, err, store.ErrFactorRejected); err != nil {
			return err
		}
		if err := insertRecoveryCodesTx(ctx, tx, u.UserID, params.RecoveryCodes, params.NowUnix); err != nil {
			return err
		}
		if _, err := s.endUserAccessTx(ctx, tx, u.UserID, store.SessionRevokeTOTPChanged, params.NowUnix, params.Audit); err != nil {
			return err
		}
		if err := s.auditUser(ctx, tx, nil, u.UserID, params.Audit); err != nil {
			return err
		}
		if params.Session == nil {
			return nil
		}
		if err := checkPasswordHashTx(ctx, tx, u.UserID, params.Session.PasswordHash); err != nil {
			return err
		}
		out, err = s.openSessionTx(ctx, tx, u.UserID, store.AuthLevelTOTP, *params.Session, params.NowUnix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RotateRecoveryCodes replaces all recovery codes after a TOTP proof.
func (s *Store) RotateRecoveryCodes(ctx context.Context, params store.RotateRecoveryCodesParams) error {
	if params.Factor.Kind != store.SecondFactorTOTP {
		return store.ErrFactorRejected
	}
	_, err := s.changeUser(ctx, "rotate recovery codes", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if err := consumeFactorTx(ctx, tx, u.UserID, params.Factor, params.NowUnix); err != nil {
			return err
		}
		if err := insertRecoveryCodesTx(ctx, tx, u.UserID, params.RecoveryCodes, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
	return err
}

// ResetTOTP removes the second factor and ends all sessions. A role that needs
// TOTP can then only enroll again; it gets no session without it.
func (s *Store) ResetTOTP(ctx context.Context, params store.UserActionParams) error {
	_, err := s.changeUser(ctx, "reset totp", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		for _, query := range []string{
			`DELETE FROM totp_recovery_codes WHERE user_id = ?`,
			`DELETE FROM totp_credentials WHERE user_id = ?`,
			`DELETE FROM login_throttle WHERE user_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, query, u.UserID[:]); err != nil {
				return err
			}
		}
		if _, err := s.endUserAccessTx(ctx, tx, u.UserID, store.SessionRevokeTOTPChanged, params.NowUnix, params.Audit); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
	return err
}

func (s *Store) revokeUserSessionsTx(ctx context.Context, tx *sql.Tx, userID store.ID, reason store.SessionRevokeReason, nowUnix int64) (int64, error) {
	if err := s.checkFault("session_revoke"); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL`,
		nowUnix, string(reason), userID[:])
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// openSessionTx inserts a session, clears the login failures and ends the
// oldest sessions over the limit.
func (s *Store) openSessionTx(ctx context.Context, tx *sql.Tx, userID store.ID, level store.AuthLevel, in store.NewSession, nowUnix int64) (*store.Session, error) {
	if in.SessionID.IsZero() || in.TokenHash == [32]byte{} {
		return nil, fmt.Errorf("%w: session_id and token hash are required", store.ErrInvalidInput)
	}
	if in.ReplaceTokenHash != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ?, revoked_reason = 'relogin' WHERE token_hash = ? AND revoked_at IS NULL`,
			nowUnix, in.ReplaceTokenHash[:]); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET revoked_at = ?, revoked_reason = 'evicted'
		 WHERE revoked_at IS NULL AND session_id IN (
		     SELECT session_id FROM sessions
		     WHERE user_id = ? AND revoked_at IS NULL AND idle_expires_at > ? AND abs_expires_at > ?
		     ORDER BY created_at DESC, session_id DESC LIMIT -1 OFFSET ?)`,
		nowUnix, userID[:], nowUnix, nowUnix, store.MaxSessionsPerUser-1); err != nil {
		return nil, err
	}
	out := &store.Session{
		SessionID: in.SessionID, UserID: userID, AuthLevel: level, CreatedAt: nowUnix, LastSeenAt: nowUnix,
		IdleExpiresAt: nowUnix + store.SessionIdleSeconds, AbsExpiresAt: nowUnix + store.SessionMaxSeconds,
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sessions (session_id, user_id, token_hash, auth_level, created_at, last_seen_at, idle_expires_at, abs_expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		out.SessionID[:], userID[:], in.TokenHash[:], string(level), nowUnix, nowUnix, out.IdleExpiresAt, out.AbsExpiresAt); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, userID[:]); err != nil {
		return nil, err
	}
	if err := s.auditUser(ctx, tx, nil, userID, in.Audit); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateSession opens a session after a login. It checks again that the
// account may have one, because it can change after the password was verified.
func (s *Store) CreateSession(ctx context.Context, params store.CreateSessionParams) (*store.Session, error) {
	if err := params.Session.Audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.Session
	err := s.withWriteTx(ctx, "create session", func(tx *sql.Tx) error {
		u, err := getUserTx(ctx, tx, params.UserID)
		if err != nil {
			return err
		}
		if u.State != store.UserStateActive {
			return store.ErrConflict
		}
		if err := checkPasswordHashTx(ctx, tx, u.UserID, params.Session.PasswordHash); err != nil {
			return err
		}
		p, err := loadPrincipalTx(ctx, tx, u)
		if err != nil {
			return err
		}
		level := store.AuthLevelTOTP
		if params.Factor.Kind == store.SecondFactorNone {
			level = store.AuthLevelPassword
			if p.TOTPRequired() {
				return store.ErrFactorRejected
			}
		}
		if err := consumeFactorTx(ctx, tx, u.UserID, params.Factor, params.NowUnix); err != nil {
			return err
		}
		out, err = s.openSessionTx(ctx, tx, u.UserID, level, params.Session, params.NowUnix)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AuthenticateSession returns a live session and the current principal. A role
// that needs TOTP makes a password-only session useless at once.
func (s *Store) AuthenticateSession(ctx context.Context, tokenHash [32]byte, nowUnix int64) (*store.Session, *store.Principal, error) {
	var sess *store.Session
	var principal *store.Principal
	err := s.withReadTx(ctx, "authenticate session", func(tx *sql.Tx) (err error) {
		sess, principal, err = authenticateSessionTx(ctx, tx, tokenHash, nowUnix)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return sess, principal, nil
}

func authenticateSessionTx(ctx context.Context, tx *sql.Tx, tokenHash [32]byte, nowUnix int64) (*store.Session, *store.Principal, error) {
	var v store.Session
	var id, userID []byte
	if err := tx.QueryRowContext(ctx,
		`SELECT session_id, user_id, auth_level, created_at, last_seen_at, idle_expires_at, abs_expires_at
		 FROM sessions WHERE token_hash = ? AND revoked_at IS NULL AND idle_expires_at > ? AND abs_expires_at > ?`,
		tokenHash[:], nowUnix, nowUnix).
		Scan(&id, &userID, &v.AuthLevel, &v.CreatedAt, &v.LastSeenAt, &v.IdleExpiresAt, &v.AbsExpiresAt); err != nil {
		return nil, nil, err
	}
	var err error
	if v.SessionID, err = bytesToID(id); err != nil {
		return nil, nil, err
	}
	if v.UserID, err = bytesToID(userID); err != nil {
		return nil, nil, err
	}
	u, err := getUserTx(ctx, tx, v.UserID)
	if err != nil {
		return nil, nil, err
	}
	p, err := loadPrincipalTx(ctx, tx, u)
	if err != nil {
		return nil, nil, err
	}
	if u.State != store.UserStateActive || (p.TOTPRequired() && v.AuthLevel != store.AuthLevelTOTP) {
		return nil, nil, store.ErrNotFound
	}
	return &v, p, nil
}

// TouchSession extends the idle time of a live session, at most once a minute.
func (s *Store) TouchSession(ctx context.Context, sessionID store.ID, nowUnix int64) error {
	return s.withWriteTx(ctx, "touch session", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE sessions SET last_seen_at = ?, idle_expires_at = MIN(?, abs_expires_at)
			 WHERE session_id = ? AND revoked_at IS NULL AND idle_expires_at > ? AND abs_expires_at > ? AND last_seen_at <= ?`,
			nowUnix, nowUnix+store.SessionIdleSeconds, sessionID[:], nowUnix, nowUnix, nowUnix-store.SessionTouchSeconds)
		return err
	})
}

// RevokeSession ends one session. A session that has already ended gives ErrNotFound.
func (s *Store) RevokeSession(ctx context.Context, params store.RevokeSessionParams) error {
	if err := params.Audit.Validate(); err != nil {
		return err
	}
	return s.withWriteTx(ctx, "revoke session", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE session_id = ? AND revoked_at IS NULL`,
			params.NowUnix, string(params.Reason), params.SessionID[:])
		if err := mustAffectOne(res, err, store.ErrNotFound); err != nil {
			return err
		}
		return s.insertAuditEvent(ctx, tx, nil, params.Audit)
	})
}

// RevokeUserSessions ends all sessions and API tokens of a user and returns the
// number of sessions.
func (s *Store) RevokeUserSessions(ctx context.Context, params store.UserActionParams) (int64, error) {
	var n int64
	_, err := s.changeUser(ctx, "revoke user sessions", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		var err error
		if n, err = s.endUserAccessTx(ctx, tx, u.UserID, store.SessionRevokeAdmin, params.NowUnix, params.Audit); err != nil {
			return err
		}
		audit, err := withMetadata(params.Audit, map[string]any{"revokedCount": n})
		if err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, audit)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// CountOpenSessions returns the number of unrevoked browser sessions and distinct users.
func (s *Store) CountOpenSessions(ctx context.Context) (int64, int64, error) {
	var sessions, users int64
	err := s.withReadTx(ctx, "count open sessions", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			`SELECT COUNT(*), COUNT(DISTINCT user_id) FROM sessions WHERE revoked_at IS NULL`).
			Scan(&sessions, &users)
	})
	if err != nil {
		return 0, 0, err
	}
	return sessions, users, nil
}

// RevokeAllSessions ends every unrevoked browser session across all users in one
// transaction, writing one session.revoke audit event for each affected user.
func (s *Store) RevokeAllSessions(ctx context.Context, nowUnix int64, audit store.AuditInput) (int64, int64, error) {
	if err := audit.Validate(); err != nil {
		return 0, 0, err
	}
	var totalSessions, totalUsers int64
	err := s.withWriteTx(ctx, "revoke all sessions", func(tx *sql.Tx) error {
		if err := s.checkFault("session_revoke"); err != nil {
			return err
		}
		type userCount struct {
			userID store.ID
			count  int64
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT user_id, COUNT(*) FROM sessions WHERE revoked_at IS NULL GROUP BY user_id ORDER BY user_id`)
		if err != nil {
			return err
		}
		var affected []userCount
		for rows.Next() {
			var rawID []byte
			var cnt int64
			if err := rows.Scan(&rawID, &cnt); err != nil {
				_ = rows.Close()
				return err
			}
			id, err := bytesToID(rawID)
			if err != nil {
				_ = rows.Close()
				return err
			}
			affected = append(affected, userCount{userID: id, count: cnt})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(affected) == 0 {
			return nil
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE revoked_at IS NULL`,
			nowUnix, string(store.SessionRevokeAdmin))
		if err != nil {
			return err
		}
		totalSessions, err = res.RowsAffected()
		if err != nil {
			return err
		}
		totalUsers = int64(len(affected))
		for _, uc := range affected {
			in := audit
			in.Action = store.AuditActionSessionRevoke
			in.TargetType = "user"
			id := uc.userID
			in.TargetID = &id
			in, err := withMetadata(in, map[string]any{"userId": id.String(), "revokedCount": uc.count})
			if err != nil {
				return err
			}
			if err := s.auditUser(ctx, tx, nil, id, in); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return totalSessions, totalUsers, nil
}

// PruneSessions deletes expired sessions, and ended ones after a day.
func (s *Store) PruneSessions(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if limit <= 0 || limit > store.MaxMaintenanceBatchRows {
		limit = store.MaxMaintenanceBatchRows
	}
	var deleted int64
	err := s.withWriteTx(ctx, "prune sessions", func(tx *sql.Tx) error {
		// abs_expires_at is never earlier than idle_expires_at, so one check covers both.
		res, err := tx.ExecContext(ctx,
			`DELETE FROM sessions WHERE session_id IN (
			     SELECT session_id FROM sessions
			     WHERE (revoked_at IS NULL AND idle_expires_at <= ?) OR revoked_at <= ? LIMIT ?)`,
			nowUnix, nowUnix-revokedSessionRetentionSeconds, limit)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}
