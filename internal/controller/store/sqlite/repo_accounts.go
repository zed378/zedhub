package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/zed378/zedhub/internal/controller/store"
)

const userColumns = `user_id, username, display_name, state, created_at, updated_at, disabled_at, deleted_at`

func scanUser(r rowScanner) (store.User, error) {
	var u store.User
	var id []byte
	var disabledAt, deletedAt sql.NullInt64
	if err := r.Scan(&id, &u.Username, &u.DisplayName, &u.State, &u.CreatedAt, &u.UpdatedAt, &disabledAt, &deletedAt); err != nil {
		return store.User{}, err
	}
	var err error
	u.UserID, err = bytesToID(id)
	u.DisabledAt, u.DeletedAt = nullableInt(disabledAt), nullableInt(deletedAt)
	return u, err
}

func nullableInt(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	return &v.Int64
}

// getUserTx reads an account that is not deleted.
func getUserTx(ctx context.Context, tx *sql.Tx, userID store.ID) (store.User, error) {
	return scanUser(tx.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE user_id = ? AND state <> 'deleted'`, userID[:]))
}

func scanRoleBinding(r rowScanner) (store.RoleBinding, error) {
	var b store.RoleBinding
	var id, userID, networkID []byte
	if err := r.Scan(&id, &userID, &b.Role, &networkID, &b.CreatedAt, &b.CreatedBy); err != nil {
		return store.RoleBinding{}, err
	}
	var err error
	if b.BindingID, err = bytesToID(id); err != nil {
		return store.RoleBinding{}, err
	}
	if b.UserID, err = bytesToID(userID); err != nil {
		return store.RoleBinding{}, err
	}
	if networkID != nil {
		n, err := bytesToID(networkID)
		if err != nil {
			return store.RoleBinding{}, err
		}
		b.NetworkID = &n
	}
	return b, nil
}

const bindingColumns = `binding_id, user_id, role, network_id, created_at, created_by`

func queryBindings(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]store.RoleBinding, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.RoleBinding
	for rows.Next() {
		b, err := scanRoleBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func loadPrincipalTx(ctx context.Context, tx *sql.Tx, u store.User) (*store.Principal, error) {
	p := &store.Principal{User: u}
	var err error
	if p.Roles, err = queryBindings(ctx, tx,
		`SELECT `+bindingColumns+` FROM role_bindings WHERE user_id = ? ORDER BY created_at, binding_id`, u.UserID[:]); err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM totp_credentials WHERE user_id = ? AND state = 'enabled'),
		        (SELECT COUNT(*) FROM totp_recovery_codes WHERE user_id = ? AND used_at IS NULL)`,
		u.UserID[:], u.UserID[:]).Scan(&p.TOTPEnabled, &p.RemainingRecoveryCodes)
	return p, err
}

func (s *Store) auditUser(ctx context.Context, tx *sql.Tx, networkID *store.ID, userID store.ID, in store.AuditInput) error {
	if in.TargetID == nil {
		in.TargetID = &userID
	}
	return s.insertAuditEvent(ctx, tx, networkID, in)
}

func mustAffectOne(res sql.Result, err, otherwise error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return otherwise
	}
	return nil
}

// ensureOtherOwnerTx refuses to go on when userID is the last active owner.
func ensureOtherOwnerTx(ctx context.Context, tx *sql.Tx, userID store.ID) error {
	var isOwner, others int
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(b.user_id = ?), 0), COALESCE(SUM(b.user_id <> ?), 0)
		 FROM role_bindings b JOIN users u ON u.user_id = b.user_id
		 WHERE b.role = 'owner' AND u.state = 'active'`, userID[:], userID[:]).Scan(&isOwner, &others); err != nil {
		return err
	}
	if isOwner > 0 && others == 0 {
		return store.ErrLastOwner
	}
	return nil
}

func checkDisplayName(name string) error {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > store.MaxDisplayNameLen {
		return fmt.Errorf("%w: display name is not valid", store.ErrInvalidInput)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: display name is not valid", store.ErrInvalidInput)
		}
	}
	return nil
}

func (s *Store) insertBindingTx(ctx context.Context, tx *sql.Tx, b store.RoleBinding) error {
	var networkID []byte
	if b.NetworkID != nil {
		networkID = b.NetworkID[:]
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO role_bindings (`+bindingColumns+`) VALUES (?, ?, ?, ?, ?, ?)`,
		b.BindingID[:], b.UserID[:], string(b.Role), networkID, b.CreatedAt, b.CreatedBy)
	return err
}

// CreateUser inserts an account and its first roles. Each role gets its own audit event.
func (s *Store) CreateUser(ctx context.Context, params store.CreateUserParams) (*store.Principal, error) {
	if params.UserID.IsZero() || params.PasswordHash == "" {
		return nil, fmt.Errorf("%w: user_id and password hash are required", store.ErrInvalidInput)
	}
	if err := store.ValidateUsername(params.Username); err != nil {
		return nil, err
	}
	if err := checkDisplayName(params.DisplayName); err != nil {
		return nil, err
	}
	for _, g := range params.Grants {
		if err := g.Validate(); err != nil {
			return nil, err
		}
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.Principal
	err := s.withWriteTx(ctx, "create user", func(tx *sql.Tx) error {
		if params.FirstOwnerOnly {
			var owners int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM role_bindings WHERE role = 'owner'`).Scan(&owners); err != nil {
				return err
			}
			if owners != 0 {
				return store.ErrConflict
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO users (user_id, username, display_name, password_hash, state, created_at, updated_at)
			 VALUES (?, ?, ?, ?, 'active', ?, ?)`,
			params.UserID[:], params.Username, params.DisplayName, params.PasswordHash, params.NowUnix, params.NowUnix); err != nil {
			return err
		}
		if err := s.auditUser(ctx, tx, nil, params.UserID, params.Audit); err != nil {
			return err
		}
		for _, g := range params.Grants {
			bindingID, err := store.NewID()
			if err != nil {
				return err
			}
			if err := s.insertBindingTx(ctx, tx, store.RoleBinding{
				BindingID: bindingID, UserID: params.UserID, Role: g.Role, NetworkID: g.NetworkID,
				CreatedAt: params.NowUnix, CreatedBy: params.Audit.Actor,
			}); err != nil {
				return err
			}
			grant := params.Audit
			grant.Action = store.AuditActionRoleGrant
			grant, err = bindingAudit(grant, bindingID, params.UserID, g, "")
			if err != nil {
				return err
			}
			if err := s.insertAuditEvent(ctx, tx, g.NetworkID, grant); err != nil {
				return err
			}
		}
		u, err := getUserTx(ctx, tx, params.UserID)
		if err != nil {
			return err
		}
		out, err = loadPrincipalTx(ctx, tx, u)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) readPrincipal(ctx context.Context, op, where string, arg any) (*store.Principal, error) {
	var out *store.Principal
	err := s.withReadTx(ctx, op, func(tx *sql.Tx) error {
		u, err := scanUser(tx.QueryRowContext(ctx,
			`SELECT `+userColumns+` FROM users WHERE state <> 'deleted' AND `+where, arg))
		if err != nil {
			return err
		}
		out, err = loadPrincipalTx(ctx, tx, u)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// GetPrincipal reads an account that is not deleted, with its current roles.
func (s *Store) GetPrincipal(ctx context.Context, userID store.ID) (*store.Principal, error) {
	return s.readPrincipal(ctx, "get user", `user_id = ?`, userID[:])
}

// GetPrincipalByUsername reads an account by its canonical name.
func (s *Store) GetPrincipalByUsername(ctx context.Context, username string) (*store.Principal, error) {
	return s.readPrincipal(ctx, "get user by name", `username = ?`, username)
}

// ListUsers pages through accounts that are not deleted, oldest first.
func (s *Store) ListUsers(ctx context.Context, networkID *store.ID, req store.PageRequest) (*store.Page[store.Principal], error) {
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(`SELECT `+userColumns+` FROM users WHERE state <> 'deleted'`, "created_at", "user_id", req, func(q string, a []any) (string, []any) {
		q, a = s.guard.visible(q, a, `IN (SELECT v.network_id FROM role_bindings v WHERE v.user_id = users.user_id)`, false)
		if networkID == nil {
			return q, a
		}
		return q + ` AND EXISTS(SELECT 1 FROM role_bindings b WHERE b.user_id = users.user_id AND b.network_id = ?)`, append(a, networkID[:])
	})
	if err != nil {
		return nil, err
	}
	page := &store.Page[store.Principal]{}
	err = s.withReadTx(ctx, "list users", func(tx *sql.Tx) error {
		users, err := queryUsers(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		if len(users) > limit {
			last := users[limit-1]
			page.NextCursor = encodeTimeIDCursor(last.CreatedAt, last.UserID)
			users = users[:limit]
		}
		for _, u := range users {
			p, err := loadPrincipalTx(ctx, tx, u)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, *p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}

func queryUsers(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]store.User, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// pageQuery adds the filter, the cursor and the limit to a query that already
// has a WHERE clause. Column names are constants of this package.
func pageQuery(query, timeCol, idCol string, req store.PageRequest, filter func(string, []any) (string, []any)) (string, []any, error) {
	query, args := filter(query, nil)
	if req.Cursor != "" {
		ts, id, err := decodeTimeIDCursor(req.Cursor)
		if err != nil {
			return "", nil, err
		}
		query += ` AND (` + timeCol + `, ` + idCol + `) > (?, ?)`
		args = append(args, ts, id[:])
	}
	return query + ` ORDER BY ` + timeCol + `, ` + idCol + ` LIMIT ?`, append(args, req.NormalizeLimit()+1), nil
}

// changeUser runs change on an account that is not deleted and returns the
// result. The callback writes its own audit event when it changes something.
func (s *Store) changeUser(ctx context.Context, op string, userID store.ID, expectedUpdatedAt *int64, audit store.AuditInput, change func(tx *sql.Tx, u store.User) error) (*store.Principal, error) {
	if userID.IsZero() {
		return nil, fmt.Errorf("%w: user_id is required", store.ErrInvalidInput)
	}
	if err := audit.Validate(); err != nil {
		return nil, err
	}
	var out *store.Principal
	err := s.withWriteTx(ctx, op, func(tx *sql.Tx) error {
		u, err := getUserTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if expectedUpdatedAt != nil && *expectedUpdatedAt != u.UpdatedAt {
			return store.ErrConflict
		}
		if err := change(tx, u); err != nil {
			return err
		}
		after, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = ?`, userID[:]))
		if err != nil {
			return err
		}
		out, err = loadPrincipalTx(ctx, tx, after)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// touchUserTx sets updated_at. It always grows, because it is also the guard
// against two edits in the same second.
func touchUserTx(ctx context.Context, tx *sql.Tx, userID store.ID, nowUnix int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET updated_at = MAX(updated_at + 1, ?) WHERE user_id = ?`, nowUnix, userID[:])
	return err
}

// UpdateUser changes the display name.
func (s *Store) UpdateUser(ctx context.Context, params store.UpdateUserParams) (*store.Principal, error) {
	if err := checkDisplayName(params.DisplayName); err != nil {
		return nil, err
	}
	return s.changeUser(ctx, "update user", params.UserID, params.ExpectedUpdatedAt, params.Audit, func(tx *sql.Tx, u store.User) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET display_name = ? WHERE user_id = ?`, params.DisplayName, u.UserID[:]); err != nil {
			return err
		}
		if err := touchUserTx(ctx, tx, u.UserID, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
}

// SetUserState enables, disables or deletes an account. The same state again changes nothing.
func (s *Store) SetUserState(ctx context.Context, params store.SetUserStateParams) (*store.Principal, error) {
	return s.changeUser(ctx, "set user state", params.UserID, params.ExpectedUpdatedAt, params.Audit, func(tx *sql.Tx, u store.User) error {
		if u.State == params.State {
			return nil
		}
		id := u.UserID[:]
		var err error
		switch params.State {
		case store.UserStateActive:
			_, err = tx.ExecContext(ctx, `UPDATE users SET state = 'active', disabled_at = NULL WHERE user_id = ?`, id)
		case store.UserStateDisabled:
			if err = ensureOtherOwnerTx(ctx, tx, u.UserID); err == nil {
				_, err = tx.ExecContext(ctx, `UPDATE users SET state = 'disabled', disabled_at = ? WHERE user_id = ?`, params.NowUnix, id)
			}
			if err == nil {
				_, err = s.endUserAccessTx(ctx, tx, u.UserID, store.SessionRevokeUserDisabled, params.NowUnix, params.Audit)
			}
		case store.UserStateDeleted:
			err = s.deleteUserTx(ctx, tx, u.UserID, params.NowUnix, params.Audit)
		default:
			return fmt.Errorf("%w: unknown user state", store.ErrInvalidInput)
		}
		if err != nil {
			return err
		}
		if err := touchUserTx(ctx, tx, u.UserID, params.NowUnix); err != nil {
			return err
		}
		if err := s.ownerAccessChangedTx(ctx, tx, u.UserID, nil, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
}

// bindingAudit names a role binding that another change made or removed.
func bindingAudit(in store.AuditInput, bindingID, userID store.ID, g store.RoleGrant, reason string) (store.AuditInput, error) {
	in.TargetType, in.TargetID, in.MetadataJSON = "role_binding", &bindingID, ""
	meta := map[string]any{"userId": userID.String(), "role": string(g.Role)}
	if g.NetworkID != nil {
		meta["networkId"] = g.NetworkID.String()
	}
	if reason != "" {
		meta["reason"] = reason
	}
	return withMetadata(in, meta)
}

// auditLostRolesTx records each role that goes away with its account, so that a
// network auditor sees it too: the deletion itself is an event of the owner.
func (s *Store) auditLostRolesTx(ctx context.Context, tx *sql.Tx, userID store.ID, audit store.AuditInput) error {
	bindings, err := queryBindings(ctx, tx,
		`SELECT `+bindingColumns+` FROM role_bindings WHERE user_id = ? ORDER BY created_at, binding_id`, userID[:])
	if err != nil {
		return err
	}
	for _, b := range bindings {
		in := audit
		in.Action = store.AuditActionRoleRevoke
		in, err := bindingAudit(in, b.BindingID, userID, store.RoleGrant{Role: b.Role, NetworkID: b.NetworkID}, "userDeleted")
		if err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, b.NetworkID, in); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) deleteUserTx(ctx context.Context, tx *sql.Tx, userID store.ID, nowUnix int64, audit store.AuditInput) error {
	if err := ensureOtherOwnerTx(ctx, tx, userID); err != nil {
		return err
	}
	if _, err := s.endUserAccessTx(ctx, tx, userID, store.SessionRevokeUserDeleted, nowUnix, audit); err != nil {
		return err
	}
	if err := s.auditLostRolesTx(ctx, tx, userID, audit); err != nil {
		return err
	}
	for _, query := range []string{
		`DELETE FROM totp_recovery_codes WHERE user_id = ?`,
		`DELETE FROM totp_credentials WHERE user_id = ?`,
		`DELETE FROM role_bindings WHERE user_id = ?`,
		`DELETE FROM login_throttle WHERE user_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, query, userID[:]); err != nil {
			return err
		}
	}
	if err := s.voidUserJoinRequestsTx(ctx, tx, userID, nowUnix, audit); err != nil {
		return err
	}
	if err := s.releaseNodesTx(ctx, tx, userID, nowUnix, audit); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`UPDATE users SET state = 'deleted', password_hash = '', display_name = '', deleted_at = ? WHERE user_id = ?`, nowUnix, userID[:])
	return err
}

// SetPassword replaces the password hash, clears login failures and ends all sessions.
func (s *Store) SetPassword(ctx context.Context, params store.SetPasswordParams) error {
	if params.PasswordHash == "" {
		return fmt.Errorf("%w: password hash is required", store.ErrInvalidInput)
	}
	_, err := s.changeUser(ctx, "set password", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if params.ExpectedHash != "" {
			if err := checkPasswordHashTx(ctx, tx, u.UserID, params.ExpectedHash); err != nil {
				return err
			}
			if err := consumeFactorTx(ctx, tx, u.UserID, params.Factor, params.NowUnix); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE user_id = ?`, params.PasswordHash, u.UserID[:]); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, u.UserID[:]); err != nil {
			return err
		}
		if _, err := s.endUserAccessTx(ctx, tx, u.UserID, store.SessionRevokePasswordChanged, params.NowUnix, params.Audit); err != nil {
			return err
		}
		if err := touchUserTx(ctx, tx, u.UserID, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
	return err
}

func checkPasswordHashTx(ctx context.Context, tx *sql.Tx, userID store.ID, expected string) error {
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE user_id = ?`, userID[:]).Scan(&current); err != nil {
		return err
	}
	if expected == "" || current != expected {
		return store.ErrConflict
	}
	return nil
}

// consumeFactorTx uses up a second factor. Without a factor it refuses an
// account that has TOTP, so a caller that forgets the check fails closed.
func consumeFactorTx(ctx context.Context, tx *sql.Tx, userID store.ID, f store.SecondFactor, nowUnix int64) error {
	switch f.Kind {
	case store.SecondFactorNone:
		var enabled bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(SELECT 1 FROM totp_credentials WHERE user_id = ? AND state = 'enabled')`, userID[:]).Scan(&enabled); err != nil {
			return err
		}
		if enabled {
			return store.ErrFactorRejected
		}
		return nil
	case store.SecondFactorTOTP:
		res, err := tx.ExecContext(ctx,
			`UPDATE totp_credentials SET last_used_step = ?
			 WHERE user_id = ? AND state = 'enabled' AND nonce = ? AND (last_used_step IS NULL OR last_used_step < ?)`,
			f.Step, userID[:], f.Nonce[:], f.Step)
		return mustAffectOne(res, err, store.ErrFactorRejected)
	case store.SecondFactorRecovery:
		res, err := tx.ExecContext(ctx,
			`UPDATE totp_recovery_codes SET used_at = ? WHERE code_id = ? AND user_id = ? AND used_at IS NULL`,
			nowUnix, f.RecoveryCodeID[:], userID[:])
		return mustAffectOne(res, err, store.ErrFactorRejected)
	default:
		return store.ErrFactorRejected
	}
}

// GetLoginRecord reads everything one login attempt needs in one snapshot.
func (s *Store) GetLoginRecord(ctx context.Context, username string) (*store.LoginRecord, error) {
	return s.readLoginRecord(ctx, `username = ?`, username)
}

// GetLoginRecordByID is GetLoginRecord for a known user.
func (s *Store) GetLoginRecordByID(ctx context.Context, userID store.ID) (*store.LoginRecord, error) {
	return s.readLoginRecord(ctx, `user_id = ?`, userID[:])
}

func (s *Store) readLoginRecord(ctx context.Context, where string, arg any) (*store.LoginRecord, error) {
	var out *store.LoginRecord
	err := s.withReadTx(ctx, "get login record", func(tx *sql.Tx) error {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE state <> 'deleted' AND `+where, arg))
		if err != nil {
			return err
		}
		p, err := loadPrincipalTx(ctx, tx, u)
		if err != nil {
			return err
		}
		rec := &store.LoginRecord{Principal: *p}
		if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE user_id = ?`, u.UserID[:]).Scan(&rec.PasswordHash); err != nil {
			return err
		}
		if rec.TOTP, err = loadTOTPTx(ctx, tx, u.UserID); err != nil {
			return err
		}
		if rec.RecoveryCodes, err = loadRecoveryCodesTx(ctx, tx, u.UserID); err != nil {
			return err
		}
		if rec.Throttle, err = loadThrottleTx(ctx, tx, u.UserID); err != nil {
			return err
		}
		out = rec
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func loadThrottleTx(ctx context.Context, tx *sql.Tx, userID store.ID) (store.LoginThrottle, error) {
	var t store.LoginThrottle
	err := tx.QueryRowContext(ctx,
		`SELECT failed_attempts, next_allowed_at, locked_until FROM login_throttle WHERE user_id = ?`, userID[:]).
		Scan(&t.FailedAttempts, &t.NextAllowedAt, &t.LockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return store.LoginThrottle{}, nil
	}
	return t, err
}

// RecordLoginFailure counts one failure. It writes no audit event, so guesses
// from outside cannot fill the audit log (ADR-196).
func (s *Store) RecordLoginFailure(ctx context.Context, userID store.ID, nowUnix int64) (store.LoginThrottle, error) {
	var next store.LoginThrottle
	err := s.withWriteTx(ctx, "record login failure", func(tx *sql.Tx) error {
		if _, err := getUserTx(ctx, tx, userID); err != nil {
			return err
		}
		current, err := loadThrottleTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		next = current.AfterFailure(nowUnix)
		_, err = tx.ExecContext(ctx,
			`INSERT INTO login_throttle (user_id, failed_attempts, next_allowed_at, locked_until) VALUES (?, ?, ?, ?)
			 ON CONFLICT(user_id) DO UPDATE SET failed_attempts = excluded.failed_attempts,
			     next_allowed_at = excluded.next_allowed_at, locked_until = excluded.locked_until`,
			userID[:], next.FailedAttempts, next.NextAllowedAt, next.LockedUntil)
		return err
	})
	if err != nil {
		return store.LoginThrottle{}, err
	}
	return next, nil
}

// ClearLoginThrottle unlocks an account.
func (s *Store) ClearLoginThrottle(ctx context.Context, params store.UserActionParams) error {
	_, err := s.changeUser(ctx, "clear login throttle", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM login_throttle WHERE user_id = ?`, u.UserID[:]); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, nil, u.UserID, params.Audit)
	})
	return err
}

// GrantRole adds one binding and ends all sessions of the user. An existing equal binding gives ErrConflict.
func (s *Store) GrantRole(ctx context.Context, params store.GrantRoleParams) (*store.RoleBinding, error) {
	if params.BindingID.IsZero() || params.CreatedBy == "" {
		return nil, fmt.Errorf("%w: binding_id and creator are required", store.ErrInvalidInput)
	}
	if err := params.Grant.Validate(); err != nil {
		return nil, err
	}
	binding := store.RoleBinding{
		BindingID: params.BindingID, UserID: params.UserID, Role: params.Grant.Role,
		NetworkID: params.Grant.NetworkID, CreatedAt: params.NowUnix, CreatedBy: params.CreatedBy,
	}
	_, err := s.changeUser(ctx, "grant role", params.UserID, nil, params.Audit, func(tx *sql.Tx, u store.User) error {
		if err := s.insertBindingTx(ctx, tx, binding); err != nil {
			return err
		}
		// A session opened before the grant must not gain the new rights (ADR-198).
		if _, err := s.revokeUserSessionsTx(ctx, tx, u.UserID, store.SessionRevokeRoleChanged, params.NowUnix); err != nil {
			return err
		}
		if err := s.ownerAccessChangedTx(ctx, tx, u.UserID, binding.NetworkID, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, binding.NetworkID, u.UserID, params.Audit)
	})
	if err != nil {
		return nil, err
	}
	return &binding, nil
}

func getBindingTx(ctx context.Context, tx *sql.Tx, bindingID store.ID) (store.RoleBinding, error) {
	return scanRoleBinding(tx.QueryRowContext(ctx,
		`SELECT `+bindingColumns+` FROM role_bindings WHERE binding_id = ?`, bindingID[:]))
}

// RevokeRole removes one binding and ends all sessions of its user.
func (s *Store) RevokeRole(ctx context.Context, params store.RevokeRoleParams) error {
	if err := params.Audit.Validate(); err != nil {
		return err
	}
	return s.withWriteTx(ctx, "revoke role", func(tx *sql.Tx) error {
		b, err := getBindingTx(ctx, tx, params.BindingID)
		if err != nil {
			return err
		}
		if b.Role == store.RoleOwner {
			if err := ensureOtherOwnerTx(ctx, tx, b.UserID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE binding_id = ?`, params.BindingID[:]); err != nil {
			return err
		}
		if _, err := s.revokeUserSessionsTx(ctx, tx, b.UserID, store.SessionRevokeRoleChanged, params.NowUnix); err != nil {
			return err
		}
		if err := s.ownerAccessChangedTx(ctx, tx, b.UserID, b.NetworkID, params.NowUnix); err != nil {
			return err
		}
		return s.auditUser(ctx, tx, b.NetworkID, b.UserID, params.Audit)
	})
}

// GetRoleBinding reads one binding.
func (s *Store) GetRoleBinding(ctx context.Context, bindingID store.ID) (*store.RoleBinding, error) {
	var out store.RoleBinding
	err := s.withReadTx(ctx, "get role binding", func(tx *sql.Tx) error {
		var err error
		out, err = getBindingTx(ctx, tx, bindingID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRoleBindings pages through bindings, oldest first, of one network or of all.
func (s *Store) ListRoleBindings(ctx context.Context, networkID *store.ID, req store.PageRequest) (*store.Page[store.RoleBinding], error) {
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(`SELECT `+bindingColumns+` FROM role_bindings WHERE TRUE`, "created_at", "binding_id", req, func(q string, a []any) (string, []any) {
		q, a = s.guard.visible(q, a, `= role_bindings.network_id`, false)
		if networkID == nil {
			return q, a
		}
		return q + ` AND network_id = ?`, append(a, networkID[:])
	})
	if err != nil {
		return nil, err
	}
	page := &store.Page[store.RoleBinding]{}
	err = s.withReadTx(ctx, "list role bindings", func(tx *sql.Tx) error {
		items, err := queryBindings(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			page.NextCursor = encodeTimeIDCursor(last.CreatedAt, last.BindingID)
			items = items[:limit]
		}
		page.Items = items
		return nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}
