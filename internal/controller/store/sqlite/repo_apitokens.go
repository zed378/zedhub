package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/zed378/zedhub/internal/controller/store"
)

const apiTokenColumns = `token_id, user_id, name, scopes, network_id, created_at, expires_at, last_used_at, revoked_at, COALESCE(revoked_reason, '')` // #nosec G101 -- column names

func scanAPIToken(r rowScanner) (store.APIToken, error) {
	var t store.APIToken
	var id, userID, networkID []byte
	var scopes string
	var lastUsed, revoked sql.NullInt64
	if err := r.Scan(&id, &userID, &t.Name, &scopes, &networkID, &t.CreatedAt, &t.ExpiresAt, &lastUsed, &revoked, &t.RevokedReason); err != nil {
		return t, err
	}
	var err error
	if t.TokenID, err = bytesToID(id); err != nil {
		return t, err
	}
	if t.UserID, err = bytesToID(userID); err != nil {
		return t, err
	}
	if networkID != nil {
		n, err := bytesToID(networkID)
		if err != nil {
			return t, err
		}
		t.NetworkID = &n
	}
	if json.Unmarshal([]byte(scopes), &t.Scopes) != nil {
		return t, store.ErrStorage
	}
	t.LastUsedAt, t.RevokedAt = nullableInt(lastUsed), nullableInt(revoked)
	return t, nil
}

func queryAPITokens(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]store.APIToken, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []store.APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateAPIToken checks the proof and the rights of the user again, because both
// can change while the password is verified.
func (s *Store) CreateAPIToken(ctx context.Context, params store.CreateAPITokenParams) (*store.APIToken, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	scopes := slices.Sorted(slices.Values(params.Scopes))
	stored, err := json.Marshal(scopes)
	if err != nil {
		return nil, store.ErrStorage
	}
	var networkID []byte
	if params.NetworkID != nil {
		networkID = params.NetworkID[:]
	}
	err = s.withWriteTx(ctx, "create api token", func(tx *sql.Tx) error {
		u, err := getUserTx(ctx, tx, params.UserID)
		if err != nil {
			return err
		}
		p, err := loadPrincipalTx(ctx, tx, u)
		if err != nil {
			return err
		}
		if params.NetworkID != nil {
			if !p.CanSeeNetwork(*params.NetworkID) {
				return store.ErrNotFound
			}
			if err := requireRow(ctx, tx, `SELECT EXISTS(SELECT 1 FROM networks WHERE network_id = ?)`, networkID); err != nil {
				return err
			}
		}
		for _, scope := range scopes {
			if !p.CanDelegate(scope, params.NetworkID) {
				return store.ErrForbidden
			}
		}
		if err := checkPasswordHashTx(ctx, tx, u.UserID, params.PasswordHash); errors.Is(err, store.ErrConflict) {
			return store.ErrFactorRejected
		} else if err != nil {
			return err
		}
		if err := consumeFactorTx(ctx, tx, u.UserID, params.Factor, params.NowUnix); err != nil {
			return err
		}
		var live int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?`,
			u.UserID[:], params.NowUnix).Scan(&live); err != nil {
			return err
		}
		if live >= store.MaxAPITokensPerUser {
			return store.ErrAPITokenLimit
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO api_tokens (token_id, user_id, name, token_hash, scopes, network_id, created_at, expires_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			params.TokenID[:], u.UserID[:], params.Name, params.TokenHash[:], string(stored), networkID, params.NowUnix, params.ExpiresAt); err != nil {
			return err
		}
		if err := s.checkFault("token_bindings"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO api_token_bindings (token_id, binding_id)
			 SELECT ?1, binding_id FROM role_bindings WHERE user_id = ?2 AND (role = 'owner' OR ?3 IS NULL OR network_id = ?3)`,
			params.TokenID[:], u.UserID[:], networkID); err != nil {
			return err
		}
		return s.insertAuditEvent(ctx, tx, nil, params.Audit)
	})
	if err != nil {
		return nil, err
	}
	return &store.APIToken{
		TokenID: params.TokenID, UserID: params.UserID, Name: params.Name, Scopes: scopes, NetworkID: params.NetworkID,
		CreatedAt: params.NowUnix, ExpiresAt: params.ExpiresAt,
	}, nil
}

// visibleTokens limits a query over api_tokens to the own ones, and to all for
// an owner. A token never sees tokens, whatever its scopes say.
func (g *guard) visibleTokens(query string, args []any) (string, []any) {
	switch {
	case g == nil:
		return query, args
	case g.access.Token != nil:
		return query + ` AND FALSE`, args
	}
	return query + ` AND EXISTS(SELECT 1 FROM sessions gs WHERE gs.token_hash = ? AND (gs.user_id = api_tokens.user_id
		OR EXISTS(SELECT 1 FROM role_bindings g WHERE g.user_id = gs.user_id AND g.role = 'owner')))`,
		append(args, g.access.SessionHash[:])
}

func (s *Store) getAPITokenTx(ctx context.Context, tx *sql.Tx, tokenID store.ID) (store.APIToken, error) {
	query, args := s.guard.visibleTokens(`SELECT `+apiTokenColumns+` FROM api_tokens WHERE token_id = ?`, []any{tokenID[:]})
	return scanAPIToken(tx.QueryRowContext(ctx, query, args...))
}

// GetAPIToken reads one token.
func (s *Store) GetAPIToken(ctx context.Context, tokenID store.ID) (*store.APIToken, error) {
	var out store.APIToken
	err := s.withReadTx(ctx, "get api token", func(tx *sql.Tx) (err error) {
		out, err = s.getAPITokenTx(ctx, tx, tokenID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAPITokens pages through tokens, oldest first.
func (s *Store) ListAPITokens(ctx context.Context, req store.PageRequest) (*store.Page[store.APIToken], error) {
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(`SELECT `+apiTokenColumns+` FROM api_tokens WHERE TRUE`, "created_at", "token_id", req, s.guard.visibleTokens)
	if err != nil {
		return nil, err
	}
	page := &store.Page[store.APIToken]{}
	err = s.withReadTx(ctx, "list api tokens", func(tx *sql.Tx) error {
		items, err := queryAPITokens(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			page.NextCursor = encodeTimeIDCursor(last.CreatedAt, last.TokenID)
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

// RevokeAPIToken ends one token.
func (s *Store) RevokeAPIToken(ctx context.Context, params store.RevokeAPITokenParams) error {
	if err := params.Audit.Validate(); err != nil {
		return err
	}
	return s.withWriteTx(ctx, "revoke api token", func(tx *sql.Tx) error {
		t, err := s.getAPITokenTx(ctx, tx, params.TokenID)
		if err != nil || t.RevokedAt != nil {
			return err
		}
		return s.revokeAPITokensTx(ctx, tx, []store.APIToken{t}, store.APITokenRevokeRequest, params.NowUnix, params.Audit)
	})
}

// CountOpenAPITokens returns the number of unrevoked API tokens.
func (s *Store) CountOpenAPITokens(ctx context.Context) (int64, error) {
	var count int64
	err := s.withReadTx(ctx, "count open api tokens", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL`).Scan(&count)
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// RevokeAllAPITokens ends every unrevoked API token in one transaction, writing
// one token.revoke audit event per token matching the management API.
func (s *Store) RevokeAllAPITokens(ctx context.Context, nowUnix int64, audit store.AuditInput) (int64, error) {
	if err := audit.Validate(); err != nil {
		return 0, err
	}
	var count int64
	err := s.withWriteTx(ctx, "revoke all api tokens", func(tx *sql.Tx) error {
		tokens, err := queryAPITokens(ctx, tx,
			`SELECT `+apiTokenColumns+` FROM api_tokens WHERE revoked_at IS NULL ORDER BY created_at, token_id`)
		if err != nil {
			return err
		}
		if len(tokens) == 0 {
			return nil
		}
		if err := s.revokeAPITokensTx(ctx, tx, tokens, store.APITokenRevokeRequest, nowUnix, audit); err != nil {
			return err
		}
		count = int64(len(tokens))
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// revokeAPITokensTx writes one event for each token. The caller's event names
// the action that ended them, and its actor.
func (s *Store) revokeAPITokensTx(ctx context.Context, tx *sql.Tx, tokens []store.APIToken, reason store.APITokenRevokeReason, nowUnix int64, audit store.AuditInput) error {
	for _, t := range tokens {
		if err := s.checkFault("token_revoke"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ?, revoked_reason = ? WHERE token_id = ? AND revoked_at IS NULL`,
			nowUnix, string(reason), t.TokenID[:]); err != nil {
			return err
		}
		in := audit
		in.Action, in.TargetType, in.TargetID, in.MetadataJSON = store.AuditActionTokenRevoke, "api_token", &t.TokenID, ""
		in, err := withMetadata(in, map[string]any{"userId": t.UserID.String(), "reason": string(reason)})
		if err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, in); err != nil {
			return err
		}
	}
	return nil
}

const liveTokens = `SELECT ` + apiTokenColumns + ` FROM api_tokens WHERE revoked_at IS NULL AND expires_at > ? AND `

// endUserAccessTx ends all sessions and all tokens of a user. A changed role
// ends sessions only: the token keeps the roles it was made with, or fewer.
func (s *Store) endUserAccessTx(ctx context.Context, tx *sql.Tx, userID store.ID, reason store.SessionRevokeReason, nowUnix int64, audit store.AuditInput) (int64, error) {
	n, err := s.revokeUserSessionsTx(ctx, tx, userID, reason, nowUnix)
	if err != nil {
		return 0, err
	}
	tokens, err := queryAPITokens(ctx, tx, liveTokens+`user_id = ? ORDER BY created_at, token_id`, nowUnix, userID[:])
	if err != nil {
		return 0, err
	}
	return n, s.revokeAPITokensTx(ctx, tx, tokens, store.APITokenRevokeReason(reason), nowUnix, audit)
}

func (s *Store) revokeNetworkAPITokensTx(ctx context.Context, tx *sql.Tx, networkID store.ID, audit store.AuditInput) error {
	tokens, err := queryAPITokens(ctx, tx, liveTokens+`network_id = ? ORDER BY created_at, token_id`, audit.OccurredAt, networkID[:])
	if err != nil {
		return err
	}
	return s.revokeAPITokensTx(ctx, tx, tokens, store.APITokenRevokeNetworkDeleted, audit.OccurredAt, audit)
}

// AuthenticateAPIToken returns a usable token and its user with the roles that
// the token can use.
func (s *Store) AuthenticateAPIToken(ctx context.Context, tokenHash [32]byte, nowUnix int64) (*store.APIToken, *store.Principal, error) {
	var token *store.APIToken
	var principal *store.Principal
	err := s.withReadTx(ctx, "authenticate api token", func(tx *sql.Tx) (err error) {
		token, principal, err = authenticateAPITokenTx(ctx, tx, tokenHash, nowUnix)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return token, principal, nil
}

func authenticateAPITokenTx(ctx context.Context, tx *sql.Tx, tokenHash [32]byte, nowUnix int64) (*store.APIToken, *store.Principal, error) {
	t, err := scanAPIToken(tx.QueryRowContext(ctx, liveTokens+`token_hash = ?`, nowUnix, tokenHash[:]))
	if err != nil {
		return nil, nil, err
	}
	u, err := getUserTx(ctx, tx, t.UserID)
	if err != nil {
		return nil, nil, err
	}
	p, err := loadPrincipalTx(ctx, tx, u)
	if err != nil {
		return nil, nil, err
	}
	if p.Roles, err = queryBindings(ctx, tx,
		`SELECT `+bindingColumns+` FROM role_bindings
		 WHERE user_id = ? AND binding_id IN (SELECT binding_id FROM api_token_bindings WHERE token_id = ?)
		 ORDER BY created_at, binding_id`, u.UserID[:], t.TokenID[:]); err != nil {
		return nil, nil, err
	}
	// A reset of the second factor revokes tokens. This holds even if that is missed.
	if u.State != store.UserStateActive || (p.TOTPRequired() && !p.TOTPEnabled) {
		return nil, nil, store.ErrNotFound
	}
	p.Token = &store.TokenLimit{TokenID: t.TokenID, Scopes: t.Scopes, NetworkID: t.NetworkID}
	return &t, p, nil
}

// TouchAPIToken records the last use, at most once an hour.
func (s *Store) TouchAPIToken(ctx context.Context, tokenID store.ID, nowUnix int64) error {
	return s.withWriteTx(ctx, "touch api token", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE api_tokens SET last_used_at = ? WHERE token_id = ? AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= ?)`,
			nowUnix, tokenID[:], nowUnix-store.APITokenTouchSeconds)
		return err
	})
}

// PruneAPITokens deletes tokens that ended APITokenRetentionSeconds ago.
func (s *Store) PruneAPITokens(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if limit <= 0 || limit > store.MaxMaintenanceBatchRows {
		limit = store.MaxMaintenanceBatchRows
	}
	var deleted int64
	err := s.withWriteTx(ctx, "prune api tokens", func(tx *sql.Tx) error {
		cutoff := nowUnix - store.APITokenRetentionSeconds
		res, err := tx.ExecContext(ctx,
			`DELETE FROM api_tokens WHERE token_id IN (SELECT token_id FROM api_tokens WHERE expires_at <= ? OR revoked_at <= ? LIMIT ?)`,
			cutoff, cutoff, limit)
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
