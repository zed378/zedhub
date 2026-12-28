package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (s *Store) CreatePreAuthCredential(ctx context.Context, params store.CreatePreAuthCredentialParams) (*store.PreAuthCredential, error) {
	if params.CredentialID.IsZero() || params.NetworkID.IsZero() || params.VerifierVersion != store.PreAuthVerifierVersionV1 || params.CreatedBy == "" || params.ExpiresAt <= params.CreatedAt {
		return nil, fmt.Errorf("%w: invalid pre-auth credential parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out store.PreAuthCredential
	err := s.withWriteTx(ctx, "create preauth credential", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO preauth_credentials (
				credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
				reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by
			) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL, NULL, ?)`,
			params.CredentialID[:], params.NetworkID[:], params.VerifierVersion,
			params.Salt[:], params.LookupTag[:], params.Verifier[:],
			boolToInt(params.Reusable), params.CreatedAt, params.ExpiresAt, params.CreatedBy,
		); err != nil {
			return err
		}

		tagIDs, err := knownTagsTx(ctx, tx, params.NetworkID, params.TagIDs)
		if err != nil {
			return err
		}
		for _, id := range tagIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO preauth_credential_tags (network_id, credential_id, tag_id) VALUES (?, ?, ?)`,
				params.NetworkID[:], params.CredentialID[:], id[:]); err != nil {
				return err
			}
		}
		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}

		out = store.PreAuthCredential{
			CredentialID:    params.CredentialID,
			NetworkID:       params.NetworkID,
			VerifierVersion: params.VerifierVersion,
			Salt:            params.Salt,
			LookupTag:       params.LookupTag,
			Verifier:        params.Verifier,
			Reusable:        params.Reusable,
			UseCount:        0,
			CreatedAt:       params.CreatedAt,
			ExpiresAt:       params.ExpiresAt,
			CreatedBy:       params.CreatedBy,
			TagIDs:          tagIDs,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) RevokePreAuthCredential(ctx context.Context, params store.RevokePreAuthCredentialParams) (*store.PreAuthCredential, error) {
	if params.NetworkID.IsZero() || params.CredentialID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and credential_id are required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.PreAuthCredential
	err := s.withWriteTx(ctx, "revoke preauth credential", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE preauth_credentials SET revoked_at = ? WHERE network_id = ? AND credential_id = ? AND revoked_at IS NULL`,
			params.RevokedAt, params.NetworkID[:], params.CredentialID[:],
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		// A key that was revoked before stays as it is, without a second event.
		// The read below reports an unknown key.
		if n != 0 {
			netID := params.NetworkID
			if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
				return err
			}
		}

		cred, err := scanPreAuthCredential(tx.QueryRowContext(
			ctx,
			`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
			        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
			 FROM preauth_credentials WHERE network_id = ? AND credential_id = ?`,
			params.NetworkID[:], params.CredentialID[:],
		))
		if err != nil {
			return err
		}
		out = cred
		return nil
	})
	return out, err
}

func (s *Store) GetPreAuthCredential(ctx context.Context, networkID, credentialID store.ID) (*store.PreAuthCredential, error) {
	if networkID.IsZero() || credentialID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and credential_id are required", store.ErrInvalidInput)
	}
	var out *store.PreAuthCredential
	err := s.withReadTx(ctx, "get preauth credential", func(tx *sql.Tx) error {
		c, err := scanPreAuthCredential(tx.QueryRowContext(
			ctx,
			`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
			        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
			 FROM preauth_credentials WHERE network_id = ? AND credential_id = ?`,
			networkID[:], credentialID[:],
		))
		if err != nil {
			return err
		}
		out = c
		return nil
	})
	return out, err
}

func (s *Store) ListPreAuthCredentials(ctx context.Context, networkID store.ID, req store.PageRequest) (*store.Page[store.PreAuthCredential], error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	limit := req.NormalizeLimit()
	var hasCursor bool
	var curTime int64
	var curID store.ID
	if req.Cursor != "" {
		var err error
		curTime, curID, err = decodeTimeIDCursor(req.Cursor)
		if err != nil {
			return nil, err
		}
		hasCursor = true
	}

	var items []store.PreAuthCredential
	var nextCursor string
	err := s.withReadTx(ctx, "list preauth credentials", func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		if hasCursor {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
				        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
				 FROM preauth_credentials
				 WHERE network_id = ? AND ((created_at > ?) OR (created_at = ? AND credential_id > ?))
				 ORDER BY created_at ASC, credential_id ASC
				 LIMIT ?`,
				networkID[:], curTime, curTime, curID[:], limit+1,
			)
		} else {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT credential_id, network_id, verifier_version, salt, lookup_tag, verifier,
				        reusable, use_count, created_at, expires_at, consumed_at, revoked_at, created_by, `+keyTagIDs+`
				 FROM preauth_credentials
				 WHERE network_id = ?
				 ORDER BY created_at ASC, credential_id ASC
				 LIMIT ?`,
				networkID[:], limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			c, err := scanPreAuthCredential(rows)
			if err != nil {
				return err
			}
			items = append(items, *c)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.CreatedAt, last.CredentialID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.PreAuthCredential]{Items: items, NextCursor: nextCursor}, nil
}

func scanPreAuthCredential(r rowScanner) (*store.PreAuthCredential, error) {
	var cidB, nidB, saltB, tagB, verB []byte
	var reusableInt int
	var consumedAt, revokedAt sql.NullInt64
	var tags sql.NullString
	var c store.PreAuthCredential
	if err := r.Scan(
		&cidB, &nidB, &c.VerifierVersion, &saltB, &tagB, &verB,
		&reusableInt, &c.UseCount, &c.CreatedAt, &c.ExpiresAt, &consumedAt, &revokedAt, &c.CreatedBy, &tags,
	); err != nil {
		return nil, err
	}
	var err error
	if c.CredentialID, err = bytesToID(cidB); err != nil {
		return nil, err
	}
	if c.NetworkID, err = bytesToID(nidB); err != nil {
		return nil, err
	}
	if c.Salt, err = bytesTo32(saltB); err != nil {
		return nil, err
	}
	if c.LookupTag, err = bytesTo32(tagB); err != nil {
		return nil, err
	}
	if c.Verifier, err = bytesTo32(verB); err != nil {
		return nil, err
	}
	if c.TagIDs, err = parseTagIDs(tags.String); err != nil {
		return nil, err
	}
	c.Reusable = reusableInt == 1
	if consumedAt.Valid {
		v := consumedAt.Int64
		c.ConsumedAt = &v
	}
	if revokedAt.Valid {
		v := revokedAt.Int64
		c.RevokedAt = &v
	}
	return &c, nil
}
