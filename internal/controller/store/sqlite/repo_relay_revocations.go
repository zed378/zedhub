package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

// RevokeRelayTokensForNode inserts a manual cutoff row for an existing node and writes
// the relay_token.revoke audit event in one immediate transaction (ADR-136, ADR-166, Hard rule 8).
// The node itself stays active, so a new relay token issued after params.NowUnix is allowed.
func (s *Store) RevokeRelayTokensForNode(ctx context.Context, params store.RevokeRelayTokensParams) (*store.RelayRevocation, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if params.Audit.Action != store.AuditActionRelayTokenRevoke {
		return nil, fmt.Errorf("%w: revocation audit action must be %s", store.ErrInvalidInput, store.AuditActionRelayTokenRevoke)
	}

	var out *store.RelayRevocation
	err := s.withWriteTx(ctx, "revoke relay tokens for node", func(tx *sql.Tx) error {
		var netIDB []byte
		if err := tx.QueryRowContext(
			ctx,
			`SELECT network_id FROM nodes WHERE node_id = ?`,
			params.NodeID[:],
		).Scan(&netIDB); err != nil {
			return err
		}
		networkID, err := bytesToID(netIDB)
		if err != nil {
			return err
		}

		rev, err := s.insertRelayRevocationTx(ctx, tx, networkID, params.NodeID, params.NowUnix, store.RelayRevocationManual)
		if err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := rev.RevocationID
			audit.TargetID = &id
		}
		if err := s.insertAuditEvent(ctx, tx, &networkID, audit); err != nil {
			return err
		}

		out = rev
		return nil
	})
	return out, err
}

// ListRelayRevocations returns cursor-paginated unexpired revocation rows (expires_at > nowUnix),
// matching the expiry predicate used by ReadRelayState (ADR-136, ADR-166).
func (s *Store) ListRelayRevocations(ctx context.Context, nowUnix int64, req store.PageRequest) (*store.Page[store.RelayRevocation], error) {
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

	var items []store.RelayRevocation
	var nextCursor string
	err := s.withReadTx(ctx, "list relay revocations", func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		if hasCursor {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at
				 FROM relay_revocations
				 WHERE expires_at > ? AND ((created_at > ?) OR (created_at = ? AND revocation_id > ?))
				 ORDER BY created_at ASC, revocation_id ASC
				 LIMIT ?`,
				nowUnix, curTime, curTime, curID[:], limit+1,
			)
		} else {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at
				 FROM relay_revocations
				 WHERE expires_at > ?
				 ORDER BY created_at ASC, revocation_id ASC
				 LIMIT ?`,
				nowUnix, limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			r, err := scanRelayRevocation(rows)
			if err != nil {
				return err
			}
			items = append(items, *r)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.CreatedAt, last.RevocationID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.RelayRevocation]{Items: items, NextCursor: nextCursor}, nil
}
