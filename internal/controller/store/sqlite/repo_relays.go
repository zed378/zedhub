package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (s *Store) AddRelay(ctx context.Context, params store.CreateRelayParams) (*store.Relay, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.Relay
	err := s.withWriteTx(ctx, "add relay", func(tx *sql.Tx) error {
		if err := ensureEnabledRelayCapacityTx(ctx, tx); err != nil {
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO relays (
				relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
				ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
			params.RelayID[:], params.Name, params.Hostname, params.TLSServerName,
			int64(params.TCPPort), int64(params.UDPRelayPort), int64(params.UDPSTUNPort),
			optionalIPv4Bytes(params.IPv4Addr), optionalIPv6Bytes(params.IPv6Addr), params.IdentityPubKey[:],
			params.NowUnix, params.NowUnix,
		); err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := params.RelayID
			audit.TargetID = &id
		}
		if err := s.commitRelayMapMutationTx(ctx, tx, params.NowUnix, audit); err != nil {
			return err
		}

		r, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

func (s *Store) GetRelay(ctx context.Context, relayID store.ID) (*store.Relay, error) {
	if relayID.IsZero() {
		return nil, fmt.Errorf("%w: relay_id is required", store.ErrInvalidInput)
	}
	var out *store.Relay
	err := s.withReadTx(ctx, "get relay", func(tx *sql.Tx) error {
		r, err := getRelayTx(ctx, tx, relayID)
		if err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

// GetRelayByName looks up a relay by its unique name, removed relays included.
func (s *Store) GetRelayByName(ctx context.Context, name string) (*store.Relay, error) {
	if err := store.ValidateRelayName(name); err != nil {
		return nil, err
	}
	var out *store.Relay
	err := s.withReadTx(ctx, "get relay by name", func(tx *sql.Tx) error {
		r, err := scanRelay(tx.QueryRowContext(
			ctx,
			`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
			        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
			 FROM relays WHERE name = ?`,
			name,
		))
		if err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

// GetActiveRelay looks up an enabled, non-removed relay with its Ed25519 identity key (ADR-166).
// Unknown, disabled, and removed relays all return store.ErrNotFound so callers can respond uniformly.
func (s *Store) GetActiveRelay(ctx context.Context, relayID store.ID) (*store.Relay, error) {
	if relayID.IsZero() {
		return nil, fmt.Errorf("%w: relay_id is required", store.ErrInvalidInput)
	}
	var out *store.Relay
	err := s.withReadTx(ctx, "get active relay", func(tx *sql.Tx) error {
		r, err := scanRelay(tx.QueryRowContext(
			ctx,
			`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
			        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
			 FROM relays
			 WHERE relay_id = ? AND enabled = 1 AND removed_at IS NULL`,
			relayID[:],
		))
		if err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

func (s *Store) ListRelays(ctx context.Context, req store.ListRelaysRequest) (*store.Page[store.Relay], error) {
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

	var items []store.Relay
	var nextCursor string
	err := s.withReadTx(ctx, "list relays", func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		switch {
		case req.IncludeRemoved && hasCursor:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
				        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
				 FROM relays
				 WHERE (created_at > ?) OR (created_at = ? AND relay_id > ?)
				 ORDER BY created_at ASC, relay_id ASC
				 LIMIT ?`,
				curTime, curTime, curID[:], limit+1,
			)
		case req.IncludeRemoved:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
				        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
				 FROM relays
				 ORDER BY created_at ASC, relay_id ASC
				 LIMIT ?`,
				limit+1,
			)
		case hasCursor:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
				        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
				 FROM relays
				 WHERE removed_at IS NULL AND ((created_at > ?) OR (created_at = ? AND relay_id > ?))
				 ORDER BY created_at ASC, relay_id ASC
				 LIMIT ?`,
				curTime, curTime, curID[:], limit+1,
			)
		default:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
				        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
				 FROM relays
				 WHERE removed_at IS NULL
				 ORDER BY created_at ASC, relay_id ASC
				 LIMIT ?`,
				limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			r, err := scanRelay(rows)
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
			nextCursor = encodeTimeIDCursor(last.CreatedAt, last.RelayID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.Relay]{Items: items, NextCursor: nextCursor}, nil
}

// ListEnabledRelays reads the enabled relay list (sorted by relay_id) together with
// the monotonic relay-map revision from one consistent WAL snapshot (P2-04 section 9.3).
func (s *Store) ListEnabledRelays(ctx context.Context) (*store.RelayMapView, error) {
	var out *store.RelayMapView
	err := s.withReadTx(ctx, "list enabled relays", func(tx *sql.Tx) error {
		view, err := listEnabledRelaysTx(ctx, tx)
		if err != nil {
			return err
		}
		out = view
		return nil
	})
	return out, err
}

// listEnabledRelaysTx reads the enabled relay list and revision inside the caller's
// transaction so netmap snapshots observe policy and relay state atomically (ADR-051, ADR-167).
func listEnabledRelaysTx(ctx context.Context, tx *sql.Tx) (*store.RelayMapView, error) {
	var rev int64
	if err := tx.QueryRowContext(
		ctx,
		`SELECT revision FROM relay_map_state WHERE singleton_key = 1`,
	).Scan(&rev); err != nil {
		return nil, err
	}
	if rev < 0 {
		return nil, store.ErrStorage
	}

	rows, err := tx.QueryContext(
		ctx,
		`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
		        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
		 FROM relays
		 WHERE enabled = 1 AND removed_at IS NULL
		 ORDER BY relay_id ASC
		 LIMIT ?`,
		store.MaxEnabledRelays+1,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var items []store.Relay
	for rows.Next() {
		r, err := scanRelay(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) > store.MaxEnabledRelays {
		return nil, store.ErrStorage
	}

	return &store.RelayMapView{
		Revision: uint64(rev),
		Relays:   items,
	}, nil
}

func (s *Store) UpdateRelay(ctx context.Context, params store.UpdateRelayParams) (*store.Relay, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.Relay
	err := s.withWriteTx(ctx, "update relay", func(tx *sql.Tx) error {
		existing, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		if existing.RemovedAt != nil {
			return store.ErrInvalidTransition
		}
		if !existing.SameSettings(params.Expected) {
			return store.ErrConflict
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relays
			 SET name = ?, hostname = ?, tls_server_name = ?, tcp_port = ?, udp_relay_port = ?, udp_stun_port = ?,
			     ipv4_addr = ?, ipv6_addr = ?, identity_pubkey = ?, updated_at = ?
			 WHERE relay_id = ?`,
			params.Name, params.Hostname, params.TLSServerName,
			int64(params.TCPPort), int64(params.UDPRelayPort), int64(params.UDPSTUNPort),
			optionalIPv4Bytes(params.IPv4Addr), optionalIPv6Bytes(params.IPv6Addr), params.IdentityPubKey[:],
			params.NowUnix, params.RelayID[:],
		); err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := params.RelayID
			audit.TargetID = &id
		}
		if err := s.commitRelayMapMutationTx(ctx, tx, params.NowUnix, audit); err != nil {
			return err
		}

		updated, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (s *Store) EnableRelay(ctx context.Context, params store.RelayStateParams) (*store.Relay, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.Relay
	err := s.withWriteTx(ctx, "enable relay", func(tx *sql.Tx) error {
		existing, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		if existing.RemovedAt != nil || existing.Enabled {
			return store.ErrInvalidTransition
		}
		if err := ensureEnabledRelayCapacityTx(ctx, tx); err != nil {
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relays SET enabled = 1, updated_at = ? WHERE relay_id = ?`,
			params.NowUnix, params.RelayID[:],
		); err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := params.RelayID
			audit.TargetID = &id
		}
		if err := s.commitRelayMapMutationTx(ctx, tx, params.NowUnix, audit); err != nil {
			return err
		}

		updated, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (s *Store) DisableRelay(ctx context.Context, params store.RelayStateParams) (*store.Relay, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.Relay
	err := s.withWriteTx(ctx, "disable relay", func(tx *sql.Tx) error {
		existing, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		if existing.RemovedAt != nil || !existing.Enabled {
			return store.ErrInvalidTransition
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relays SET enabled = 0, updated_at = ? WHERE relay_id = ?`,
			params.NowUnix, params.RelayID[:],
		); err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := params.RelayID
			audit.TargetID = &id
		}
		if err := s.commitRelayMapMutationTx(ctx, tx, params.NowUnix, audit); err != nil {
			return err
		}

		updated, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

func (s *Store) RemoveRelay(ctx context.Context, params store.RelayStateParams) (*store.Relay, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.Relay
	err := s.withWriteTx(ctx, "remove relay", func(tx *sql.Tx) error {
		existing, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		if existing.RemovedAt != nil {
			return store.ErrInvalidTransition
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relays SET enabled = 0, updated_at = ?, removed_at = ? WHERE relay_id = ?`,
			params.NowUnix, params.NowUnix, params.RelayID[:],
		); err != nil {
			return err
		}

		audit := params.Audit
		if audit.TargetID == nil {
			id := params.RelayID
			audit.TargetID = &id
		}
		if err := s.commitRelayMapMutationTx(ctx, tx, params.NowUnix, audit); err != nil {
			return err
		}

		updated, err := getRelayTx(ctx, tx, params.RelayID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

// InsertPendingRelaySigningKey stores public signing-key metadata only (P2-04 section 14.1, 14.2).
// If an earlier unretired key is active, its verify_until is bounded to activate_at + 10 min.
func (s *Store) InsertPendingRelaySigningKey(ctx context.Context, params store.CreateRelaySigningKeyParams) (*store.RelaySigningKey, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if params.ActivateAt > math.MaxInt64-store.RelayKeyVerifyOverlapSeconds {
		return nil, fmt.Errorf("%w: signing key overlap exceeds timestamp range", store.ErrInvalidInput)
	}

	var out *store.RelaySigningKey
	err := s.withWriteTx(ctx, "insert pending relay signing key", func(tx *sql.Tx) error {
		var unretired int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM relay_signing_keys WHERE retired_at IS NULL`,
		).Scan(&unretired); err != nil {
			return err
		}
		if unretired >= store.MaxRelaySigningKeys {
			return store.ErrConflict
		}

		overlapUntil := params.ActivateAt + store.RelayKeyVerifyOverlapSeconds
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_signing_keys
			 SET verify_until = ?
			 WHERE retired_at IS NULL AND verify_until IS NULL AND activate_at <= ?`,
			overlapUntil, params.ActivateAt,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO relay_signing_keys (key_id, public_key, created_at, activate_at, verify_until, retired_at)
			 VALUES (?, ?, ?, ?, NULL, NULL)`,
			params.KeyID[:], params.PublicKey[:], params.CreatedAt, params.ActivateAt,
		); err != nil {
			return err
		}

		if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, params.Audit); err != nil {
			return err
		}

		k, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		out = k
		return nil
	})
	return out, err
}

func (s *Store) ListRelaySigningKeys(ctx context.Context, req store.PageRequest) (*store.Page[store.RelaySigningKey], error) {
	limit := req.NormalizeLimit()
	var hasCursor bool
	var curTime int64
	var curKeyID [store.RelayKeyIDLength]byte
	if req.Cursor != "" {
		var err error
		curTime, curKeyID, err = decodeTimeKeyIDCursor(req.Cursor)
		if err != nil {
			return nil, err
		}
		hasCursor = true
	}

	var items []store.RelaySigningKey
	var nextCursor string
	err := s.withReadTx(ctx, "list relay signing keys", func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		if hasCursor {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at
				 FROM relay_signing_keys
				 WHERE (created_at > ?) OR (created_at = ? AND key_id > ?)
				 ORDER BY created_at ASC, key_id ASC
				 LIMIT ?`,
				curTime, curTime, curKeyID[:], limit+1,
			)
		} else {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at
				 FROM relay_signing_keys
				 ORDER BY created_at ASC, key_id ASC
				 LIMIT ?`,
				limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			k, err := scanRelaySigningKey(rows)
			if err != nil {
				return err
			}
			items = append(items, *k)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeKeyIDCursor(last.CreatedAt, last.KeyID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.RelaySigningKey]{Items: items, NextCursor: nextCursor}, nil
}

// RetireRelaySigningKey marks a signing key retired with zero overlap immediately (P2-04 section 14.2).
func (s *Store) RetireRelaySigningKey(ctx context.Context, params store.RetireRelaySigningKeyParams) (*store.RelaySigningKey, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.RelaySigningKey
	err := s.withWriteTx(ctx, "retire relay signing key", func(tx *sql.Tx) error {
		existing, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		if existing.CompromisedAt != nil || (existing.RetiredAt != nil && !params.Compromised) {
			return store.ErrInvalidTransition
		}
		var compromisedAt any
		if params.Compromised {
			// Refuse rather than drop an entry that relays still need.
			var listed int
			if err := tx.QueryRowContext(
				ctx,
				`SELECT COUNT(*) FROM relay_signing_keys WHERE compromised_at > ?`,
				params.NowUnix-store.RelayCompromisedKeyRetentionSeconds,
			).Scan(&listed); err != nil {
				return err
			}
			if listed >= store.MaxRelayCompromisedKeys {
				return store.ErrConflict
			}
			compromisedAt = params.NowUnix
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_signing_keys
			 SET retired_at = COALESCE(retired_at, ?),
			     compromised_at = ?,
			     verify_until = CASE WHEN verify_until IS NULL OR verify_until > ? THEN ? ELSE verify_until END
			 WHERE key_id = ?`,
			params.NowUnix, compromisedAt, params.NowUnix, params.NowUnix, params.KeyID[:],
		); err != nil {
			return err
		}

		if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, params.Audit); err != nil {
			return err
		}

		updated, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		out = updated
		return nil
	})
	return out, err
}

// GenerateRelaySigningKey atomically inserts an immediately active signing key
// only when no active or pending key exists and fewer than MaxRelaySigningKeys
// verification keys are advertised (P2-04 section 14.2, 17.1).
func (s *Store) GenerateRelaySigningKey(ctx context.Context, params store.CreateRelaySigningKeyParams) (*store.RelaySigningKey, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	if params.ActivateAt != params.CreatedAt {
		return nil, fmt.Errorf("%w: generated signing key must activate immediately", store.ErrInvalidInput)
	}

	var out *store.RelaySigningKey
	err := s.withWriteTx(ctx, "generate relay signing key", func(tx *sql.Tx) error {
		unretired, err := listUnretiredRelaySigningKeysTx(ctx, tx)
		if err != nil {
			return err
		}
		if selectSigningKey(unretired, params.CreatedAt).hasActive ||
			hasPendingSigningKey(unretired, params.CreatedAt) ||
			countAdvertisedSigningKeys(unretired, params.CreatedAt, [store.RelayKeyIDLength]byte{}, false) >= store.MaxRelaySigningKeys {
			return store.ErrConflict
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO relay_signing_keys (key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at)
			 VALUES (?, ?, ?, ?, NULL, NULL, NULL)`,
			params.KeyID[:], params.PublicKey[:], params.CreatedAt, params.ActivateAt,
		); err != nil {
			return err
		}
		if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, params.Audit); err != nil {
			return err
		}
		k, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		out = k
		return nil
	})
	return out, err
}

// RotateRelaySigningKey atomically inserts a pending replacement key and bounds
// the current active key's verify_until to activate_at + 10 min (P2-04 section 14.2).
// Refuses when no active key exists, when a pending key already exists, or when
// adding the key would exceed MaxRelaySigningKeys advertised verification keys.
func (s *Store) RotateRelaySigningKey(ctx context.Context, params store.RotateRelaySigningKeyParams) (*store.RelaySigningKeyRotation, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.RelaySigningKeyRotation
	err := s.withWriteTx(ctx, "rotate relay signing key", func(tx *sql.Tx) error {
		unretired, err := listUnretiredRelaySigningKeysTx(ctx, tx)
		if err != nil {
			return err
		}
		if hasPendingSigningKey(unretired, params.CreatedAt) {
			return store.ErrConflict
		}
		sel := selectSigningKey(unretired, params.CreatedAt)
		if !sel.hasActive {
			return store.ErrConflict
		}
		if params.ExpectedPreviousKeyID != ([store.RelayKeyIDLength]byte{}) && sel.keyID != params.ExpectedPreviousKeyID {
			return store.ErrConflict
		}
		if countAdvertisedSigningKeys(unretired, params.CreatedAt, [store.RelayKeyIDLength]byte{}, false) >= store.MaxRelaySigningKeys {
			return store.ErrConflict
		}

		// Preserve any earlier verify_until already scheduled on the active key.
		overlapUntil := params.ActivateAt + store.RelayKeyVerifyOverlapSeconds
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_signing_keys
			 SET verify_until = ?
			 WHERE key_id = ? AND retired_at IS NULL AND verify_until IS NULL`,
			overlapUntil, sel.keyID[:],
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO relay_signing_keys (key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at)
			 VALUES (?, ?, ?, ?, NULL, NULL, NULL)`,
			params.KeyID[:], params.PublicKey[:], params.CreatedAt, params.ActivateAt,
		); err != nil {
			return err
		}
		if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, params.Audit); err != nil {
			return err
		}
		prevKey, err := getRelaySigningKeyTx(ctx, tx, sel.keyID)
		if err != nil {
			return err
		}
		newKey, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		out = &store.RelaySigningKeyRotation{New: newKey, Previous: prevKey}
		return nil
	})
	return out, err
}

// RetireAndReplaceRelaySigningKey retires a signing key immediately inside one
// BEGIN IMMEDIATE transaction, enforcing sole-active protection unless ForceNoSigning
// is set, or atomically replacing an active compromised key with zero overlap
// (P2-04 section 14.2, 17.1).
func (s *Store) RetireAndReplaceRelaySigningKey(ctx context.Context, params store.RetireAndReplaceRelaySigningKeyParams) (*store.RelaySigningKeyRetireResult, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}

	var out *store.RelaySigningKeyRetireResult
	err := s.withWriteTx(ctx, "retire and replace relay signing key", func(tx *sql.Tx) error {
		existing, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		if existing.CompromisedAt != nil || (existing.RetiredAt != nil && !params.Compromised) {
			return store.ErrInvalidTransition
		}

		unretired, err := listUnretiredRelaySigningKeysTx(ctx, tx)
		if err != nil {
			return err
		}
		selBefore := selectSigningKey(unretired, params.NowUnix)
		isActive := selBefore.hasActive && selBefore.keyID == existing.KeyID

		var compromisedAt any
		var replKey *store.RelaySigningKey
		if params.Compromised {
			// Refuse rather than drop an entry that relays still need.
			var listed int
			if err := tx.QueryRowContext(
				ctx,
				`SELECT COUNT(*) FROM relay_signing_keys WHERE compromised_at > ?`,
				params.NowUnix-store.RelayCompromisedKeyRetentionSeconds,
			).Scan(&listed); err != nil {
				return err
			}
			if listed >= store.MaxRelayCompromisedKeys {
				return store.ErrConflict
			}
			if isActive {
				if params.Replacement == nil {
					return store.ErrConflict
				}
				// Replacing the active key drops it with zero overlap, so exclude it from the cap check.
				if countAdvertisedSigningKeys(unretired, params.NowUnix, existing.KeyID, true) >= store.MaxRelaySigningKeys {
					return store.ErrConflict
				}
				if _, err := tx.ExecContext(
					ctx,
					`INSERT INTO relay_signing_keys (key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at)
					 VALUES (?, ?, ?, ?, ?, NULL, NULL)`,
					params.Replacement.KeyID[:], params.Replacement.PublicKey[:], params.Replacement.CreatedAt, params.Replacement.ActivateAt,
					replacementVerifyUntil(unretired, params.NowUnix),
				); err != nil {
					return err
				}
			} else if params.Replacement != nil {
				// Avoid committing stale replacement audit metadata if key state changed concurrently.
				return store.ErrConflict
			}
			compromisedAt = params.NowUnix
		} else {
			if isActive && !params.ForceNoSigning {
				return store.ErrConflict
			}
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_signing_keys
			 SET retired_at = COALESCE(retired_at, ?),
			     compromised_at = ?,
			     verify_until = CASE WHEN verify_until IS NULL OR verify_until > ? THEN ? ELSE verify_until END
			 WHERE key_id = ?`,
			params.NowUnix, compromisedAt, params.NowUnix, params.NowUnix, params.KeyID[:],
		); err != nil {
			return err
		}
		if existing.RetiredAt == nil && existing.ActivateAt > params.NowUnix {
			// Rotation bounded the predecessor by this pending key's activation.
			// Without the successor that bound would leave no signing key at all.
			if _, err := tx.ExecContext(
				ctx,
				`UPDATE relay_signing_keys
				 SET verify_until = NULL
				 WHERE key_id <> ? AND retired_at IS NULL AND activate_at <= ? AND verify_until = ?`,
				params.KeyID[:], params.NowUnix, existing.ActivateAt+store.RelayKeyVerifyOverlapSeconds,
			); err != nil {
				return err
			}
		}

		if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
			return err
		}
		if err := s.insertAuditEvent(ctx, tx, nil, params.Audit); err != nil {
			return err
		}

		updated, err := getRelaySigningKeyTx(ctx, tx, params.KeyID)
		if err != nil {
			return err
		}
		if params.Replacement != nil {
			replKey, err = getRelaySigningKeyTx(ctx, tx, params.Replacement.KeyID)
			if err != nil {
				return err
			}
		}
		out = &store.RelaySigningKeyRetireResult{Retired: updated, Replacement: replKey}
		return nil
	})
	return out, err
}

type signingKeyChoice struct {
	hasActive bool
	keyID     [store.RelayKeyIDLength]byte
}

// selectSigningKey mirrors internal/controller/relaykey.Select without creating
// a store -> relaykey import cycle (P2-04 section 14.2).
func selectSigningKey(keys []store.RelaySigningKey, nowUnix int64) signingKeyChoice {
	var best signingKeyChoice
	var bestActivate int64
	for _, k := range keys {
		if k.KeyID == ([store.RelayKeyIDLength]byte{}) {
			continue
		}
		if k.RetiredAt != nil || k.CompromisedAt != nil || (k.VerifyUntil != nil && nowUnix >= *k.VerifyUntil) {
			continue
		}
		if k.ActivateAt > nowUnix {
			continue
		}
		if !best.hasActive || k.ActivateAt > bestActivate ||
			(k.ActivateAt == bestActivate && bytes.Compare(k.KeyID[:], best.keyID[:]) > 0) {
			best.hasActive = true
			best.keyID = k.KeyID
			bestActivate = k.ActivateAt
		}
	}
	return best
}

func hasPendingSigningKey(keys []store.RelaySigningKey, nowUnix int64) bool {
	for _, k := range keys {
		if k.RetiredAt == nil && k.CompromisedAt == nil && k.ActivateAt > nowUnix && (k.VerifyUntil == nil || *k.VerifyUntil > nowUnix) {
			return true
		}
	}
	return false
}

func countAdvertisedSigningKeys(keys []store.RelaySigningKey, nowUnix int64, exclude [store.RelayKeyIDLength]byte, useExclude bool) int {
	n := 0
	for _, k := range keys {
		if useExclude && k.KeyID == exclude {
			continue
		}
		if k.RetiredAt == nil && (k.VerifyUntil == nil || *k.VerifyUntil > nowUnix) {
			n++
		}
	}
	return n
}

// replacementVerifyUntil bounds a compromise replacement by the overlap of an
// already pending successor, as rotation does for the key it replaces. It
// returns nil (SQL NULL) when no key is pending.
func replacementVerifyUntil(keys []store.RelaySigningKey, nowUnix int64) any {
	for _, k := range keys {
		if k.RetiredAt == nil && k.CompromisedAt == nil && k.ActivateAt > nowUnix {
			return k.ActivateAt + store.RelayKeyVerifyOverlapSeconds
		}
	}
	return nil
}

const maxUnretiredRelaySigningKeys = 4096

func listUnretiredRelaySigningKeysTx(ctx context.Context, tx *sql.Tx) ([]store.RelaySigningKey, error) {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at
		 FROM relay_signing_keys
		 WHERE retired_at IS NULL
		 ORDER BY created_at ASC, key_id ASC
		 LIMIT ?`,
		maxUnretiredRelaySigningKeys+1,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []store.RelaySigningKey
	for rows.Next() {
		k, err := scanRelaySigningKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > maxUnretiredRelaySigningKeys {
		return nil, store.ErrStorage
	}
	return out, nil
}

// ReadRelayState reads verification keys, unexpired revocation entries, the optional
// installation-wide cutoff, and the monotonic feed revision from one WAL snapshot (ADR-166, section 13.8).
func (s *Store) ReadRelayState(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error) {
	var out *store.RelayFeedState
	err := s.withReadTx(ctx, "read relay state", func(tx *sql.Tx) error {
		var feedRev int64
		var cutoff sql.NullInt64
		if err := tx.QueryRowContext(
			ctx,
			`SELECT feed_revision, revoked_before_unix_s FROM relay_map_state WHERE singleton_key = 1`,
		).Scan(&feedRev, &cutoff); err != nil {
			return err
		}
		if feedRev < 0 {
			return store.ErrStorage
		}

		keyRows, err := tx.QueryContext(
			ctx,
			`SELECT key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at
			 FROM relay_signing_keys
			 WHERE retired_at IS NULL AND (verify_until IS NULL OR verify_until > ?)
			 ORDER BY activate_at ASC, key_id ASC
			 LIMIT ?`,
			nowUnix, store.MaxRelaySigningKeys+1,
		)
		if err != nil {
			return err
		}
		defer func() { _ = keyRows.Close() }()

		var keys []store.RelaySigningKey
		for keyRows.Next() {
			k, err := scanRelaySigningKey(keyRows)
			if err != nil {
				return err
			}
			keys = append(keys, *k)
		}
		if err := keyRows.Err(); err != nil {
			return err
		}
		if len(keys) > store.MaxRelaySigningKeys {
			return store.ErrStorage
		}

		compromised, err := readCompromisedRelayKeysTx(ctx, tx, nowUnix)
		if err != nil {
			return err
		}

		revRows, err := tx.QueryContext(
			ctx,
			`SELECT revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at
			 FROM relay_revocations
			 WHERE expires_at > ?
			 ORDER BY revoked_before_unix_s ASC, revocation_id ASC
			 LIMIT ?`,
			nowUnix, store.MaxRelayRevocations+1,
		)
		if err != nil {
			return err
		}
		defer func() { _ = revRows.Close() }()

		var revocations []store.RelayRevocation
		for revRows.Next() {
			r, err := scanRelayRevocation(revRows)
			if err != nil {
				return err
			}
			revocations = append(revocations, *r)
		}
		if err := revRows.Err(); err != nil {
			return err
		}
		if len(revocations) > store.MaxRelayRevocations {
			return store.ErrStorage
		}

		state := &store.RelayFeedState{
			Revision:           uint64(feedRev),
			SigningKeys:        keys,
			Revocations:        revocations,
			CompromisedKeyIDs:  compromised,
			ControllerTimeUnix: nowUnix,
		}
		if cutoff.Valid {
			v := cutoff.Int64
			state.RevokedBeforeUnixS = &v
		}
		out = state
		return nil
	})
	return out, err
}

// PruneExpiredRelayRevocations removes rows strictly past expires_at + MaxRelayTokenClockSkewSeconds
// in short transactions of at most store.MaxMaintenanceBatchRows (1000) rows each (ADR-141, P2-04 section 13.7, 16).
func (s *Store) PruneExpiredRelayRevocations(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if nowUnix < math.MinInt64+store.MaxRelayTokenClockSkewSeconds {
		return 0, fmt.Errorf("%w: invalid prune timestamp", store.ErrInvalidInput)
	}
	if limit <= 0 {
		limit = store.MaxMaintenanceBatchRows
	}
	cutoff := nowUnix - store.MaxRelayTokenClockSkewSeconds
	return pruneInBatches(ctx, limit, func(batchLimit int) (int64, error) {
		return s.pruneRelayRevocationsBatch(ctx, cutoff, batchLimit)
	})
}

func (s *Store) pruneRelayRevocationsBatch(ctx context.Context, cutoffUnix int64, limit int) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, "prune relay revocations", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM relay_revocations
			 WHERE revocation_id IN (
			   SELECT revocation_id FROM relay_revocations
			   WHERE expires_at < ?
			   ORDER BY expires_at ASC, revocation_id ASC
			   LIMIT ?
			 )`,
			cutoffUnix, limit,
		)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

// LookupRelayTokenEligibility checks whether sourceNodeID may obtain a relay token for destNodeID
// at nowUnix (P2-04 section 15.1): both nodes active, same network, active keys unexpired past the
// 5-minute ADR-045 margin, and a grant in either direction. Ineligible, cross-network, and missing
// pairs all return store.ErrNotFound so callers can respond uniformly (AB-12).
func (s *Store) LookupRelayTokenEligibility(ctx context.Context, networkID, sourceNodeID, destNodeID store.ID, nowUnix int64) (*store.RelayTokenEligibility, error) {
	if networkID.IsZero() || sourceNodeID.IsZero() || destNodeID.IsZero() {
		return nil, fmt.Errorf("%w: network_id, source_node_id, and dest_node_id are required", store.ErrInvalidInput)
	}
	if sourceNodeID == destNodeID {
		return nil, store.ErrNotFound
	}
	if nowUnix > math.MaxInt64-store.RelayKeyExpiryMarginSeconds {
		return nil, store.ErrNotFound
	}
	minExpiry := nowUnix + store.RelayKeyExpiryMarginSeconds

	var out *store.RelayTokenEligibility
	err := s.withReadTx(ctx, "lookup relay token eligibility", func(tx *sql.Tx) error {
		var srcIDB, srcPubB, dstIDB, dstPubB []byte
		var el store.RelayTokenEligibility
		if err := tx.QueryRowContext(
			ctx,
			`SELECT sn.node_id, sk.node_pubkey, sk.expires_at,
			        dn.node_id, dk.node_pubkey, dk.expires_at
			 FROM nodes sn
			 JOIN node_public_keys sk
			   ON sk.network_id = sn.network_id AND sk.node_id = sn.node_id AND sk.superseded_at IS NULL
			 JOIN nodes dn
			   ON dn.network_id = sn.network_id AND dn.node_id = ?
			 JOIN node_public_keys dk
			   ON dk.network_id = dn.network_id AND dk.node_id = dn.node_id AND dk.superseded_at IS NULL
			 WHERE sn.network_id = ?
			   AND sn.node_id = ?
			   AND sn.node_id <> dn.node_id
			   AND sn.state = 'active'
			   AND dn.state = 'active'
			   AND sk.expires_at > ?
			   AND dk.expires_at > ?
			   AND EXISTS (
			     SELECT 1 FROM echo_grants g
			     WHERE g.network_id = sn.network_id
			       AND (
			         (g.source_node_id = sn.node_id AND g.dest_node_id = dn.node_id)
			         OR (g.source_node_id = dn.node_id AND g.dest_node_id = sn.node_id)
			       )
			   )`,
			destNodeID[:], networkID[:], sourceNodeID[:], minExpiry, minExpiry,
		).Scan(&srcIDB, &srcPubB, &el.SourceKeyExpires, &dstIDB, &dstPubB, &el.DestKeyExpires); err != nil {
			return err
		}
		var err error
		if el.SourceNodeID, err = bytesToID(srcIDB); err != nil {
			return err
		}
		if el.SourceNodePubKey, err = bytesTo32(srcPubB); err != nil {
			return err
		}
		if el.DestNodeID, err = bytesToID(dstIDB); err != nil {
			return err
		}
		if el.DestNodePubKey, err = bytesTo32(dstPubB); err != nil {
			return err
		}
		el.NetworkID = networkID
		out = &el
		return nil
	})
	return out, err
}

func (s *Store) commitRelayMapMutationTx(ctx context.Context, tx *sql.Tx, nowUnix int64, audit store.AuditInput) error {
	if err := s.incrementRelayMapRevisionTx(ctx, tx); err != nil {
		return err
	}

	netRows, err := tx.QueryContext(
		ctx,
		`SELECT network_id FROM networks ORDER BY network_id ASC LIMIT ?`,
		store.MaxRelayMapNetworks+1,
	)
	if err != nil {
		return err
	}
	var netIDs []store.ID
	for netRows.Next() {
		var raw []byte
		if err := netRows.Scan(&raw); err != nil {
			_ = netRows.Close()
			return err
		}
		id, err := bytesToID(raw)
		if err != nil {
			_ = netRows.Close()
			return err
		}
		netIDs = append(netIDs, id)
	}
	if err := netRows.Err(); err != nil {
		_ = netRows.Close()
		return err
	}
	if err := netRows.Close(); err != nil {
		return err
	}
	if len(netIDs) > store.MaxRelayMapNetworks {
		return store.ErrConflict
	}

	// Hard rule 8 & P2-04 section 16: global audit row plus one policy_revision bump and outbox row per network.
	for _, netID := range netIDs {
		newRev, err := s.incrementPolicyRevision(ctx, tx, netID, nowUnix)
		if err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, netID, newRev, nil, store.RelayMapUpdatedChangeKind, nowUnix); err != nil {
			return err
		}
	}
	return s.insertAuditEvent(ctx, tx, nil, audit)
}

func (s *Store) incrementRelayMapRevisionTx(ctx context.Context, tx *sql.Tx) error {
	if err := s.checkFault("revision_bump"); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRowContext(
		ctx,
		`SELECT revision FROM relay_map_state WHERE singleton_key = 1`,
	).Scan(&current); err != nil {
		return err
	}
	if current < 0 || uint64(current) >= store.MaxSignedRevision {
		return store.ErrRevisionExhausted
	}
	res, err := tx.ExecContext(
		ctx,
		`UPDATE relay_map_state SET revision = revision + 1 WHERE singleton_key = 1 AND revision = ?`,
		current,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) incrementRelayFeedRevisionTx(ctx context.Context, tx *sql.Tx) error {
	if err := s.checkFault("revision_bump"); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRowContext(
		ctx,
		`SELECT feed_revision FROM relay_map_state WHERE singleton_key = 1`,
	).Scan(&current); err != nil {
		return err
	}
	if current < 0 || uint64(current) >= store.MaxSignedRevision {
		return store.ErrRevisionExhausted
	}
	res, err := tx.ExecContext(
		ctx,
		`UPDATE relay_map_state SET feed_revision = feed_revision + 1 WHERE singleton_key = 1 AND feed_revision = ?`,
		current,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return store.ErrConflict
	}
	return nil
}

// revocationReasonForNodeState maps node lifecycle transitions that must emit a relay revocation.
func revocationReasonForNodeState(state store.NodeState) (store.RelayRevocationReason, bool) {
	switch state {
	case store.NodeStateDisabled:
		return store.RelayRevocationNodeDisabled, true
	case store.NodeStateRemoved:
		return store.RelayRevocationNodeRemoved, true
	case store.NodeStateExpired:
		return store.RelayRevocationNodeExpired, true
	default:
		return "", false
	}
}

// insertRelayRevocationTx inserts a per-node cutoff inside the caller's write transaction.
// When adding a row would exceed MaxRelayRevocations (4096), it raises the installation-wide
// cutoff to cover the oldest entries and deletes all rows covered by that cutoff (P2-04 section 13.6).
func (s *Store) insertRelayRevocationTx(ctx context.Context, tx *sql.Tx, networkID, nodeID store.ID, nowUnix int64, reason store.RelayRevocationReason) (*store.RelayRevocation, error) {
	if !reason.IsValid() || nowUnix < 0 || nowUnix > math.MaxInt64-store.RelayRevocationRetentionSeconds {
		return nil, fmt.Errorf("%w: invalid relay revocation parameters", store.ErrInvalidInput)
	}

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_revocations`).Scan(&count); err != nil {
		return nil, err
	}
	if count >= store.MaxRelayRevocations {
		overflow := count - store.MaxRelayRevocations + 1
		var maxReplaced sql.NullInt64
		if err := tx.QueryRowContext(
			ctx,
			`SELECT MAX(revoked_before_unix_s) FROM (
			   SELECT revoked_before_unix_s FROM relay_revocations
			   ORDER BY revoked_before_unix_s ASC, revocation_id ASC
			   LIMIT ?
			 )`,
			overflow,
		).Scan(&maxReplaced); err != nil {
			return nil, err
		}
		if !maxReplaced.Valid || maxReplaced.Int64 < 0 {
			return nil, store.ErrStorage
		}

		var existingCutoff sql.NullInt64
		if err := tx.QueryRowContext(
			ctx,
			`SELECT revoked_before_unix_s FROM relay_map_state WHERE singleton_key = 1`,
		).Scan(&existingCutoff); err != nil {
			return nil, err
		}
		newCutoff := maxReplaced.Int64
		if existingCutoff.Valid && existingCutoff.Int64 > newCutoff {
			newCutoff = existingCutoff.Int64
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE relay_map_state SET revoked_before_unix_s = ? WHERE singleton_key = 1`,
			newCutoff,
		); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(
			ctx,
			`DELETE FROM relay_revocations WHERE revoked_before_unix_s <= ?`,
			newCutoff,
		); err != nil {
			return nil, err
		}
	}

	revID, err := store.NewID()
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO relay_revocations (revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		revID[:], networkID[:], nodeID[:], nowUnix, nowUnix+store.RelayRevocationRetentionSeconds, string(reason), nowUnix,
	); err != nil {
		return nil, err
	}
	if err := s.incrementRelayFeedRevisionTx(ctx, tx); err != nil {
		return nil, err
	}
	return &store.RelayRevocation{
		RevocationID:       revID,
		NetworkID:          networkID,
		NodeID:             nodeID,
		RevokedBeforeUnixS: nowUnix,
		ExpiresAt:          nowUnix + store.RelayRevocationRetentionSeconds,
		Reason:             reason,
		CreatedAt:          nowUnix,
	}, nil
}

func ensureEnabledRelayCapacityTx(ctx context.Context, tx *sql.Tx) error {
	var enabledCount int
	if err := tx.QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM relays WHERE enabled = 1 AND removed_at IS NULL`,
	).Scan(&enabledCount); err != nil {
		return err
	}
	if enabledCount >= store.MaxEnabledRelays {
		return store.ErrConflict
	}
	return nil
}

func getRelayTx(ctx context.Context, tx *sql.Tx, relayID store.ID) (*store.Relay, error) {
	return scanRelay(tx.QueryRowContext(
		ctx,
		`SELECT relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port,
		        ipv4_addr, ipv6_addr, identity_pubkey, enabled, created_at, updated_at, removed_at
		 FROM relays WHERE relay_id = ?`,
		relayID[:],
	))
}

func scanRelay(r rowScanner) (*store.Relay, error) {
	var idB, ip4B, ip6B, pubB []byte
	var tcpPort, udpRelayPort, udpStunPort int64
	var enabledInt int
	var removedAt sql.NullInt64
	var out store.Relay
	if err := r.Scan(
		&idB, &out.Name, &out.Hostname, &out.TLSServerName,
		&tcpPort, &udpRelayPort, &udpStunPort,
		&ip4B, &ip6B, &pubB, &enabledInt,
		&out.CreatedAt, &out.UpdatedAt, &removedAt,
	); err != nil {
		return nil, err
	}
	var err error
	if out.RelayID, err = bytesToID(idB); err != nil {
		return nil, err
	}
	if tcpPort < 1 || tcpPort > math.MaxUint16 || udpRelayPort != 0 || udpStunPort < 0 || udpStunPort > math.MaxUint16 {
		return nil, store.ErrStorage
	}
	out.TCPPort = uint16(tcpPort)
	out.UDPRelayPort = uint16(udpRelayPort)
	out.UDPSTUNPort = uint16(udpStunPort)
	if len(ip4B) > 0 {
		a4, err := bytesTo4(ip4B)
		if err != nil {
			return nil, err
		}
		out.IPv4Addr = &a4
	}
	if len(ip6B) > 0 {
		a6, err := bytesTo16(ip6B)
		if err != nil {
			return nil, err
		}
		out.IPv6Addr = &a6
	}
	if out.IdentityPubKey, err = bytesTo32(pubB); err != nil {
		return nil, err
	}
	out.Enabled = enabledInt == 1
	if removedAt.Valid {
		v := removedAt.Int64
		out.RemovedAt = &v
	}
	return &out, nil
}

// readCompromisedRelayKeysTx returns the compromised keys that can still have open sessions, newest first.
func readCompromisedRelayKeysTx(ctx context.Context, tx *sql.Tx, nowUnix int64) ([][store.RelayKeyIDLength]byte, error) {
	rows, err := tx.QueryContext(
		ctx,
		`SELECT key_id FROM relay_signing_keys
		 WHERE compromised_at > ?
		 ORDER BY compromised_at DESC, key_id ASC
		 LIMIT ?`,
		nowUnix-store.RelayCompromisedKeyRetentionSeconds, store.MaxRelayCompromisedKeys+1,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out [][store.RelayKeyIDLength]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if len(raw) != store.RelayKeyIDLength {
			return nil, store.ErrStorage
		}
		out = append(out, [store.RelayKeyIDLength]byte(raw))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > store.MaxRelayCompromisedKeys {
		return nil, store.ErrStorage
	}
	return out, nil
}

func getRelaySigningKeyTx(ctx context.Context, tx *sql.Tx, keyID [store.RelayKeyIDLength]byte) (*store.RelaySigningKey, error) {
	return scanRelaySigningKey(tx.QueryRowContext(
		ctx,
		`SELECT key_id, public_key, created_at, activate_at, verify_until, retired_at, compromised_at
		 FROM relay_signing_keys WHERE key_id = ?`,
		keyID[:],
	))
}

func scanRelaySigningKey(r rowScanner) (*store.RelaySigningKey, error) {
	var keyIDB, pubB []byte
	var verifyUntil, retiredAt, compromisedAt sql.NullInt64
	var out store.RelaySigningKey
	if err := r.Scan(&keyIDB, &pubB, &out.CreatedAt, &out.ActivateAt, &verifyUntil, &retiredAt, &compromisedAt); err != nil {
		return nil, err
	}
	if len(keyIDB) != store.RelayKeyIDLength {
		return nil, store.ErrStorage
	}
	copy(out.KeyID[:], keyIDB)
	var err error
	if out.PublicKey, err = bytesTo32(pubB); err != nil {
		return nil, err
	}
	if verifyUntil.Valid {
		v := verifyUntil.Int64
		out.VerifyUntil = &v
	}
	if retiredAt.Valid {
		v := retiredAt.Int64
		out.RetiredAt = &v
	}
	if compromisedAt.Valid {
		v := compromisedAt.Int64
		out.CompromisedAt = &v
	}
	return &out, nil
}

func scanRelayRevocation(r rowScanner) (*store.RelayRevocation, error) {
	var revIDB, netIDB, nodeIDB []byte
	var reasonStr string
	var out store.RelayRevocation
	if err := r.Scan(&revIDB, &netIDB, &nodeIDB, &out.RevokedBeforeUnixS, &out.ExpiresAt, &reasonStr, &out.CreatedAt); err != nil {
		return nil, err
	}
	var err error
	if out.RevocationID, err = bytesToID(revIDB); err != nil {
		return nil, err
	}
	if out.NetworkID, err = bytesToID(netIDB); err != nil {
		return nil, err
	}
	if out.NodeID, err = bytesToID(nodeIDB); err != nil {
		return nil, err
	}
	out.Reason = store.RelayRevocationReason(reasonStr)
	if !out.Reason.IsValid() {
		return nil, store.ErrStorage
	}
	return &out, nil
}

func optionalIPv4Bytes(ip *[4]byte) any {
	if ip == nil {
		return nil
	}
	return ip[:]
}

func optionalIPv6Bytes(ip *[16]byte) any {
	if ip == nil {
		return nil
	}
	return ip[:]
}

func encodeTimeKeyIDCursor(ts int64, keyID [store.RelayKeyIDLength]byte) string {
	raw := strconv.FormatInt(ts, 10) + ":" + hex.EncodeToString(keyID[:])
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeTimeKeyIDCursor(cursor string) (int64, [store.RelayKeyIDLength]byte, error) {
	if len(cursor) > base64.RawURLEncoding.EncodedLen(20+1+store.RelayKeyIDLength*2) {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	tsStr, keyHex, ok := strings.Cut(string(raw), ":")
	if !ok || len(keyHex) != store.RelayKeyIDLength*2 {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	decoded, err := hex.DecodeString(keyHex)
	if err != nil || len(decoded) != store.RelayKeyIDLength {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	var keyID [store.RelayKeyIDLength]byte
	copy(keyID[:], decoded)
	if encodeTimeKeyIDCursor(ts, keyID) != cursor {
		return 0, [store.RelayKeyIDLength]byte{}, fmt.Errorf("%w: invalid pagination cursor", store.ErrInvalidInput)
	}
	return ts, keyID, nil
}
