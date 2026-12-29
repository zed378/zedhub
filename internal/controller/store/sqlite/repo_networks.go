package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/store"
)

func (s *Store) CreateNetwork(ctx context.Context, params store.CreateNetworkParams) (*store.Network, error) {
	if params.NetworkID.IsZero() || params.Name == "" || params.IPv4Prefix == "" || params.IPv6ULAPrefix == "" || params.NodeKeyLifetimeS <= 0 {
		return nil, fmt.Errorf("%w: invalid network parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out store.Network
	err := s.withWriteTx(ctx, "create network", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			params.NetworkID[:], params.Name, params.IPv4Prefix, params.IPv6ULAPrefix,
			boolToInt(params.RequireApproval), params.NodeKeyLifetimeS, params.NowUnix, params.NowUnix,
		); err != nil {
			return err
		}

		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}

		out = store.Network{
			NetworkID:        params.NetworkID,
			Name:             params.Name,
			IPv4Prefix:       params.IPv4Prefix,
			IPv6ULAPrefix:    params.IPv6ULAPrefix,
			RequireApproval:  params.RequireApproval,
			NodeKeyLifetimeS: params.NodeKeyLifetimeS,
			PolicyRevision:   0,
			CreatedAt:        params.NowUnix,
			UpdatedAt:        params.NowUnix,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) UpdateNetwork(ctx context.Context, params store.UpdateNetworkParams) (*store.Network, error) {
	if params.NetworkID.IsZero() || params.Name == "" || params.IPv4Prefix == "" || params.NodeKeyLifetimeS <= 0 {
		return nil, fmt.Errorf("%w: invalid network update parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out *store.Network
	err := s.withWriteTx(ctx, "update network", func(tx *sql.Tx) error {
		existing, err := scanNetwork(tx.QueryRowContext(
			ctx,
			`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
			 FROM networks WHERE network_id = ?`,
			params.NetworkID[:],
		))
		if err != nil {
			return err
		}
		if params.ExpectedUpdatedAt != nil && existing.UpdatedAt != *params.ExpectedUpdatedAt {
			return store.ErrConflict
		}
		if params.IPv4Prefix != existing.IPv4Prefix {
			var hasHistory int
			if err := tx.QueryRowContext(
				ctx,
				`SELECT EXISTS(SELECT 1 FROM nodes WHERE network_id = ?)
				     OR EXISTS(SELECT 1 FROM node_address_reservations WHERE network_id = ?)`,
				params.NetworkID[:], params.NetworkID[:],
			).Scan(&hasHistory); err != nil {
				return err
			}
			if hasHistory != 0 {
				return fmt.Errorf("%w: network prefix is frozen once node history exists", store.ErrConflict)
			}
		}

		if params.Name != existing.Name {
			if err := s.networkRenamed(ctx, tx, existing, params.Name, params.NowUnix); err != nil {
				return err
			}
		}

		requireApproval := existing.RequireApproval
		if params.RequireApproval != nil {
			requireApproval = *params.RequireApproval
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE networks SET name = ?, ipv4_prefix = ?, require_approval = ?, node_key_lifetime_s = ?, updated_at = ? WHERE network_id = ?`,
			params.Name, params.IPv4Prefix, boolToInt(requireApproval), params.NodeKeyLifetimeS, params.NowUnix, params.NetworkID[:],
		); err != nil {
			return err
		}

		audit := params.Audit
		if requireApproval != existing.RequireApproval {
			audit, err = withMetadata(audit, map[string]any{
				"requireApprovalBefore": existing.RequireApproval,
				"requireApprovalAfter":  requireApproval,
			})
			if err != nil {
				return err
			}
		}
		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, audit); err != nil {
			return err
		}

		existing.Name = params.Name
		existing.IPv4Prefix = params.IPv4Prefix
		existing.RequireApproval = requireApproval
		existing.NodeKeyLifetimeS = params.NodeKeyLifetimeS
		existing.UpdatedAt = params.NowUnix
		out = existing
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) DeleteNetwork(ctx context.Context, params store.DeleteNetworkParams) error {
	if params.NetworkID.IsZero() {
		return fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return err
	}
	return s.withWriteTx(ctx, "delete network", func(tx *sql.Tx) error {
		var hasHistory int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT EXISTS(SELECT 1 FROM nodes WHERE network_id = ?)
			     OR EXISTS(SELECT 1 FROM node_address_reservations WHERE network_id = ?)`,
			params.NetworkID[:], params.NetworkID[:],
		).Scan(&hasHistory); err != nil {
			return err
		}
		if hasHistory != 0 {
			return fmt.Errorf("%w: network has node history and cannot be deleted", store.ErrForeignKey)
		}

		if err := s.deleteNetworkJoinRequestsTx(ctx, tx, params.NetworkID, params.Audit); err != nil {
			return err
		}

		if err := s.revokeNetworkAPITokensTx(ctx, tx, params.NetworkID, params.Audit); err != nil {
			return err
		}

		// The policy history lives as long as the network (ADR-197). No node ever
		// joined, so no agent waits for the outbox rows and no key was used (ADR-217).
		for _, query := range []string{
			`UPDATE networks SET policy_document_id = NULL WHERE network_id = ?`,
			`DELETE FROM policy_revisions WHERE network_id = ?`,
			`DELETE FROM preauth_credential_tags WHERE network_id = ?`,
			`DELETE FROM tags WHERE network_id = ?`,
			`DELETE FROM preauth_credentials WHERE network_id = ?`,
			`DELETE FROM netmap_outbox WHERE network_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, query, params.NetworkID[:]); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM networks WHERE network_id = ?`, params.NetworkID[:])
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		netID := params.NetworkID
		return s.insertAuditEvent(ctx, tx, &netID, params.Audit)
	})
}

func (s *Store) CountNetworkNodes(ctx context.Context, networkID store.ID) (store.NetworkNodeCounts, error) {
	if networkID.IsZero() {
		return store.NetworkNodeCounts{}, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	var out store.NetworkNodeCounts
	err := s.withReadTx(ctx, "count network nodes", func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM networks WHERE network_id = ?)`, networkID[:]).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return store.ErrNotFound
		}
		rows, err := tx.QueryContext(
			ctx,
			`SELECT state, COUNT(*) FROM nodes WHERE network_id = ? GROUP BY state`,
			networkID[:],
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var state string
			var cnt int64
			if err := rows.Scan(&state, &cnt); err != nil {
				return err
			}
			out.Total += cnt
			switch store.NodeState(state) {
			case store.NodeStateActive:
				out.Active += cnt
			case store.NodeStateDisabled:
				out.Disabled += cnt
			case store.NodeStateExpired:
				out.Expired += cnt
			case store.NodeStateRemoved:
				out.Removed += cnt
			}
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) GetNetwork(ctx context.Context, networkID store.ID) (*store.Network, error) {
	if networkID.IsZero() {
		return nil, fmt.Errorf("%w: network_id is required", store.ErrInvalidInput)
	}
	var out *store.Network
	err := s.withReadTx(ctx, "get network", func(tx *sql.Tx) error {
		n, err := scanNetwork(tx.QueryRowContext(
			ctx,
			`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
			 FROM networks WHERE network_id = ?`,
			networkID[:],
		))
		if err != nil {
			return err
		}
		out = n
		return nil
	})
	return out, err
}

func (s *Store) GetNetworkByName(ctx context.Context, name string) (*store.Network, error) {
	if name == "" {
		return nil, fmt.Errorf("%w: network name is required", store.ErrInvalidInput)
	}
	var out *store.Network
	err := s.withReadTx(ctx, "get network by name", func(tx *sql.Tx) error {
		n, err := scanNetwork(tx.QueryRowContext(
			ctx,
			`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
			 FROM networks WHERE name = ?`,
			name,
		))
		if err != nil {
			return err
		}
		out = n
		return nil
	})
	return out, err
}

func (s *Store) ListNetworks(ctx context.Context, req store.PageRequest) (*store.Page[store.Network], error) {
	limit := req.NormalizeLimit()
	query, args, err := pageQuery(`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
		FROM networks WHERE TRUE`, "created_at", "network_id", req, func(q string, a []any) (string, []any) {
		return s.guard.visible(q, a, `= networks.network_id`, true)
	})
	if err != nil {
		return nil, err
	}
	page := &store.Page[store.Network]{}
	err = s.withReadTx(ctx, "list networks", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			n, err := scanNetwork(rows)
			if err != nil {
				return err
			}
			page.Items = append(page.Items, *n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(page.Items) > limit {
			last := page.Items[limit-1]
			page.NextCursor = encodeTimeIDCursor(last.CreatedAt, last.NetworkID)
			page.Items = page.Items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return page, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func getNetworkTx(ctx context.Context, tx *sql.Tx, networkID store.ID) (*store.Network, error) {
	return scanNetwork(tx.QueryRowContext(ctx,
		`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
		 FROM networks WHERE network_id = ?`, networkID[:]))
}

func scanNetwork(r rowScanner) (*store.Network, error) {
	var idBytes []byte
	var n store.Network
	var reqApp int
	var rev int64
	if err := r.Scan(
		&idBytes, &n.Name, &n.IPv4Prefix, &n.IPv6ULAPrefix,
		&reqApp, &n.NodeKeyLifetimeS, &rev, &n.CreatedAt, &n.UpdatedAt,
	); err != nil {
		return nil, err
	}
	id, err := bytesToID(idBytes)
	if err != nil {
		return nil, err
	}
	if rev < 0 {
		return nil, store.ErrStorage
	}
	n.NetworkID = id
	n.RequireApproval = reqApp == 1
	n.PolicyRevision = uint64(rev)
	return &n, nil
}
