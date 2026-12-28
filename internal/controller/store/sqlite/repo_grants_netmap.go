package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/zed378/zedhub/internal/controller/policy"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
)

func (s *Store) CreateEchoGrant(ctx context.Context, params store.CreateEchoGrantParams) (*store.EchoGrant, error) {
	if params.GrantID.IsZero() || params.NetworkID.IsZero() || params.SourceNodeID.IsZero() || params.DestNodeID.IsZero() || params.CreatedBy == "" {
		return nil, fmt.Errorf("%w: invalid echo grant parameters", store.ErrInvalidInput)
	}
	if params.SourceNodeID == params.DestNodeID {
		return nil, fmt.Errorf("%w: self-grant is forbidden", store.ErrConstraint)
	}
	if err := params.Audit.Validate(); err != nil {
		return nil, err
	}

	var out store.EchoGrant
	err := s.withWriteTx(ctx, "create echo grant", func(tx *sql.Tx) error {
		if err := requireEchoGrantsTx(ctx, tx, params.NetworkID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO echo_grants (grant_id, network_id, source_node_id, dest_node_id, created_at, created_by)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			params.GrantID[:], params.NetworkID[:], params.SourceNodeID[:], params.DestNodeID[:], params.CreatedAt, params.CreatedBy,
		); err != nil {
			return err
		}

		// Reject grants targeting removed tombstones while preserving FK errors for unknown/cross-network nodes.
		var removedCount int
		if err := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM nodes WHERE network_id = ? AND node_id IN (?, ?) AND state = 'removed'`,
			params.NetworkID[:], params.SourceNodeID[:], params.DestNodeID[:],
		).Scan(&removedCount); err != nil {
			return err
		}
		if removedCount > 0 {
			return store.ErrInvalidTransition
		}

		newRev, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.CreatedAt)
		if err != nil {
			return err
		}
		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, newRev, nil, "grant.created", params.CreatedAt); err != nil {
			return err
		}

		out = store.EchoGrant{
			GrantID:      params.GrantID,
			NetworkID:    params.NetworkID,
			SourceNodeID: params.SourceNodeID,
			DestNodeID:   params.DestNodeID,
			CreatedAt:    params.CreatedAt,
			CreatedBy:    params.CreatedBy,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) DeleteEchoGrant(ctx context.Context, params store.DeleteEchoGrantParams) error {
	if params.NetworkID.IsZero() || params.SourceNodeID.IsZero() || params.DestNodeID.IsZero() {
		return fmt.Errorf("%w: invalid echo grant delete parameters", store.ErrInvalidInput)
	}
	if err := params.Audit.Validate(); err != nil {
		return err
	}

	return s.withWriteTx(ctx, "delete echo grant", func(tx *sql.Tx) error {
		if err := requireEchoGrantsTx(ctx, tx, params.NetworkID); err != nil {
			return err
		}
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM echo_grants WHERE network_id = ? AND source_node_id = ? AND dest_node_id = ?`,
			params.NetworkID[:], params.SourceNodeID[:], params.DestNodeID[:],
		)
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

		newRev, err := s.incrementPolicyRevision(ctx, tx, params.NetworkID, params.NowUnix)
		if err != nil {
			return err
		}
		netID := params.NetworkID
		if err := s.insertAuditEvent(ctx, tx, &netID, params.Audit); err != nil {
			return err
		}
		if _, err := s.insertOutboxEvent(ctx, tx, params.NetworkID, newRev, nil, "grant.deleted", params.NowUnix); err != nil {
			return err
		}
		return nil
	})
}

func (s *Store) ListEchoGrants(ctx context.Context, networkID store.ID, req store.PageRequest) (*store.Page[store.EchoGrant], error) {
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

	var items []store.EchoGrant
	var nextCursor string
	err := s.withReadTx(ctx, "list echo grants", func(tx *sql.Tx) error {
		if err := requireEchoGrantsTx(ctx, tx, networkID); err != nil {
			return err
		}
		var rows *sql.Rows
		var err error
		if hasCursor {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT grant_id, network_id, source_node_id, dest_node_id, created_at, created_by
				 FROM echo_grants
				 WHERE network_id = ? AND ((created_at > ?) OR (created_at = ? AND grant_id > ?))
				 ORDER BY created_at ASC, grant_id ASC
				 LIMIT ?`,
				networkID[:], curTime, curTime, curID[:], limit+1,
			)
		} else {
			rows, err = tx.QueryContext(
				ctx,
				`SELECT grant_id, network_id, source_node_id, dest_node_id, created_at, created_by
				 FROM echo_grants
				 WHERE network_id = ?
				 ORDER BY created_at ASC, grant_id ASC
				 LIMIT ?`,
				networkID[:], limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var gidB, nidB, srcB, dstB []byte
			var g store.EchoGrant
			if err := rows.Scan(&gidB, &nidB, &srcB, &dstB, &g.CreatedAt, &g.CreatedBy); err != nil {
				return err
			}
			if g.GrantID, err = bytesToID(gidB); err != nil {
				return err
			}
			if g.NetworkID, err = bytesToID(nidB); err != nil {
				return err
			}
			if g.SourceNodeID, err = bytesToID(srcB); err != nil {
				return err
			}
			if g.DestNodeID, err = bytesToID(dstB); err != nil {
				return err
			}
			items = append(items, g)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.CreatedAt, last.GrantID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.EchoGrant]{Items: items, NextCursor: nextCursor}, nil
}

// ReadNetworkSnapshotForNode reads a consistent committed view for recipientNodeID
// together with the network's policy_revision and outbox high-water commit position
// at the exact same SQLite WAL snapshot (ADR-029, ADR-051, ADR-062).
func (s *Store) ReadNetworkSnapshotForNode(ctx context.Context, networkID, recipientNodeID store.ID) (*store.NetmapSnapshotInput, error) {
	return s.readNetworkSnapshotForNode(ctx, networkID, recipientNodeID, nil)
}

// ReadNetworkSnapshotForNodeAt uses the consumer's clock so key expiry and the
// ADR-046/AB-04 row bound apply to the same view the consumer compiles (ADR-045).
func (s *Store) ReadNetworkSnapshotForNodeAt(ctx context.Context, networkID, recipientNodeID store.ID, nowUnix int64) (*store.NetmapSnapshotInput, error) {
	return s.readNetworkSnapshotForNode(ctx, networkID, recipientNodeID, &nowUnix)
}

func (s *Store) readNetworkSnapshotForNode(ctx context.Context, networkID, recipientNodeID store.ID, nowUnix *int64) (*store.NetmapSnapshotInput, error) {
	if networkID.IsZero() || recipientNodeID.IsZero() {
		return nil, fmt.Errorf("%w: network_id and recipient_node_id are required", store.ErrInvalidInput)
	}
	limit := -1
	if nowUnix != nil {
		limit = controlproto.MaxPeersPerView + 1
	}

	var out *store.NetmapSnapshotInput
	err := s.withReadTx(ctx, "read network snapshot", func(tx *sql.Tx) error {
		net, err := scanNetwork(tx.QueryRowContext(
			ctx,
			`SELECT network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at
			 FROM networks WHERE network_id = ?`,
			networkID[:],
		))
		if err != nil {
			return err
		}

		recipient, err := getNodeRecordTx(ctx, tx, networkID, recipientNodeID)
		if err != nil {
			return err
		}
		if recipient.Node.State != store.NodeStateActive {
			return store.ErrInvalidTransition
		}

		var highWater int64
		var filterSent bool
		if err := tx.QueryRowContext(
			ctx,
			`SELECT (SELECT COALESCE(MAX(commit_pos), 0) FROM netmap_outbox WHERE network_id = n.network_id), n.netmap_filter
			 FROM nodes n WHERE n.network_id = ? AND n.node_id = ?`,
			networkID[:], recipientNodeID[:],
		).Scan(&highWater, &filterSent); err != nil {
			return err
		}

		dns, err := getNetworkDNSTx(ctx, tx, networkID)
		if err != nil {
			return err
		}
		if !dns.Enabled {
			dns = nil
		}

		// A published policy replaces the echo grants completely (ADR-197). The two
		// are never combined.
		active, err := activePolicyTx(ctx, tx, net, nowUnix)
		if err != nil {
			return err
		}

		// Minimal reciprocal view (ADR-029, ADR-062): recipient learns active peers
		// connected by a directed echo_grants edge in either direction, and may_initiate_echo
		// is true iff an edge (recipient -> peer) exists. With a policy the query returns
		// all active peers, and the policy filters them below.
		var allowed map[store.ID]peerPermissions
		if active != nil {
			limit = policy.MaxNodes + 1
			if allowed, err = peerPermissionsOf(active, recipientNodeID); err != nil {
				return err
			}
		}
		rows, err := tx.QueryContext(
			ctx,
			`SELECT n.node_id, n.network_id, n.machine_pubkey, n.state, n.name, n.endpoint, n.created_at, n.updated_at, n.removed_at,
			        k.key_id, k.node_pubkey, k.disco_pubkey, k.created_at, k.expires_at, k.superseded_at,
			        a.allocation_id, a.ipv4, a.ipv6, a.allocated_at,
			        CASE WHEN out_g.grant_id IS NOT NULL THEN 1 ELSE 0 END AS may_initiate_echo,
			        in_g.grant_id
			 FROM nodes n
			 JOIN node_public_keys k ON k.network_id = n.network_id AND k.node_id = n.node_id AND k.superseded_at IS NULL
			 JOIN address_allocations a ON a.network_id = n.network_id AND a.node_id = n.node_id
			 LEFT JOIN echo_grants out_g
			   ON out_g.network_id = n.network_id AND out_g.source_node_id = ? AND out_g.dest_node_id = n.node_id AND NOT ?
			 LEFT JOIN echo_grants in_g
			   ON in_g.network_id = n.network_id AND in_g.source_node_id = n.node_id AND in_g.dest_node_id = ? AND NOT ?
			 WHERE n.network_id = ? AND n.node_id <> ? AND n.state = 'active'
			   AND (? IS NULL OR k.expires_at - ? > ?)
			   AND (? OR out_g.grant_id IS NOT NULL OR in_g.grant_id IS NOT NULL)
			 ORDER BY n.created_at ASC, n.node_id ASC
			 LIMIT ?`,
			recipientNodeID[:], active != nil, recipientNodeID[:], active != nil, networkID[:], recipientNodeID[:], nowUnix, store.KeyExpiryMarginSeconds, nowUnix, active != nil, limit,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		// ADR-046/AB-04: the clock-aware read filters expiry before LIMIT and keeps
		// one extra live peer so the consumer can reject an oversized view. The
		// legacy untimed read preserves all rows until its consumers pass a clock;
		// limiting that read could truncate authorized peers (ADR-029, ADR-045).
		var peers []store.PeerSnapshot
		for rows.Next() {
			var nodeIDB, netIDB, machineB, keyIDB, nodePubB, discoB, allocIDB, ip4B, ip6B, inGrantIDB []byte
			var stateStr string
			var endpoint sql.NullString
			var removedAt, supersededAt sql.NullInt64
			var mayInit int
			var p store.PeerSnapshot
			if err := rows.Scan(
				&nodeIDB, &netIDB, &machineB, &stateStr, &p.Node.Name, &endpoint, &p.Node.CreatedAt, &p.Node.UpdatedAt, &removedAt,
				&keyIDB, &nodePubB, &discoB, &p.ActiveKey.CreatedAt, &p.ActiveKey.ExpiresAt, &supersededAt,
				&allocIDB, &ip4B, &ip6B, &p.Allocation.AllocatedAt,
				&mayInit, &inGrantIDB,
			); err != nil {
				return err
			}
			if endpoint.Valid {
				p.Node.Endpoint = endpoint.String
			}
			if p.Node.NodeID, err = bytesToID(nodeIDB); err != nil {
				return err
			}
			if p.Node.NetworkID, err = bytesToID(netIDB); err != nil {
				return err
			}
			if p.Node.MachinePubKey, err = bytesTo32(machineB); err != nil {
				return err
			}
			p.Node.State = store.NodeState(stateStr)
			if p.ActiveKey.KeyID, err = bytesToID(keyIDB); err != nil {
				return err
			}
			p.ActiveKey.NetworkID = p.Node.NetworkID
			p.ActiveKey.NodeID = p.Node.NodeID
			if p.ActiveKey.NodePubKey, err = bytesTo32(nodePubB); err != nil {
				return err
			}
			if len(discoB) > 0 {
				d, err := bytesTo32(discoB)
				if err != nil {
					return err
				}
				p.ActiveKey.DiscoPubKey = &d
			}
			if p.Allocation.AllocationID, err = bytesToID(allocIDB); err != nil {
				return err
			}
			p.Allocation.NetworkID = p.Node.NetworkID
			p.Allocation.NodeID = p.Node.NodeID
			if p.Allocation.IPv4, err = bytesTo4(ip4B); err != nil {
				return err
			}
			if p.Allocation.IPv6, err = bytesTo16(ip6B); err != nil {
				return err
			}
			p.MayInitiateEcho = mayInit == 1
			if len(inGrantIDB) > 0 {
				gid, err := bytesToID(inGrantIDB)
				if err != nil {
					return err
				}
				p.InboundGrantID = &gid
			}
			if active != nil {
				p.MayInitiateEcho = active.AllowsEcho(recipientNodeID, p.Node.NodeID)
				if active.AllowsEcho(p.Node.NodeID, recipientNodeID) {
					gid := policyGrantID(networkID, p.Node.NodeID, recipientNodeID)
					p.InboundGrantID = &gid
				}
				perms, ok := allowed[p.Node.NodeID]
				if !ok {
					continue
				}
				p.Inbound, p.Outbound = perms.in, perms.out
			}
			peers = append(peers, p)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		relayMap, err := listEnabledRelaysTx(ctx, tx)
		if err != nil {
			return err
		}

		out = &store.NetmapSnapshotInput{
			Network:            *net,
			Recipient:          *recipient,
			Peers:              peers,
			RelayMap:           relayMap,
			PolicyRevision:     net.PolicyRevision,
			HighWaterCommitPos: highWater,
			PolicyActive:       active != nil,
			FilterSent:         filterSent,
			DNS:                dns,
		}
		return nil
	})
	return out, err
}

func (s *Store) ListOutboxAfter(ctx context.Context, networkID store.ID, afterCommitPos int64, limit int) ([]store.OutboxEvent, error) {
	if networkID.IsZero() || afterCommitPos < 0 {
		return nil, fmt.Errorf("%w: invalid outbox query parameters", store.ErrInvalidInput)
	}
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}
	if limit > store.MaxPageLimit {
		limit = store.MaxPageLimit
	}

	var items []store.OutboxEvent
	err := s.withReadTx(ctx, "list outbox", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(
			ctx,
			`SELECT commit_pos, network_id, policy_revision, scope_node_id, change_kind, committed_at
			 FROM netmap_outbox
			 WHERE network_id = ? AND commit_pos > ?
			 ORDER BY commit_pos ASC
			 LIMIT ?`,
			networkID[:], afterCommitPos, limit,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var nidB, scopeB []byte
			var rev int64
			var ev store.OutboxEvent
			if err := rows.Scan(&ev.CommitPos, &nidB, &rev, &scopeB, &ev.ChangeKind, &ev.CommittedAt); err != nil {
				return err
			}
			var err error
			if ev.NetworkID, err = bytesToID(nidB); err != nil {
				return err
			}
			if rev < 0 {
				return store.ErrStorage
			}
			ev.PolicyRevision = uint64(rev)
			if len(scopeB) > 0 {
				sid, err := bytesToID(scopeB)
				if err != nil {
					return err
				}
				ev.ScopeNodeID = &sid
			}
			items = append(items, ev)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Store) ListOutboxEventsAfter(ctx context.Context, afterCommitPos int64, limit int) ([]store.OutboxEvent, error) {
	if afterCommitPos < 0 {
		return nil, fmt.Errorf("%w: invalid outbox commit position", store.ErrInvalidInput)
	}
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}
	if limit > store.MaxPageLimit {
		limit = store.MaxPageLimit
	}

	var items []store.OutboxEvent
	err := s.withReadTx(ctx, "list all outbox", func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(
			ctx,
			`SELECT commit_pos, network_id, policy_revision, scope_node_id, change_kind, committed_at
			 FROM netmap_outbox
			 WHERE commit_pos > ?
			 ORDER BY commit_pos ASC
			 LIMIT ?`,
			afterCommitPos, limit,
		)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var nidB, scopeB []byte
			var rev int64
			var ev store.OutboxEvent
			if err := rows.Scan(&ev.CommitPos, &nidB, &rev, &scopeB, &ev.ChangeKind, &ev.CommittedAt); err != nil {
				return err
			}
			var err error
			if ev.NetworkID, err = bytesToID(nidB); err != nil {
				return err
			}
			if rev < 0 {
				return store.ErrStorage
			}
			ev.PolicyRevision = uint64(rev)
			if len(scopeB) > 0 {
				sid, err := bytesToID(scopeB)
				if err != nil {
					return err
				}
				ev.ScopeNodeID = &sid
			}
			items = append(items, ev)
		}
		return rows.Err()
	})
	return items, err
}

func (s *Store) LatestOutboxCommitPos(ctx context.Context) (int64, error) {
	var pos int64
	err := s.withReadTx(ctx, "latest outbox commit pos", func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(commit_pos), 0) FROM netmap_outbox`).Scan(&pos)
	})
	return pos, err
}

func (s *Store) PruneOutbox(ctx context.Context, params store.PruneOutboxParams) (int64, error) {
	if params.ActiveFloorIsUnknown || (params.HasActiveSequencers && params.MinActiveCommitPos == nil) {
		return 0, store.ErrPruneDeferred
	}
	limit := params.Limit
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}

	return pruneInBatches(ctx, limit, func(limit int) (int64, error) {
		return s.pruneOutboxBatch(ctx, params, limit)
	})
}

func (s *Store) pruneOutboxBatch(ctx context.Context, params store.PruneOutboxParams, limit int) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, "prune outbox", func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		if params.HasActiveSequencers {
			res, err = tx.ExecContext(
				ctx,
				`DELETE FROM netmap_outbox
				 WHERE commit_pos IN (
				   SELECT commit_pos FROM netmap_outbox
				   WHERE committed_at < ? AND commit_pos < ?
				   ORDER BY commit_pos ASC
				   LIMIT ?
				 )`,
				params.CutoffUnix, *params.MinActiveCommitPos, limit,
			)
		} else {
			res, err = tx.ExecContext(
				ctx,
				`DELETE FROM netmap_outbox
				 WHERE commit_pos IN (
				   SELECT commit_pos FROM netmap_outbox
				   WHERE committed_at < ?
				   ORDER BY commit_pos ASC
				   LIMIT ?
				 )`,
				params.CutoffUnix, limit,
			)
		}
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

// pruneBatchLimit is the ADR-141 per-transaction row cap shared with ADR-142
// tombstone maintenance.
const pruneBatchLimit = store.MaxMaintenanceBatchRows

// pruneInBatches deletes up to total rows in separate short transactions of at
// most pruneBatchLimit rows each (ADR-061, ADR-141). It stops when a batch
// comes back short, the total is reached, or ctx ends.
func pruneInBatches(ctx context.Context, total int, batch func(limit int) (int64, error)) (int64, error) {
	var deleted int64
	for remaining := total; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		n := min(remaining, pruneBatchLimit)
		got, err := batch(n)
		if err != nil {
			return deleted, err
		}
		deleted += got
		if got < int64(n) {
			break
		}
		remaining -= n
	}
	return deleted, nil
}

func (s *Store) PruneExpiredRetryBindings(ctx context.Context, cutoffUnix int64, limit int) (int64, error) {
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}
	return pruneInBatches(ctx, limit, func(limit int) (int64, error) {
		return s.pruneRetryBindingsBatch(ctx, cutoffUnix, limit)
	})
}

func (s *Store) pruneRetryBindingsBatch(ctx context.Context, cutoffUnix int64, limit int) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, "prune retry bindings", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM enrollment_retry_bindings
			 WHERE rowid IN (
			   SELECT rowid FROM enrollment_retry_bindings
			   WHERE committed_at < ?
			   ORDER BY committed_at ASC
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

func (s *Store) PruneAuditEvents(ctx context.Context, params store.PruneAuditParams) (int64, error) {
	if err := params.Audit.Validate(); err != nil {
		return 0, err
	}
	limit := params.Limit
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}
	return pruneInBatches(ctx, limit, func(limit int) (int64, error) {
		return s.pruneAuditEventsBatch(ctx, params, limit)
	})
}

// pruneAuditEventsBatch records the audit.prune event in the same transaction
// as each batch (hard rule 8).
func (s *Store) pruneAuditEventsBatch(ctx context.Context, params store.PruneAuditParams, limit int) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, "prune audit events", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`DELETE FROM audit_events
			 WHERE event_id IN (
			   SELECT event_id FROM audit_events
			   WHERE occurred_at < ?
			   ORDER BY occurred_at ASC, event_id ASC
			   LIMIT ?
			 )`,
			params.CutoffUnix, limit,
		)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		if err != nil {
			return err
		}
		return s.insertAuditEvent(ctx, tx, nil, params.Audit)
	})
	return deleted, err
}

func (s *Store) ListAuditEvents(ctx context.Context, networkID *store.ID, req store.PageRequest) (*store.Page[store.AuditEvent], error) {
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

	var items []store.AuditEvent
	var nextCursor string
	err := s.withReadTx(ctx, "list audit events", func(tx *sql.Tx) error {
		var rows *sql.Rows
		var err error
		switch {
		case networkID != nil && hasCursor:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
				 FROM audit_events
				 WHERE network_id = ? AND ((occurred_at > ?) OR (occurred_at = ? AND event_id > ?))
				 ORDER BY occurred_at ASC, event_id ASC
				 LIMIT ?`,
				(*networkID)[:], curTime, curTime, curID[:], limit+1,
			)
		case networkID != nil:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
				 FROM audit_events
				 WHERE network_id = ?
				 ORDER BY occurred_at ASC, event_id ASC
				 LIMIT ?`,
				(*networkID)[:], limit+1,
			)
		case hasCursor:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
				 FROM audit_events
				 WHERE (occurred_at > ?) OR (occurred_at = ? AND event_id > ?)
				 ORDER BY occurred_at ASC, event_id ASC
				 LIMIT ?`,
				curTime, curTime, curID[:], limit+1,
			)
		default:
			rows, err = tx.QueryContext(
				ctx,
				`SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
				 FROM audit_events
				 ORDER BY occurred_at ASC, event_id ASC
				 LIMIT ?`,
				limit+1,
			)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var eidB, nidB, targetB []byte
			var ev store.AuditEvent
			if err := rows.Scan(&eidB, &nidB, &ev.Actor, &ev.Action, &ev.TargetType, &targetB, &ev.Outcome, &ev.MetadataJSON, &ev.OccurredAt); err != nil {
				return err
			}
			if ev.EventID, err = bytesToID(eidB); err != nil {
				return err
			}
			if len(nidB) > 0 {
				nid, err := bytesToID(nidB)
				if err != nil {
					return err
				}
				ev.NetworkID = &nid
			}
			if len(targetB) > 0 {
				ev.TargetID = append([]byte(nil), targetB...)
			}
			items = append(items, ev)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(items) > limit {
			last := items[limit-1]
			nextCursor = encodeTimeIDCursor(last.OccurredAt, last.EventID)
			items = items[:limit]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &store.Page[store.AuditEvent]{Items: items, NextCursor: nextCursor}, nil
}
