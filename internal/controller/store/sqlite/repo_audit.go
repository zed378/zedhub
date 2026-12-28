package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// PruneAuditEvents deletes old audit events, oldest first.
func (s *Store) PruneAuditEvents(ctx context.Context, params store.PruneAuditParams) (int64, error) {
	if err := params.Audit.Validate(); err != nil {
		return 0, err
	}
	// Otherwise a second batch would delete the event of the first one.
	if params.CutoffUnix > params.Audit.OccurredAt {
		return 0, store.ErrInvalidInput
	}
	limit := params.Limit
	if limit <= 0 {
		limit = store.DefaultPageLimit
	}
	return pruneInBatches(ctx, limit, func(limit int) (int64, error) {
		return s.pruneAuditEventsBatch(ctx, params, limit)
	})
}

// pruneAuditEventsBatch records what it deleted in the same transaction. A batch
// without old events writes nothing, or the pruning itself would fill the table.
func (s *Store) pruneAuditEventsBatch(ctx context.Context, params store.PruneAuditParams, limit int) (int64, error) {
	var deleted int64
	err := s.withWriteTx(ctx, "prune audit events", func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM audit_events
			 WHERE event_id IN (
			   SELECT event_id FROM audit_events
			   WHERE occurred_at < ?
			   ORDER BY occurred_at ASC, event_id ASC
			   LIMIT ?
			 )`,
			params.CutoffUnix, limit)
		if err != nil {
			return err
		}
		if deleted, err = res.RowsAffected(); err != nil || deleted == 0 {
			return err
		}
		audit, err := withMetadata(params.Audit, map[string]any{
			"deletedCount": deleted, "cutoffAt": time.Unix(params.CutoffUnix, 0).UTC().Format(time.RFC3339),
		})
		if err != nil {
			return err
		}
		return s.insertAuditEvent(ctx, tx, nil, audit)
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}

// ListAuditEvents lists the oldest events first.
func (s *Store) ListAuditEvents(ctx context.Context, networkID *store.ID, req store.PageRequest) (*store.Page[store.AuditEvent], error) {
	return s.QueryAuditEvents(ctx, store.AuditQuery{NetworkID: networkID, OldestFirst: true, Page: req})
}

// QueryAuditEvents returns one page of the events that the caller may see. Every
// page checks the roles again, so a role that was lost ends a listing (ADR-210).
func (s *Store) QueryAuditEvents(ctx context.Context, q store.AuditQuery) (*store.Page[store.AuditEvent], error) {
	if q.Global && q.NetworkID != nil {
		return nil, store.ErrInvalidInput
	}
	limit := q.Page.NormalizeLimit()
	query, args := `SELECT event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at
		FROM audit_events e WHERE TRUE`, []any{}
	add := func(condition string, values ...any) {
		query += " AND " + condition // #nosec G202 -- every condition is a constant below, values are bound
		args = append(args, values...)
	}
	if q.Global {
		add("e.network_id IS NULL")
	}
	if q.NetworkID != nil {
		add("e.network_id = ?", q.NetworkID[:])
	}
	if q.Actor != "" {
		add("e.actor = ?", q.Actor)
	}
	if q.Action != "" {
		add("e.action = ?", q.Action)
	}
	if q.TargetType != "" {
		add("e.target_type = ?", q.TargetType)
	}
	if q.TargetID != nil {
		add("e.target_id = ?", q.TargetID[:])
	}
	if q.From != nil {
		add("e.occurred_at >= ?", *q.From)
	}
	if q.To != nil {
		add("e.occurred_at < ?", *q.To)
	}
	compare, direction := "<", "DESC"
	if q.OldestFirst {
		compare, direction = ">", "ASC"
	}
	if q.Page.Cursor != "" {
		at, id, err := decodeTimeIDCursor(q.Page.Cursor)
		if err != nil {
			return nil, err
		}
		add("(e.occurred_at, e.event_id) "+compare+" (?, ?)", at, id[:])
	}
	query, args = s.guard.visible(query, args, "= e.network_id", false)
	query += " ORDER BY e.occurred_at " + direction + ", e.event_id " + direction + " LIMIT ?"
	args = append(args, limit+1)

	out := &store.Page[store.AuditEvent]{}
	err := s.withReadTx(ctx, "query audit events", func(tx *sql.Tx) error {
		if err := s.guard.auditScope(ctx, tx, q); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			ev, err := scanAuditEvent(rows)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(out.Items) > limit {
		last := out.Items[limit-1]
		out.NextCursor = encodeTimeIDCursor(last.OccurredAt, last.EventID)
		out.Items = out.Items[:limit]
	}
	return out, nil
}

// auditScope refuses a scope that the caller cannot have. A deleted network has
// no roles left, so only an owner still finds its events; everyone else gets the
// answer of an unknown network (ADR-198).
func (g *guard) auditScope(ctx context.Context, tx *sql.Tx, q store.AuditQuery) error {
	if g == nil || (q.NetworkID == nil && !q.Global) {
		return nil
	}
	// A role never compares equal to the NULL of the global scope. Only the role
	// of an owner is left then.
	var networkID []byte
	otherwise := store.ErrForbidden
	if q.NetworkID != nil {
		networkID, otherwise = q.NetworkID[:], store.ErrNotFound
	}
	query, args := g.visible(`SELECT EXISTS(SELECT 1 FROM (SELECT ? AS network_id) e WHERE TRUE`, []any{networkID}, "= e.network_id", false)
	var ok bool
	if err := tx.QueryRowContext(ctx, query+")", args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return otherwise
	}
	return nil
}

func scanAuditEvent(rows *sql.Rows) (store.AuditEvent, error) {
	var ev store.AuditEvent
	var event, network, target []byte
	err := rows.Scan(&event, &network, &ev.Actor, &ev.Action, &ev.TargetType, &target, &ev.Outcome, &ev.MetadataJSON, &ev.OccurredAt)
	if err != nil {
		return ev, err
	}
	if ev.EventID, err = bytesToID(event); err != nil {
		return ev, err
	}
	if len(network) > 0 {
		id, err := bytesToID(network)
		if err != nil {
			return ev, err
		}
		ev.NetworkID = &id
	}
	if len(target) > 0 {
		ev.TargetID = target
	}
	return ev, nil
}
