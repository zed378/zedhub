package sqlite

import (
	"context"
	"database/sql"
	"math"

	"github.com/zed378/zedhub/internal/controller/store"
)

// PruneRemovedNodes prunes detail only; durable reservations and audits survive (ADR-142).
// nowUnix comes from the maintenance owner's injected clock. The count includes
// dependent rows so every transaction stays within the ADR-141 row budget.
func (s *Store) PruneRemovedNodes(ctx context.Context, nowUnix int64, limit int) (int64, error) {
	if nowUnix < math.MinInt64+store.RemovedNodeRetentionSeconds {
		return 0, store.ErrInvalidInput
	}
	if limit <= 0 || limit > store.MaxMaintenanceBatchRows {
		limit = store.MaxMaintenanceBatchRows
	}
	cutoff := nowUnix - store.RemovedNodeRetentionSeconds
	var deleted int64
	err := s.withWriteTx(ctx, "prune removed node detail", func(tx *sql.Tx) error {
		// ADR-142: delete children first under the same write lock. A budget
		// exhausted on children leaves the parent for the next maintenance tick.
		const expired = `WITH expired AS (
			SELECT node_id FROM nodes WHERE state = 'removed' AND removed_at < ?
			ORDER BY removed_at, node_id LIMIT ?
		) `
		for _, query := range []string{
			`DELETE FROM echo_grants WHERE rowid IN (SELECT rowid FROM echo_grants WHERE source_node_id IN (SELECT node_id FROM expired) OR dest_node_id IN (SELECT node_id FROM expired) LIMIT ?)`,
			`DELETE FROM enrollment_retry_bindings WHERE rowid IN (SELECT rowid FROM enrollment_retry_bindings WHERE node_id IN (SELECT node_id FROM expired) LIMIT ?)`,
			`DELETE FROM node_public_keys WHERE rowid IN (SELECT rowid FROM node_public_keys WHERE node_id IN (SELECT node_id FROM expired) LIMIT ?)`,
			`DELETE FROM address_allocations WHERE rowid IN (SELECT rowid FROM address_allocations WHERE node_id IN (SELECT node_id FROM expired) LIMIT ?)`,
			`DELETE FROM nodes WHERE node_id IN (SELECT node_id FROM expired LIMIT ?)`,
		} {
			remaining := int64(limit) - deleted
			if remaining == 0 {
				break
			}
			res, err := tx.ExecContext(ctx, expired+query, cutoff, limit, remaining)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			deleted += n
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}
