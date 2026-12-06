package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"github.com/zed378/zedhub/internal/controller/store"
)

// NextHistoryEpoch reserves a nonzero epoch in one durable immediate transaction
// (ADR-114). The high-32-bit base is exhausted rather than wrapping or
// reserving values the hub cannot represent.
// Restoring an old backup also restores this counter: before agents reconnect,
// the operator must raise it above every epoch they have installed. A single
// start increments only once and need not exceed epochs lost with the backup;
// agents must continue refusing lower histories (AB-10).
func (s *Store) NextHistoryEpoch(ctx context.Context) (uint64, error) {
	var value int64
	err := s.withWriteTx(ctx, "next history epoch", func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT value FROM history_epoch WHERE singleton_key = 1`).Scan(&value); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return store.ErrStorage
			}
			return err
		}
		if value < 0 {
			return store.ErrStorage
		}
		if value >= math.MaxUint32 {
			return store.ErrHistoryEpochExhausted
		}
		value++
		_, err := tx.ExecContext(ctx, `UPDATE history_epoch SET value = ? WHERE singleton_key = 1`, value)
		return err
	})
	if err != nil {
		return 0, err
	}
	// #nosec G115 -- value is positive and below MaxInt64, checked in the transaction above.
	return uint64(value), nil
}
