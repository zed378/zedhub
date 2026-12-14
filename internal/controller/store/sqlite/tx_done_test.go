package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

// P1-01/P1-08: database/sql rolls back on cancellation, so the next statement
// can report ErrTxDone. Callers must see a cancellation, not a storage fault.
func TestTransactionEndedByCancellationIsNotAStorageFailure(t *testing.T) {
	s, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	run := map[string]func(context.Context, string, func(*sql.Tx) error) error{"write": s.withWriteTx, "read": s.withReadTx}
	for name, with := range run {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			err := with(ctx, "test", func(tx *sql.Tx) error {
				cancel()
				for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
					if _, err := tx.ExecContext(context.Background(), "SELECT 1"); errors.Is(err, sql.ErrTxDone) {
						return err
					}
				}
				return errors.New("transaction did not end")
			})
			if !errors.Is(err, context.Canceled) || errors.Is(err, store.ErrStorage) {
				t.Fatalf("canceled transaction = %v", err)
			}
			// A live caller with a finished transaction is a real fault.
			err = with(t.Context(), "test", func(*sql.Tx) error { return sql.ErrTxDone })
			if !errors.Is(err, store.ErrStorage) {
				t.Fatalf("finished transaction = %v", err)
			}
		})
	}
}
