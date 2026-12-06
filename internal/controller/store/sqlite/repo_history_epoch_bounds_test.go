package sqlite_test

import (
	"errors"
	"math"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ADR-114 / AB-10: an exhausted or pre-existing oversized base must not move
// the durable counter on repeated failed starts, nor return a truncated base.
func TestAB10_HistoryEpochBaseExhaustionDoesNotMutate(t *testing.T) {
	s, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, initial := range []int64{math.MaxUint32, math.MaxUint32 + 1, math.MaxInt64} {
		if _, err := s.RawDBForTesting().ExecContext(t.Context(), "UPDATE history_epoch SET value = ? WHERE singleton_key = 1", initial); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if epoch, err := s.NextHistoryEpoch(t.Context()); epoch != 0 || !errors.Is(err, store.ErrHistoryEpochExhausted) {
				t.Fatalf("base %d: returned epoch=%d err=%v", initial, epoch, err)
			}
		}
		var persisted int64
		if err := s.RawDBForTesting().QueryRowContext(t.Context(), "SELECT value FROM history_epoch WHERE singleton_key = 1").Scan(&persisted); err != nil {
			t.Fatal(err)
		}
		if persisted != initial {
			t.Fatalf("exhaustion mutated base %d to %d", initial, persisted)
		}
	}
}
