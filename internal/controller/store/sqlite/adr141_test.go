package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// ADR-141: each transaction deletes at most pruneBatchLimit rows; the total is
// reached by repeating batches, and a short batch or a canceled context stops.
func TestADR141PruneInBatchesSplitsAtLimit(t *testing.T) {
	for _, tc := range []struct {
		total, rows int
		want        []int
	}{
		{total: 1000, rows: 5000, want: []int{1000}},
		{total: 1001, rows: 5000, want: []int{1000, 1}},
		{total: 2500, rows: 1200, want: []int{1000, 1000}},
	} {
		var got []int
		left := tc.rows
		n, err := pruneInBatches(t.Context(), tc.total, func(limit int) (int64, error) {
			got = append(got, limit)
			d := min(limit, left)
			left -= d
			return int64(d), nil
		})
		if err != nil || !reflect.DeepEqual(got, tc.want) || n != int64(min(tc.total, tc.rows)) {
			t.Fatalf("total=%d rows=%d: batches=%v deleted=%d err=%v", tc.total, tc.rows, got, n, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	n, err := pruneInBatches(ctx, 3000, func(limit int) (int64, error) {
		calls++
		cancel()
		return int64(limit), nil
	})
	if !errors.Is(err, context.Canceled) || calls != 1 || n != 1000 {
		t.Fatalf("canceled: calls=%d deleted=%d err=%v", calls, n, err)
	}
}

func TestADR141PruneBatches(t *testing.T) {
	for _, count := range []int{1000, 1001} {
		s, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "db")})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		// Network-less fixture rows are permitted only on this test connection.
		c, err := s.RawDBForTesting().Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ExecContext(t.Context(), `PRAGMA foreign_keys=OFF`)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ExecContext(t.Context(), `WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x < ?) INSERT INTO netmap_outbox(network_id,policy_revision,change_kind,committed_at) SELECT zeroblob(16),0,'node.updated',1 FROM n`, count)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.ExecContext(t.Context(), `PRAGMA foreign_keys=ON`)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		got, err := s.PruneOutbox(t.Context(), store.PruneOutboxParams{CutoffUnix: 2, Limit: count})
		if err != nil || got != int64(count) {
			t.Fatalf("prune %d: got=%d err=%v", count, got, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err = s.PruneOutbox(ctx, store.PruneOutboxParams{CutoffUnix: 2}); err == nil {
			t.Fatal("canceled prune accepted")
		}
	}
}
