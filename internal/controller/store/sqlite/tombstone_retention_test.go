package sqlite_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type tombstonePruner interface {
	PruneRemovedNodes(context.Context, int64, int) (int64, error)
}

func requireTombstonePruner(t *testing.T, s *sqlite.Store) tombstonePruner {
	t.Helper()
	p, ok := any(s).(tombstonePruner)
	if !ok {
		t.Fatal("repository does not implement ADR-142 tombstone pruning")
	}
	return p
}

func TestADR142_TombstoneRetention(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	p := requireTombstonePruner(t, s)
	const retention = int64(90 * 24 * 60 * 60)
	var records []*store.NodeRecord
	for i, name := range []string{"old", "boundary", "young", "active"} {
		token := createNodeNameTestCredential(t, s, netID, now)
		result, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, token, name, byte(i), now))
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &result.Node)
		if i == 3 {
			continue
		}
		id := result.Node.Node.NodeID
		if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
			NetworkID: netID, NodeID: id, ToState: store.NodeStateRemoved,
			NowUnix: now + int64(i), Audit: testAudit("node.remove", "node", &id, now+int64(i)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetFaultHookForTesting(sqlite.FaultCommit)
	if n, err := p.PruneRemovedNodes(ctx, now+retention+1, 1000); !errors.Is(err, store.ErrStorage) || n != 0 {
		t.Fatalf("failed detail prune = %d, %v", n, err)
	}
	s.SetFaultHookForTesting("")
	if got, err := s.GetNode(ctx, netID, records[0].Node.NodeID); err != nil || got.Node.Name != "old" {
		t.Fatalf("rollback lost node or dependent detail: %v, %v", got, err)
	}
	if n, err := p.PruneRemovedNodes(ctx, now+retention+1, 1000); err != nil || n == 0 {
		t.Fatalf("prune = %d, %v", n, err)
	}
	old := records[0]
	if _, err := s.GetNode(ctx, netID, old.Node.NodeID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old detail error = %v", err)
	}
	if _, err := s.GetNodeByMachinePubKey(ctx, old.Node.MachinePubKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old machine reference error = %v", err)
	}
	for _, rec := range records[1:] {
		if got, err := s.GetNode(ctx, netID, rec.Node.NodeID); err != nil || got.Node.Name != rec.Node.Name {
			t.Fatalf("retained detail = %v, %v", got, err)
		}
	}
	var ipv4, ipv6 []byte
	if err := s.RawDBForTesting().QueryRowContext(ctx,
		`SELECT ipv4, ipv6 FROM node_address_reservations WHERE network_id = ? AND node_id = ?`,
		netID[:], old.Node.NodeID[:]).Scan(&ipv4, &ipv6); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ipv4, old.Allocation.IPv4[:]) || !reflect.DeepEqual(ipv6, old.Allocation.IPv6[:]) {
		t.Fatal("reservation addresses changed")
	}
	for _, table := range []string{"node_public_keys", "enrollment_retry_bindings", "address_allocations"} {
		var count int
		if err := s.RawDBForTesting().QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE node_id = ?", old.Node.NodeID[:]).Scan(&count); err != nil || count != 0 {
			t.Fatalf("old %s detail count = %d, %v", table, count, err)
		}
	}
	after, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("prune changed audit history")
	}
	// AB-03: both static and automatic allocation must honor the reservation.
	token := createNodeNameTestCredential(t, s, netID, now+retention+1)
	params := makeNodeNameEnrollmentParams(t, netID, token, "replacement", 10, now+retention+1)
	params.AllocateIPs = nil
	params.StaticIPv4, params.StaticIPv6 = &old.Allocation.IPv4, &old.Allocation.IPv6
	if _, err := s.EnrollNode(ctx, params); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("address reuse error = %v", err)
	}
	params = makeNodeNameEnrollmentParams(t, netID, token, "replacement", 11, now+retention+1)
	result, err := s.EnrollNode(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	if result.Node.Allocation.IPv4 == old.Allocation.IPv4 || result.Node.Allocation.IPv6 == old.Allocation.IPv6 {
		t.Fatal("allocator reused reservation")
	}
}

func TestADR142_PruneBatchAndFailure(t *testing.T) {
	for _, count := range []int{1000, 1001} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			ctx := context.Background()
			s, netID, now := openNodeNameTestStore(t)
			p := requireTombstonePruner(t, s)
			tx, err := s.RawDBForTesting().BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			for i := range count {
				var id [16]byte
				var key [32]byte
				binary.BigEndian.PutUint64(id[8:], uint64(i+1))
				binary.BigEndian.PutUint64(key[24:], uint64(i+1))
				if _, err := tx.ExecContext(ctx, `INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, created_at, updated_at, removed_at) VALUES (?, ?, ?, 'removed', ?, ?, ?, ?)`, id[:], netID[:], key[:], fmt.Sprint(i), now, now, now); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			pruneAt := now + 90*24*60*60 + 1
			s.SetFaultHookForTesting(sqlite.FaultCommit)
			if n, err := p.PruneRemovedNodes(ctx, pruneAt, count); !errors.Is(err, store.ErrStorage) || n != 0 {
				t.Fatalf("fault prune = %d, %v", n, err)
			}
			s.SetFaultHookForTesting("")
			var remaining int
			if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT count(*) FROM nodes`).Scan(&remaining); err != nil || remaining != count {
				t.Fatalf("rollback count = %d, %v", remaining, err)
			}
			cancelled, cancel := context.WithCancel(ctx)
			cancel()
			if n, err := p.PruneRemovedNodes(cancelled, pruneAt, count); !errors.Is(err, context.Canceled) || n != 0 {
				t.Fatalf("cancelled prune = %d, %v", n, err)
			}
			if n, err := p.PruneRemovedNodes(ctx, pruneAt, count); err != nil || n != 1000 {
				t.Fatalf("bounded prune = %d, %v", n, err)
			}
			if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT count(*) FROM nodes`).Scan(&remaining); err != nil || remaining != count-1000 {
				t.Fatalf("remaining = %d, %v", remaining, err)
			}
		})
	}
}
