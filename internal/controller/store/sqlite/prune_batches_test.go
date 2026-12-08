package sqlite_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ADR-141: a failure in the next batch must preserve the preceding committed
// batch, while reporting only committed deletions (AB-21).
func TestPruneBatches(t *testing.T) {
	for _, kind := range []string{"outbox", "outbox-active", "retry", "audit"} {
		for _, scenario := range []string{"at-limit", "above-limit", "next-batch-failure", "commit-failure", "canceled"} {
			t.Run(kind+"/"+scenario, func(t *testing.T) {
				ctx := t.Context()
				s, netID, now := openNodeNameTestStore(t)
				token := createNodeNameTestCredential(t, s, netID, now)
				enrolled, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, token, "prune-fixture", 1, now+1))
				if err != nil {
					t.Fatal(err)
				}
				db := s.RawDBForTesting()
				var table, timestamp, seed string
				switch kind {
				case "outbox", "outbox-active":
					table, timestamp = "netmap_outbox", "committed_at"
					seed = `INSERT INTO netmap_outbox (network_id, policy_revision, change_kind, committed_at)
					 SELECT ?, 0, 'node.enrolled', x FROM seq`
				case "retry":
					table, timestamp = "enrollment_retry_bindings", "committed_at"
					seed = `INSERT INTO enrollment_retry_bindings
					 (client_op_id, machine_pubkey, credential_id, network_id, node_pubkey, node_id, committed_at)
					 SELECT CAST(printf('prune-%d', x) AS BLOB), n.machine_pubkey, c.credential_id,
					 n.network_id, k.node_pubkey, n.node_id, x FROM seq
					 JOIN nodes n ON n.network_id = ? JOIN node_public_keys k ON k.node_id = n.node_id
					 JOIN preauth_credentials c ON c.network_id = n.network_id`
				case "audit":
					table, timestamp = "audit_events", "occurred_at"
					seed = `INSERT INTO audit_events
					 (event_id, network_id, actor, action, target_type, outcome, metadata_json, occurred_at)
					 SELECT randomblob(16), ?, 'test', 'fixture', 'node', 'success', '{}', x FROM seq`
				}
				// Table names below come only from the fixed test cases, never input.
				if _, err := db.ExecContext(ctx, "DELETE FROM "+table); err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, `WITH RECURSIVE seq(x) AS
				 (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x < 1001) `+seed, netID[:]); err != nil {
					t.Fatal(err)
				}
				if scenario == "next-batch-failure" {
					if _, err := db.ExecContext(ctx, fmt.Sprintf(`CREATE TRIGGER prune_failure BEFORE DELETE ON %s
					 WHEN OLD.%s = 1001 BEGIN SELECT RAISE(ABORT, 'synthetic prune failure'); END`, table, timestamp)); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "commit-failure" {
					s.SetFaultHookForTesting(sqlite.FaultCommit)
				}
				if scenario == "canceled" {
					canceled, cancel := context.WithCancel(ctx)
					cancel()
					ctx = canceled
				}
				limit := 1001
				if scenario == "at-limit" {
					limit = 1000
				}
				var deleted int64
				switch kind {
				case "outbox", "outbox-active":
					floor := enrolled.CommitPos + 2000
					deleted, err = s.PruneOutbox(ctx, store.PruneOutboxParams{
						CutoffUnix: 2000, Limit: limit, HasActiveSequencers: kind == "outbox-active", MinActiveCommitPos: &floor,
					})
				case "retry":
					deleted, err = s.PruneExpiredRetryBindings(ctx, 2000, limit)
				case "audit":
					deleted, err = s.PruneAuditEvents(ctx, store.PruneAuditParams{
						CutoffUnix: 2000, Limit: limit, Audit: testAudit("audit.prune", "audit_events", nil, 3000),
					})
				}
				want := int64(limit)
				wantFailure := scenario != "at-limit" && scenario != "above-limit"
				switch scenario {
				case "next-batch-failure":
					want = 1000
				case "commit-failure", "canceled":
					want = 0
				}
				if deleted != want || (err != nil) != wantFailure {
					t.Errorf("deleted=%d err=%v, want deleted=%d failure=%t", deleted, err, want, wantFailure)
				}
				var remaining int64
				if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM "+table+" WHERE "+timestamp+" < 2000").Scan(&remaining); err != nil {
					t.Fatal(err)
				}
				if remaining != 1001-want {
					t.Errorf("remaining=%d, want %d", remaining, 1001-want)
				}
				if kind == "audit" {
					var actions int
					if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_events WHERE action = 'audit.prune'`).Scan(&actions); err != nil {
						t.Fatal(err)
					}
					wantActions := int((want + 999) / 1000)
					if actions != wantActions {
						t.Errorf("committed audit actions=%d, want %d", actions, wantActions)
					}
				}
			})
		}
	}
}
