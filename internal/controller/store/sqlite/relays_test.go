package sqlite_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestSQLite_Migration8_RelaysAndRevocations(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v7.db")

	raw, err := sql.Open("sqlite", dbPath+"?_txlock=immediate&_error_rc=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;"); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `
		CREATE TABLE goose_db_version (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			version_id INTEGER NOT NULL,
			is_applied INTEGER NOT NULL,
			tstamp TIMESTAMP DEFAULT (datetime('now'))
		);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1), (7, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	for _, mig := range []string{
		"00001_p1_schema.sql",
		"00002_installation.sql",
		"00003_audit_events_retain_deleted_network.sql",
		"00004_node_endpoint.sql",
		"00005_unique_node_names.sql",
		"00006_history_epoch.sql",
		"00007_node_address_reservations.sql",
	} {
		ddl, rErr := os.ReadFile(filepath.Join("migrations", mig))
		if rErr != nil {
			_ = raw.Close()
			t.Fatal(rErr)
		}
		if _, eErr := raw.ExecContext(ctx, string(ddl)); eErr != nil {
			_ = raw.Close()
			t.Fatal(eErr)
		}
	}

	now := int64(1770000000)
	netID := mustID(t)
	nodeID := mustID(t)
	keyID := mustID(t)
	allocID := mustID(t)
	mPub := randBytes32(t)
	nPub := randBytes32(t)
	ip4 := []byte{100, 64, 55, 2}
	ip6 := []byte{0xfd, 0x12, 0x34, 0x56, 0x00, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	if _, err := raw.ExecContext(ctx, `UPDATE history_epoch SET value = 7 WHERE singleton_key = 1`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
		 VALUES (?, 'v7-net', '100.64.55.0/24', 'fd12:3456:0055::/48', 0, 86400, 3, ?, ?)`,
		netID[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, endpoint, created_at, updated_at, removed_at)
		 VALUES (?, ?, ?, 'active', 'v7-node', '198.51.100.5:51820', ?, ?, NULL)`,
		nodeID[:], netID[:], mPub[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO node_public_keys (key_id, network_id, node_id, node_pubkey, disco_pubkey, created_at, expires_at, superseded_at)
		 VALUES (?, ?, ?, ?, NULL, ?, ?, NULL)`,
		keyID[:], netID[:], nodeID[:], nPub[:], now, now+86400,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO address_allocations (allocation_id, network_id, node_id, ipv4, ipv6, allocated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		allocID[:], netID[:], nodeID[:], ip4, ip6, now,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	_ = raw.Close()

	// Admin OpenExisting must refuse schema 7 without migrating (ADR-080).
	if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooOld) {
		t.Fatalf("OpenExisting on v7 err = %v, want ErrSchemaTooOld", openErr)
	}

	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open upgrade v7->v11: %v", err)
	}
	defer func() { _ = s.Close() }()

	if ver, err := s.SchemaVersion(ctx); err != nil || ver != 19 {
		t.Fatalf("SchemaVersion = %d (err=%v), want 19", ver, err)
	}

	// Verify pre-existing v7 data survived untouched.
	gotNet, err := s.GetNetwork(ctx, netID)
	if err != nil || gotNet.Name != "v7-net" || gotNet.PolicyRevision != 3 {
		t.Fatalf("v7 network lost/corrupted: %+v err=%v", gotNet, err)
	}
	gotNode, err := s.GetNode(ctx, netID, nodeID)
	if err != nil || gotNode.Node.Name != "v7-node" || gotNode.Node.Endpoint != "198.51.100.5:51820" {
		t.Fatalf("v7 node lost/corrupted: %+v err=%v", gotNode, err)
	}
	epoch, err := s.NextHistoryEpoch(ctx)
	if err != nil || epoch != 8 {
		t.Fatalf("NextHistoryEpoch after v7->v11 = %d (err=%v), want 11", epoch, err)
	}

	db := s.RawDBForTesting()
	var rev, feedRev int64
	var cutoff sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT revision, feed_revision, revoked_before_unix_s FROM relay_map_state WHERE singleton_key = 1`).Scan(&rev, &feedRev, &cutoff); err != nil {
		t.Fatalf("read relay_map_state: %v", err)
	}
	if rev != 0 || feedRev != 0 || cutoff.Valid {
		t.Fatalf("unexpected initial relay_map_state: rev=%d feedRev=%d cutoff=%v", rev, feedRev, cutoff)
	}

	// Verify relay_signing_keys holds no private key column.
	cols, err := db.QueryContext(ctx, `PRAGMA table_info(relay_signing_keys)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cols.Close() }()
	for cols.Next() {
		var cid, notNull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := cols.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == "private_key" || name == "seed" {
			t.Fatalf("relay_signing_keys must never store private key column %q", name)
		}
	}
	if err := cols.Err(); err != nil {
		t.Fatal(err)
	}

	// Enforce CHECK constraints directly at the SQLite boundary (ADR-168, P2-04 section 16).
	rid := mustID(t)
	idKey := randBytes32(t)
	if _, err := db.ExecContext(ctx,
		`INSERT INTO relays (relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port, identity_pubkey, enabled, created_at, updated_at, removed_at)
		 VALUES (?, 'bad-udp', 'relay.zhlab.test', 'relay.zhlab.test', 443, 3479, 3478, ?, 1, ?, ?, NULL)`,
		rid[:], idKey[:], now, now,
	); err == nil {
		t.Fatal("expected nonzero udp_relay_port to fail CHECK constraint")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO relays (relay_id, name, hostname, tls_server_name, tcp_port, udp_relay_port, udp_stun_port, identity_pubkey, enabled, created_at, updated_at, removed_at)
		 VALUES (?, 'bad-removed', 'relay.zhlab.test', 'relay.zhlab.test', 443, 0, 3478, ?, 1, ?, ?, ?)`,
		rid[:], idKey[:], now, now, now,
	); err == nil {
		t.Fatal("expected removed_at non-NULL with enabled=1 to fail CHECK constraint")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO relay_revocations (revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, 'invalid_reason', ?)`,
		rid[:], netID[:], nodeID[:], now, now+86400, now,
	); err == nil {
		t.Fatal("expected invalid revocation reason to fail CHECK constraint")
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO relay_map_state (singleton_key, revision, feed_revision, revoked_before_unix_s) VALUES (2, 0, 0, NULL)`,
	); err == nil {
		t.Fatal("expected second relay_map_state row to fail CHECK constraint")
	}

	// Missing relay_map_state singleton row must fail closed as ErrDirtyMigration on reopen.
	if _, err := db.ExecContext(ctx, `DELETE FROM relay_map_state`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if bad, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatalf("Open with empty relay_map_state err = %v, want ErrDirtyMigration", openErr)
	}
}

func TestSQLite_RelayCRUD_AuditAndOutboxAtomic(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "relay_crud.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770001000)
	net1 := mustID(t)
	net2 := mustID(t)
	for i, nid := range []store.ID{net1, net2} {
		if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        nid,
			Name:             fmt.Sprintf("relay-net-%d", i),
			IPv4Prefix:       fmt.Sprintf("100.64.%d.0/24", i+10),
			IPv6ULAPrefix:    fmt.Sprintf("fd12:3456:%04x::/48", i+10),
			NodeKeyLifetimeS: 86400,
			NowUnix:          now,
			Audit:            testAudit(store.AuditActionNetworkCreate, "network", &nid, now),
		}); err != nil {
			t.Fatalf("CreateNetwork(%d): %v", i, err)
		}
	}

	relayID := mustID(t)
	idPub := randBytes32(t)
	ip4 := [4]byte{198, 51, 100, 10}
	ip6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10}

	// Forced faults on AddRelay must roll back relay row, relay_map_state, policy_revision, audits, and all outbox rows.
	for _, step := range []sqlite.FaultStep{
		sqlite.FaultRevisionBump,
		sqlite.FaultOutboxInsert,
		sqlite.FaultAuditInsert,
		sqlite.FaultCommit,
	} {
		t.Run("AddRelayRollback_"+string(step), func(t *testing.T) {
			viewBefore, err := s.ListEnabledRelays(ctx)
			if err != nil {
				t.Fatal(err)
			}
			auditsBefore, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatal(err)
			}
			n1Before, _ := s.GetNetwork(ctx, net1)
			n2Before, _ := s.GetNetwork(ctx, net2)
			posBefore, _ := s.LatestOutboxCommitPos(ctx)

			s.SetFaultHookForTesting(step)
			_, addErr := s.AddRelay(ctx, store.CreateRelayParams{
				RelayID:        relayID,
				Name:           "relay-1",
				Hostname:       "relay-1.zhlab.test",
				TLSServerName:  "relay-1.zhlab.test",
				TCPPort:        store.DefaultRelayTCPPort,
				UDPRelayPort:   0,
				UDPSTUNPort:    store.DefaultRelayUDPSTUNPort,
				IPv4Addr:       &ip4,
				IPv6Addr:       &ip6,
				IdentityPubKey: idPub,
				NowUnix:        now + 1,
				Audit:          testAudit(store.AuditActionRelayAdd, "relay", &relayID, now+1),
			})
			s.SetFaultHookForTesting("")
			if addErr == nil {
				t.Fatalf("expected injected fault at %s", step)
			}

			if _, err := s.GetRelay(ctx, relayID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("relay leaked after %s rollback: %v", step, err)
			}
			viewAfter, _ := s.ListEnabledRelays(ctx)
			if !reflect.DeepEqual(viewAfter, viewBefore) {
				t.Fatalf("relay_map_state changed after %s rollback", step)
			}
			n1After, _ := s.GetNetwork(ctx, net1)
			n2After, _ := s.GetNetwork(ctx, net2)
			if n1After.PolicyRevision != n1Before.PolicyRevision || n2After.PolicyRevision != n2Before.PolicyRevision {
				t.Fatalf("network policy_revision changed after %s rollback", step)
			}
			outboxAfter, _ := s.ListOutboxEventsAfter(ctx, posBefore, 100)
			if len(outboxAfter) != 0 {
				t.Fatalf("outbox leaked %d rows after %s rollback", len(outboxAfter), step)
			}
			auditsAfter, _ := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
			if len(auditsAfter.Items) != len(auditsBefore.Items) {
				t.Fatalf("audit leaked after %s rollback", step)
			}
		})
	}

	// Clean add publishes to both networks and records global audit row.
	posBefore, _ := s.LatestOutboxCommitPos(ctx)
	added, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        relayID,
		Name:           "relay-1",
		Hostname:       "relay-1.zhlab.test",
		TLSServerName:  "relay-1.zhlab.test",
		TCPPort:        store.DefaultRelayTCPPort,
		UDPRelayPort:   0,
		UDPSTUNPort:    store.DefaultRelayUDPSTUNPort,
		IPv4Addr:       &ip4,
		IPv6Addr:       &ip6,
		IdentityPubKey: idPub,
		NowUnix:        now + 2,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &relayID, now+2),
	})
	if err != nil {
		t.Fatalf("AddRelay: %v", err)
	}
	if !added.Enabled || added.RemovedAt != nil || added.UDPRelayPort != 0 {
		t.Fatalf("unexpected added relay: %+v", added)
	}

	checkRevisionAndOutbox := func(wantMapRev uint64, wantNetRev uint64, prevPos int64) int64 {
		t.Helper()
		view, err := s.ListEnabledRelays(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if view.Revision != wantMapRev {
			t.Fatalf("relay map revision = %d, want %d", view.Revision, wantMapRev)
		}
		for _, nid := range []store.ID{net1, net2} {
			n, err := s.GetNetwork(ctx, nid)
			if err != nil {
				t.Fatal(err)
			}
			if n.PolicyRevision != wantNetRev {
				t.Fatalf("network %s policy_revision = %d, want %d", nid, n.PolicyRevision, wantNetRev)
			}
		}
		events, err := s.ListOutboxEventsAfter(ctx, prevPos, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 2 {
			t.Fatalf("outbox events = %d, want 2 (one per network)", len(events))
		}
		for _, ev := range events {
			if ev.ChangeKind != store.RelayMapUpdatedChangeKind || ev.PolicyRevision != wantNetRev || ev.ScopeNodeID != nil {
				t.Fatalf("unexpected relay outbox event: %+v", ev)
			}
		}
		return events[len(events)-1].CommitPos
	}
	posBefore = checkRevisionAndOutbox(1, 1, posBefore)

	// Verify duplicate name and duplicate identity key conflict cleanly.
	dupID := mustID(t)
	if _, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        dupID,
		Name:           "relay-1",
		Hostname:       "relay-2.zhlab.test",
		TLSServerName:  "relay-2.zhlab.test",
		TCPPort:        443,
		IdentityPubKey: randBytes32(t),
		NowUnix:        now + 3,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &dupID, now+3),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate relay name err = %v, want ErrConflict", err)
	}
	if _, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        dupID,
		Name:           "relay-dup-key",
		Hostname:       "relay-2.zhlab.test",
		TLSServerName:  "relay-2.zhlab.test",
		TCPPort:        443,
		IdentityPubKey: idPub,
		NowUnix:        now + 3,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &dupID, now+3),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate identity_pubkey err = %v, want ErrConflict", err)
	}

	// Update with audit failure rolls back cleanly, then clean update succeeds.
	current, err := s.GetRelay(ctx, relayID)
	if err != nil {
		t.Fatal(err)
	}
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.UpdateRelay(ctx, store.UpdateRelayParams{
		RelayID:        relayID,
		Expected:       current,
		Name:           "relay-1-renamed",
		Hostname:       "relay-1b.zhlab.test",
		TLSServerName:  "relay-1b.zhlab.test",
		TCPPort:        8443,
		UDPSTUNPort:    3478,
		IdentityPubKey: idPub,
		NowUnix:        now + 4,
		Audit:          testAudit(store.AuditActionRelayUpdate, "relay", &relayID, now+4),
	}); err == nil {
		t.Fatal("expected audit fault on UpdateRelay")
	}
	s.SetFaultHookForTesting("")
	if got, _ := s.GetRelay(ctx, relayID); got.Name != "relay-1" || got.TCPPort != 443 {
		t.Fatalf("UpdateRelay fault did not roll back: %+v", got)
	}

	updated, err := s.UpdateRelay(ctx, store.UpdateRelayParams{
		RelayID:        relayID,
		Expected:       current,
		Name:           "relay-1-renamed",
		Hostname:       "relay-1b.zhlab.test",
		TLSServerName:  "relay-1b.zhlab.test",
		TCPPort:        8443,
		UDPSTUNPort:    3478,
		IPv4Addr:       &ip4,
		IdentityPubKey: idPub,
		NowUnix:        now + 5,
		Audit:          testAudit(store.AuditActionRelayUpdate, "relay", &relayID, now+5),
	})
	if err != nil {
		t.Fatalf("UpdateRelay: %v", err)
	}
	if updated.Name != "relay-1-renamed" || updated.TCPPort != 8443 || updated.IPv6Addr != nil || !updated.Enabled {
		t.Fatalf("unexpected updated relay: %+v", updated)
	}

	// A second edit built from the state before that update is refused and changes nothing.
	if _, err := s.UpdateRelay(ctx, store.UpdateRelayParams{
		RelayID:        relayID,
		Expected:       current,
		Name:           current.Name,
		Hostname:       current.Hostname,
		TLSServerName:  current.TLSServerName,
		TCPPort:        9443,
		IdentityPubKey: idPub,
		NowUnix:        now + 5,
		Audit:          testAudit(store.AuditActionRelayUpdate, "relay", &relayID, now+5),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale UpdateRelay err = %v, want ErrConflict", err)
	}
	if byName, err := s.GetRelayByName(ctx, "relay-1-renamed"); err != nil || byName.RelayID != relayID || !byName.SameSettings(updated) {
		t.Fatalf("GetRelayByName after stale update = %+v err=%v", byName, err)
	}
	if _, err := s.GetRelayByName(ctx, "relay-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetRelayByName(old name) err = %v, want ErrNotFound", err)
	}
	posBefore = checkRevisionAndOutbox(2, 2, posBefore)

	// Disable -> omitted from GetActiveRelay and ListEnabledRelays, still in ListRelays.
	disabled, err := s.DisableRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 6,
		Audit:   testAudit(store.AuditActionRelayDisable, "relay", &relayID, now+6),
	})
	if err != nil || disabled.Enabled {
		t.Fatalf("DisableRelay: %+v err=%v", disabled, err)
	}
	posBefore = checkRevisionAndOutbox(3, 3, posBefore)
	if _, err := s.GetActiveRelay(ctx, relayID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled relay GetActiveRelay err = %v, want ErrNotFound", err)
	}
	if view, _ := s.ListEnabledRelays(ctx); len(view.Relays) != 0 {
		t.Fatalf("disabled relay appeared in ListEnabledRelays: %+v", view.Relays)
	}
	if page, _ := s.ListRelays(ctx, store.ListRelaysRequest{}); len(page.Items) != 1 {
		t.Fatalf("disabled relay missing from ListRelays: %+v", page.Items)
	}
	if _, err := s.DisableRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 7,
		Audit:   testAudit(store.AuditActionRelayDisable, "relay", &relayID, now+7),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("double disable err = %v, want ErrInvalidTransition", err)
	}

	// Re-enable -> active again.
	enabled, err := s.EnableRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 8,
		Audit:   testAudit(store.AuditActionRelayEnable, "relay", &relayID, now+8),
	})
	if err != nil || !enabled.Enabled {
		t.Fatalf("EnableRelay: %+v err=%v", enabled, err)
	}
	posBefore = checkRevisionAndOutbox(4, 4, posBefore)
	if active, err := s.GetActiveRelay(ctx, relayID); err != nil || active.IdentityPubKey != idPub {
		t.Fatalf("GetActiveRelay after enable: %+v err=%v", active, err)
	}

	// Remove with audit failure rolls back completely, then clean remove tombstones relay.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.RemoveRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 9,
		Audit:   testAudit(store.AuditActionRelayRemove, "relay", &relayID, now+9),
	}); err == nil {
		t.Fatal("expected audit fault on RemoveRelay")
	}
	s.SetFaultHookForTesting("")
	if got, _ := s.GetRelay(ctx, relayID); !got.Enabled || got.RemovedAt != nil {
		t.Fatalf("RemoveRelay fault did not roll back: %+v", got)
	}

	removed, err := s.RemoveRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 10,
		Audit:   testAudit(store.AuditActionRelayRemove, "relay", &relayID, now+10),
	})
	if err != nil || removed.Enabled || removed.RemovedAt == nil {
		t.Fatalf("RemoveRelay: %+v err=%v", removed, err)
	}
	_ = checkRevisionAndOutbox(5, 5, posBefore)

	// Removed relays must not be listed by default, nor returned by GetActiveRelay, nor editable/re-enabled.
	if page, err := s.ListRelays(ctx, store.ListRelaysRequest{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("removed relay listed by default: items=%+v err=%v", page, err)
	}
	if page, err := s.ListRelays(ctx, store.ListRelaysRequest{IncludeRemoved: true}); err != nil || len(page.Items) != 1 {
		t.Fatalf("removed relay missing with IncludeRemoved=true: items=%+v err=%v", page, err)
	}
	if _, err := s.GetActiveRelay(ctx, relayID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed relay GetActiveRelay err = %v, want ErrNotFound", err)
	}
	if _, err := s.EnableRelay(ctx, store.RelayStateParams{
		RelayID: relayID,
		NowUnix: now + 11,
		Audit:   testAudit(store.AuditActionRelayEnable, "relay", &relayID, now+11),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("enable removed relay err = %v, want ErrInvalidTransition", err)
	}
	if _, err := s.UpdateRelay(ctx, store.UpdateRelayParams{
		RelayID:        relayID,
		Expected:       current,
		Name:           "relay-resurrect",
		Hostname:       "relay-1.zhlab.test",
		TLSServerName:  "relay-1.zhlab.test",
		TCPPort:        443,
		IdentityPubKey: idPub,
		NowUnix:        now + 11,
		Audit:          testAudit(store.AuditActionRelayUpdate, "relay", &relayID, now+11),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("update removed relay err = %v, want ErrInvalidTransition", err)
	}

	// Enforce MaxEnabledRelays (16) and verify pagination + relay_id sorting.
	var addedIDs []store.ID
	for i := 0; i < store.MaxEnabledRelays; i++ {
		id := mustID(t)
		addedIDs = append(addedIDs, id)
		if _, err := s.AddRelay(ctx, store.CreateRelayParams{
			RelayID:        id,
			Name:           fmt.Sprintf("cap-%02d", i),
			Hostname:       fmt.Sprintf("cap-%02d.zhlab.test", i),
			TLSServerName:  fmt.Sprintf("cap-%02d.zhlab.test", i),
			TCPPort:        443,
			UDPSTUNPort:    3478,
			IdentityPubKey: randBytes32(t),
			NowUnix:        now + 20 + int64(i),
			Audit:          testAudit(store.AuditActionRelayAdd, "relay", &id, now+20+int64(i)),
		}); err != nil {
			t.Fatalf("AddRelay cap %d: %v", i, err)
		}
	}
	extraID := mustID(t)
	if _, err := s.AddRelay(ctx, store.CreateRelayParams{
		RelayID:        extraID,
		Name:           "cap-overflow",
		Hostname:       "overflow.zhlab.test",
		TLSServerName:  "overflow.zhlab.test",
		TCPPort:        443,
		IdentityPubKey: randBytes32(t),
		NowUnix:        now + 100,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &extraID, now+100),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("17th enabled relay err = %v, want ErrConflict", err)
	}

	p1, err := s.ListRelays(ctx, store.ListRelaysRequest{PageRequest: store.PageRequest{Limit: 10}})
	if err != nil || len(p1.Items) != 10 || p1.NextCursor == "" {
		t.Fatalf("ListRelays page 1 unexpected: len=%d cursor=%q err=%v", len(p1.Items), p1.NextCursor, err)
	}
	p2, err := s.ListRelays(ctx, store.ListRelaysRequest{PageRequest: store.PageRequest{Limit: 10, Cursor: p1.NextCursor}})
	if err != nil || len(p2.Items) != 6 || p2.NextCursor != "" {
		t.Fatalf("ListRelays page 2 unexpected: len=%d cursor=%q err=%v", len(p2.Items), p2.NextCursor, err)
	}
	_ = addedIDs

	view, err := s.ListEnabledRelays(ctx)
	if err != nil || len(view.Relays) != store.MaxEnabledRelays {
		t.Fatalf("ListEnabledRelays len = %d err=%v, want %d", len(view.Relays), err, store.MaxEnabledRelays)
	}
	for i := 1; i < len(view.Relays); i++ {
		if view.Relays[i-1].RelayID.String() >= view.Relays[i].RelayID.String() {
			t.Fatalf("ListEnabledRelays not sorted strictly by relay_id at %d", i)
		}
	}
}

func TestSQLite_RelaySigningKeysAndFeedState(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "relay_keys.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770002000)
	randKeyID := func() [store.RelayKeyIDLength]byte {
		var id [store.RelayKeyIDLength]byte
		_, _ = rand.Read(id[:])
		if id == ([store.RelayKeyIDLength]byte{}) {
			id[0] = 1
		}
		return id
	}

	k1 := randKeyID()
	k1Pub := randBytes32(t)

	// Audit fault rolls back signing key metadata and feed_revision.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err == nil {
		t.Fatal("expected audit fault on InsertPendingRelaySigningKey")
	}
	s.SetFaultHookForTesting("")
	if state, err := s.ReadRelayState(ctx, now); err != nil || state.Revision != 0 || len(state.SigningKeys) != 0 {
		t.Fatalf("state changed after key insert rollback: %+v err=%v", state, err)
	}

	// Insert K1 (initial key).
	if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k1,
		PublicKey:  k1Pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err != nil {
		t.Fatalf("insert K1: %v", err)
	}

	// Rotate to K2 (activates at now+120); K1 gets verify_until = now+120+600.
	k2 := randKeyID()
	k2Pub := randBytes32(t)
	if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k2,
		PublicKey:  k2Pub,
		CreatedAt:  now + 10,
		ActivateAt: now + 120,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+10),
	}); err != nil {
		t.Fatalf("insert K2: %v", err)
	}

	stateBeforeOverlapEnd, err := s.ReadRelayState(ctx, now+719)
	if err != nil {
		t.Fatal(err)
	}
	if stateBeforeOverlapEnd.Revision != 2 || len(stateBeforeOverlapEnd.SigningKeys) != 2 {
		t.Fatalf("expected revision=2 and 2 keys during overlap, got rev=%d len=%d", stateBeforeOverlapEnd.Revision, len(stateBeforeOverlapEnd.SigningKeys))
	}
	if stateBeforeOverlapEnd.SigningKeys[0].VerifyUntil == nil || *stateBeforeOverlapEnd.SigningKeys[0].VerifyUntil != now+720 {
		t.Fatalf("expected K1 verify_until=%d, got %+v", now+720, stateBeforeOverlapEnd.SigningKeys[0].VerifyUntil)
	}

	stateAtOverlapEnd, err := s.ReadRelayState(ctx, now+720)
	if err != nil {
		t.Fatal(err)
	}
	if len(stateAtOverlapEnd.SigningKeys) != 1 || stateAtOverlapEnd.SigningKeys[0].KeyID != k2 {
		t.Fatalf("expected only K2 after overlap expiry, got %+v", stateAtOverlapEnd.SigningKeys)
	}

	// Enforce 4 unretired key cap.
	k3 := randKeyID()
	k4 := randKeyID()
	k5 := randKeyID()
	for i, kid := range [][store.RelayKeyIDLength]byte{k3, k4} {
		if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
			KeyID:      kid,
			PublicKey:  randBytes32(t),
			CreatedAt:  now + 20 + int64(i),
			ActivateAt: now + 200 + int64(i),
			Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+20+int64(i)),
		}); err != nil {
			t.Fatalf("insert key %d: %v", i+3, err)
		}
	}
	if _, err := s.InsertPendingRelaySigningKey(ctx, store.CreateRelaySigningKeyParams{
		KeyID:      k5,
		PublicKey:  randBytes32(t),
		CreatedAt:  now + 30,
		ActivateAt: now + 300,
		Audit:      testAudit(store.AuditActionRelayKeyRotate, "relay_signing_key", nil, now+30),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("5th unretired signing key err = %v, want ErrConflict", err)
	}

	// Retire K2 with zero overlap immediately drops it from the feed.
	retired, err := s.RetireRelaySigningKey(ctx, store.RetireRelaySigningKeyParams{
		KeyID:   k2,
		NowUnix: now + 40,
		Audit:   testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, now+40),
	})
	if err != nil || retired.RetiredAt == nil || *retired.RetiredAt != now+40 {
		t.Fatalf("RetireRelaySigningKey: %+v err=%v", retired, err)
	}
	if _, err := s.RetireRelaySigningKey(ctx, store.RetireRelaySigningKeyParams{
		KeyID:   k2,
		NowUnix: now + 41,
		Audit:   testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, now+41),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("double retire err = %v, want ErrInvalidTransition", err)
	}
	stateAfterRetire, err := s.ReadRelayState(ctx, now+40)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range stateAfterRetire.SigningKeys {
		if k.KeyID == k2 {
			t.Fatal("retired key K2 still present in ReadRelayState")
		}
	}
	if len(stateAfterRetire.CompromisedKeyIDs) != 0 {
		t.Fatalf("plain retirement listed as compromised: %x", stateAfterRetire.CompromisedKeyIDs)
	}

	// A key can turn out to be compromised after its retirement.
	compromise := func(id [store.RelayKeyIDLength]byte, at int64) (*store.RelaySigningKey, error) {
		return s.RetireRelaySigningKey(ctx, store.RetireRelaySigningKeyParams{
			KeyID:       id,
			NowUnix:     at,
			Compromised: true,
			Audit:       testAudit(store.AuditActionRelayKeyRetire, "relay_signing_key", nil, at),
		})
	}
	marked, err := compromise(k2, now+50)
	if err != nil || marked.CompromisedAt == nil || *marked.CompromisedAt != now+50 || *marked.RetiredAt != now+40 {
		t.Fatalf("mark retired key compromised: %+v err=%v", marked, err)
	}
	if _, err := compromise(k2, now+51); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("second compromise err = %v, want ErrInvalidTransition", err)
	}
	// An unretired key is retired and listed in one step.
	marked, err = compromise(k3, now+52)
	if err != nil || marked.CompromisedAt == nil || marked.RetiredAt == nil || *marked.RetiredAt != now+52 {
		t.Fatalf("compromise active key: %+v err=%v", marked, err)
	}
	stateCompromised, err := s.ReadRelayState(ctx, now+52)
	if err != nil {
		t.Fatal(err)
	}
	if got := stateCompromised.CompromisedKeyIDs; len(got) != 2 || got[0] != k3 || got[1] != k2 {
		t.Fatalf("compromised keys = %x, want K3 then K2", got)
	}
	if stateCompromised.Revision != stateAfterRetire.Revision+2 {
		t.Fatalf("feed revision = %d, want %d", stateCompromised.Revision, stateAfterRetire.Revision+2)
	}
	for _, k := range stateCompromised.SigningKeys {
		if k.KeyID == k3 {
			t.Fatal("compromised K3 still present as a verification key")
		}
	}
	// The entry outlives every session the key could have opened, then leaves.
	stateLater, err := s.ReadRelayState(ctx, now+50+store.RelayCompromisedKeyRetentionSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if got := stateLater.CompromisedKeyIDs; len(got) != 1 || got[0] != k3 {
		t.Fatalf("compromised keys after retention = %x, want K3 only", got)
	}

	// ListRelaySigningKeys cursor pagination covers all 4 rows.
	kp1, err := s.ListRelaySigningKeys(ctx, store.PageRequest{Limit: 2})
	if err != nil || len(kp1.Items) != 2 || kp1.NextCursor == "" {
		t.Fatalf("ListRelaySigningKeys p1 unexpected: len=%d cursor=%q err=%v", len(kp1.Items), kp1.NextCursor, err)
	}
	kp2, err := s.ListRelaySigningKeys(ctx, store.PageRequest{Limit: 2, Cursor: kp1.NextCursor})
	if err != nil || len(kp2.Items) != 2 || kp2.NextCursor != "" {
		t.Fatalf("ListRelaySigningKeys p2 unexpected: len=%d cursor=%q err=%v", len(kp2.Items), kp2.NextCursor, err)
	}
}

func TestSQLite_RelayRevocationOnNodeLifecycleAndEnable(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "node_revoke.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770003000)
	netID, enroll := setupRelayTestNetwork(t, s, now)
	nDisable := enroll(2, "n-disable")
	nExpire := enroll(3, "n-expire")
	nRemove := enroll(4, "n-remove")

	// Forced audit failure on disable rolls back both node state and revocation row.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    nDisable,
		ToState:   store.NodeStateDisabled,
		NowUnix:   now + 10,
		Audit:     testAudit("node.disable", "node", &nDisable, now+10),
	}); err == nil {
		t.Fatal("expected audit fault on disable")
	}
	s.SetFaultHookForTesting("")
	if state, err := s.ReadRelayState(ctx, now+10); err != nil || len(state.Revocations) != 0 || state.Revision != 0 {
		t.Fatalf("revocation leaked after disable rollback: %+v err=%v", state, err)
	}

	// Disable, re-enable, expire, remove.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: nDisable, ToState: store.NodeStateDisabled, NowUnix: now + 10,
		Audit: testAudit("node.disable", "node", &nDisable, now+10),
	}); err != nil {
		t.Fatal(err)
	}
	// Enabling again MUST NOT delete the revocation entry.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: nDisable, ToState: store.NodeStateActive, NowUnix: now + 20,
		Audit: testAudit("node.enable", "node", &nDisable, now+20),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: nExpire, ToState: store.NodeStateExpired, NowUnix: now + 30,
		Audit: testAudit("node.expire", "node", &nExpire, now+30),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: nRemove, ToState: store.NodeStateRemoved, NowUnix: now + 40,
		Audit: testAudit("node.remove", "node", &nRemove, now+40),
	}); err != nil {
		t.Fatal(err)
	}

	state, err := s.ReadRelayState(ctx, now+50)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Revocations) != 3 || state.Revision != 3 {
		t.Fatalf("revocations = %d rev=%d, want 3 and 3", len(state.Revocations), state.Revision)
	}
	wantReasons := map[store.ID]store.RelayRevocationReason{
		nDisable: store.RelayRevocationNodeDisabled,
		nExpire:  store.RelayRevocationNodeExpired,
		nRemove:  store.RelayRevocationNodeRemoved,
	}
	wantCutoffs := map[store.ID]int64{
		nDisable: now + 10,
		nExpire:  now + 30,
		nRemove:  now + 40,
	}
	for _, r := range state.Revocations {
		if r.NetworkID != netID || r.Reason != wantReasons[r.NodeID] || r.RevokedBeforeUnixS != wantCutoffs[r.NodeID] {
			t.Fatalf("unexpected revocation entry: %+v", r)
		}
		if r.ExpiresAt != r.RevokedBeforeUnixS+store.RelayRevocationRetentionSeconds {
			t.Fatalf("unexpected revocation expiry: %+v", r)
		}
	}
}

func TestSQLite_RelayRevocationOverflow(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "revoke_overflow.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	base := int64(1770010000)
	netID, enroll := setupRelayTestNetwork(t, s, base)
	newNode := enroll(2, "overflow-node")

	// Seed 4096 revocation rows with distinct timestamps base..base+4095.
	db := s.RawDBForTesting()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO relay_revocations (revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, 'node_disabled', ?)`,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	for i := 0; i < store.MaxRelayRevocations; i++ {
		revID := mustID(t)
		nodeID := mustID(t)
		ts := base + int64(i)
		if _, err := stmt.ExecContext(ctx, revID[:], netID[:], nodeID[:], ts, ts+store.RelayRevocationRetentionSeconds, ts); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Disabling one more node overflows 4096: cutoff must rise to cover the oldest row (base),
	// oldest row is deleted, and total rows remain <= 4096.
	disableAt := base + 10000
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    newNode,
		ToState:   store.NodeStateDisabled,
		NowUnix:   disableAt,
		Audit:     testAudit("node.disable", "node", &newNode, disableAt),
	}); err != nil {
		t.Fatalf("TransitionNodeState overflow: %v", err)
	}

	state, err := s.ReadRelayState(ctx, disableAt)
	if err != nil {
		t.Fatal(err)
	}
	if state.RevokedBeforeUnixS == nil || *state.RevokedBeforeUnixS != base {
		t.Fatalf("overflow cutoff = %v, want %d", state.RevokedBeforeUnixS, base)
	}
	if len(state.Revocations) != store.MaxRelayRevocations {
		t.Fatalf("revocations len after overflow = %d, want %d", len(state.Revocations), store.MaxRelayRevocations)
	}
	foundNew := false
	for _, r := range state.Revocations {
		if r.RevokedBeforeUnixS <= base {
			t.Fatalf("replaced revocation row survived overflow: %+v", r)
		}
		if r.NodeID == newNode && r.RevokedBeforeUnixS == disableAt {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatal("new revocation row missing after overflow")
	}
}

func TestSQLite_RelayRevocationPrune(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "revoke_prune.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770020000)
	netID := mustID(t)
	db := s.RawDBForTesting()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO relay_revocations (revocation_id, network_id, node_id, revoked_before_unix_s, expires_at, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, 'node_disabled', ?)`,
	)
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	insert := func(expiresAt int64) {
		revID := mustID(t)
		nodeID := mustID(t)
		if _, err := stmt.ExecContext(ctx, revID[:], netID[:], nodeID[:], expiresAt-86400, expiresAt, expiresAt-86400); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	// 1500 strictly expired (expires_at < now - 30).
	for i := 0; i < 1500; i++ {
		insert(now - store.MaxRelayTokenClockSkewSeconds - 1 - int64(i%10))
	}
	// 1 boundary row exactly at now - 30 (MUST be kept: pruning is strictly after expires_at + MaxClockSkew).
	insert(now - store.MaxRelayTokenClockSkewSeconds)
	// 9 unexpired rows.
	for i := 0; i < 9; i++ {
		insert(now + 100 + int64(i))
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Single batch cap is 1000.
	n1, err := s.PruneExpiredRelayRevocations(ctx, now, 1000)
	if err != nil || n1 != 1000 {
		t.Fatalf("first prune batch = %d (err=%v), want 1000", n1, err)
	}
	// Remaining 500 pruned when passing larger total limit.
	n2, err := s.PruneExpiredRelayRevocations(ctx, now, 2500)
	if err != nil || n2 != 500 {
		t.Fatalf("second prune pass = %d (err=%v), want 500", n2, err)
	}

	var remaining int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_revocations`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 10 {
		t.Fatalf("remaining revocations = %d, want 10 (1 boundary + 9 live)", remaining)
	}
}

func TestSQLite_RelayTokenEligibility(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "token_elig.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1770030000)
	netA, enrollA := setupRelayTestNetwork(t, s, now)
	netB, enrollB := setupRelayTestNetworkNamed(t, s, now, "elig-net-b", "100.64.99.0/24", "fd12:3456:0099::/48")

	n1 := enrollA(2, "a1")
	n2 := enrollA(3, "a2")
	n3 := enrollA(4, "a3")
	nOther := enrollB(2, "b1")

	rec1, _ := s.GetNode(ctx, netA, n1)
	rec2, _ := s.GetNode(ctx, netA, n2)

	// Ungranted pair refused.
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n2, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ungranted lookup err = %v, want ErrNotFound", err)
	}
	// Self lookup refused.
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n1, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("self lookup err = %v, want ErrNotFound", err)
	}
	// Cross-network lookup refused (both from netA and from netB).
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, nOther, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-network lookup (netA) err = %v, want ErrNotFound", err)
	}
	if _, err := s.LookupRelayTokenEligibility(ctx, netB, n1, nOther, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-network lookup (netB) err = %v, want ErrNotFound", err)
	}

	// Grant n1 -> n2 only.
	gid := mustID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netA,
		SourceNodeID: n1,
		DestNodeID:   n2,
		CreatedAt:    now,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        testAudit("grant.create", "echo_grant", &gid, now),
	}); err != nil {
		t.Fatal(err)
	}

	// Forward direction allowed.
	elFwd, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n2, now)
	if err != nil {
		t.Fatalf("forward eligibility: %v", err)
	}
	if elFwd.NetworkID != netA || elFwd.SourceNodeID != n1 || elFwd.DestNodeID != n2 ||
		elFwd.SourceNodePubKey != rec1.ActiveKey.NodePubKey || elFwd.DestNodePubKey != rec2.ActiveKey.NodePubKey ||
		elFwd.SourceKeyExpires != rec1.ActiveKey.ExpiresAt || elFwd.DestKeyExpires != rec2.ActiveKey.ExpiresAt {
		t.Fatalf("unexpected forward eligibility: %+v", elFwd)
	}

	// Reverse direction allowed (grant in either direction permits WireGuard packets; ADR-029).
	elRev, err := s.LookupRelayTokenEligibility(ctx, netA, n2, n1, now)
	if err != nil {
		t.Fatalf("reverse eligibility: %v", err)
	}
	if elRev.SourceNodePubKey != rec2.ActiveKey.NodePubKey || elRev.DestNodePubKey != rec1.ActiveKey.NodePubKey {
		t.Fatalf("unexpected reverse eligibility: %+v", elRev)
	}

	// Ungranted third node in same network refused.
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n3, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ungranted third node lookup err = %v, want ErrNotFound", err)
	}

	// 5-minute ADR-045 margin boundary: expires_at - 300 > now.
	atMargin := rec1.ActiveKey.ExpiresAt - store.RelayKeyExpiryMarginSeconds
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n2, atMargin-1); err != nil {
		t.Fatalf("1s before margin refused: %v", err)
	}
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n2, atMargin); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("at 5m margin err = %v, want ErrNotFound", err)
	}

	// Disabled peer refused.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netA, NodeID: n2, ToState: store.NodeStateDisabled, NowUnix: now + 5,
		Audit: testAudit("node.disable", "node", &n2, now+5),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n1, n2, now+5); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled dest lookup err = %v, want ErrNotFound", err)
	}
	if _, err := s.LookupRelayTokenEligibility(ctx, netA, n2, n1, now+5); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("disabled source lookup err = %v, want ErrNotFound", err)
	}
}

func TestSQLite_RelayValidation(t *testing.T) {
	now := int64(1770040000)
	rid := mustID(t)
	idPub := randBytes32(t)
	base := store.CreateRelayParams{
		RelayID:        rid,
		Name:           "relay-ok",
		Hostname:       "relay-1.zhlab.test",
		TLSServerName:  "relay-1.zhlab.test",
		TCPPort:        443,
		UDPRelayPort:   0,
		UDPSTUNPort:    3478,
		IdentityPubKey: idPub,
		NowUnix:        now,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &rid, now),
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid relay rejected: %v", err)
	}

	badName := base
	badName.Name = rid.String()
	if err := badName.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("UUID-shaped name err = %v, want ErrInvalidInput", err)
	}
	badUDP := base
	badUDP.UDPRelayPort = 3479
	if err := badUDP.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("nonzero udp_relay_port err = %v, want ErrInvalidInput", err)
	}
	badTCP := base
	badTCP.TCPPort = 0
	if err := badTCP.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("zero tcp_port err = %v, want ErrInvalidInput", err)
	}
	badHost := base
	badHost.Hostname = "https://relay.zhlab.test:443"
	if err := badHost.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("URL hostname err = %v, want ErrInvalidInput", err)
	}
	v4Zero := [4]byte{0, 0, 0, 0}
	badIPv4 := base
	badIPv4.IPv4Addr = &v4Zero
	if err := badIPv4.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("unspecified ipv4 err = %v, want ErrInvalidInput", err)
	}
	v6Mapped := [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 1}
	badIPv6 := base
	badIPv6.IPv6Addr = &v6Mapped
	if err := badIPv6.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("4-in-6 ipv6 err = %v, want ErrInvalidInput", err)
	}
	badKey := base
	badKey.IdentityPubKey = [32]byte{}
	if err := badKey.Validate(); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("zero identity_pubkey err = %v, want ErrInvalidInput", err)
	}
}

func setupRelayTestNetwork(t *testing.T, s *sqlite.Store, now int64) (store.ID, func(octet byte, name string) store.ID) {
	t.Helper()
	return setupRelayTestNetworkNamed(t, s, now, "relay-test-net", "100.64.88.0/24", "fd12:3456:0088::/48")
}

func setupRelayTestNetworkNamed(t *testing.T, s *sqlite.Store, now int64, netName, v4Prefix, v6Prefix string) (store.ID, func(octet byte, name string) store.ID) {
	t.Helper()
	ctx := context.Background()
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             netName,
		IPv4Prefix:       v4Prefix,
		IPv6ULAPrefix:    v6Prefix,
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit(store.AuditActionNetworkCreate, "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork(%s): %v", netName, err)
	}
	pepper := randBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	cid := mustID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           testAudit("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}
	var base4 [4]byte
	_, _ = fmt.Sscanf(v4Prefix, "%d.%d.%d.", &base4[0], &base4[1], &base4[2])
	enroll := func(octet byte, name string) store.ID {
		t.Helper()
		ip4 := [4]byte{base4[0], base4[1], base4[2], octet}
		var ip6 [16]byte
		ip6[0], ip6[1], ip6[14], ip6[15] = 0xfd, 0x12, base4[2], octet
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte(netName + "-" + name),
			MachinePubKey:  randBytes32(t),
			NodePubKey:     randBytes32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			StaticIPv4:     &ip4,
			StaticIPv6:     &ip6,
			NowUnix:        now,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          testAudit("node.enroll", "node", nil, now),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}
	return netID, enroll
}
