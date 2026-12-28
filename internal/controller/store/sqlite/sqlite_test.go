package sqlite_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	moderncsqlite "modernc.org/sqlite"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/store/storetest"
)

func TestConformance(t *testing.T) {
	storetest.RunConformance(t, func(t *testing.T) (store.Repository, func(t *testing.T) store.Repository) {
		t.Helper()
		dbPath := filepath.Join(t.TempDir(), "controller.db")
		ctx := context.Background()
		repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		reopen := func(t *testing.T) store.Repository {
			t.Helper()
			r, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
			if err != nil {
				t.Fatalf("reopen sqlite.Open: %v", err)
			}
			return r
		}
		return repo, reopen
	})
}

func TestOpen_ADR061PragmasVerifiedPerPoolConnection(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pragmas.db")
	s, err := sqlite.Open(ctx, sqlite.Config{
		Path:         dbPath,
		MaxOpenConns: 4,
		MaxIdleConns: 4,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Hold 4 simultaneous connections from the pool and verify all four ADR-061
	// settings on every connection.
	db := s.RawDBForTesting()
	conns := make([]*sql.Conn, 4)
	for i := range conns {
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatalf("db.Conn(%d): %v", i, err)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	for i, c := range conns {
		var fk, busy, syncMode int
		var journal string
		if err := c.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
			t.Fatalf("conn %d foreign_keys: %v", i, err)
		}
		if err := c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
			t.Fatalf("conn %d busy_timeout: %v", i, err)
		}
		if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
			t.Fatalf("conn %d journal_mode: %v", i, err)
		}
		if err := c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&syncMode); err != nil {
			t.Fatalf("conn %d synchronous: %v", i, err)
		}
		if fk != 1 {
			t.Fatalf("conn %d foreign_keys = %d, want 1", i, fk)
		}
		if busy != 5000 {
			t.Fatalf("conn %d busy_timeout = %d, want 5000", i, busy)
		}
		if !strings.EqualFold(journal, "wal") {
			t.Fatalf("conn %d journal_mode = %q, want wal", i, journal)
		}
		if syncMode != 2 {
			t.Fatalf("conn %d synchronous = %d (FULL=2), want 2", i, syncMode)
		}
	}
}

func TestSQLite_ForeignKeysAndDeleteRestrict(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fk.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700020000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "fk-net",
		IPv4Prefix:       "100.64.200.0/24",
		IPv6ULAPrefix:    "fd12:3456:0200::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	// Dangling network_id in preauth_credentials must be rejected by FK.
	danglingNet := mustID(t)
	pepper := randBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	credID := mustID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       danglingNet,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           testAudit("preauth_key.create", "preauth_credential", &credID, now),
	}); !errors.Is(err, store.ErrForeignKey) {
		t.Fatalf("dangling network FK err = %v, want ErrForeignKey", err)
	}

	// Create valid credential and enroll node, then verify DeleteNetwork is restricted by FK.
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           testAudit("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	ip4 := [4]byte{100, 64, 200, 2}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, 2
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("fk-op"),
		MachinePubKey:  randBytes32(t),
		NodePubKey:     randBytes32(t),
		NodeName:       "fk-node",
		PresentedToken: tok,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          testAudit("node.enroll", "node", nil, now+1),
	}); err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}

	if err := s.DeleteNetwork(ctx, store.DeleteNetworkParams{
		NetworkID: netID,
		Audit:     testAudit("network.delete", "network", &netID, now+2),
	}); !errors.Is(err, store.ErrForeignKey) {
		t.Fatalf("DeleteNetwork with dependents err = %v, want ErrForeignKey", err)
	}
}

func TestSQLite_DirtyAndIncompatibleMigrationsRefused(t *testing.T) {
	ctx := context.Background()

	t.Run("DirtyIsAppliedZero", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "dirty.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("initial Open: %v", err)
		}
		db := s.RawDBForTesting()
		if _, err := db.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (3, 0)"); err != nil {
			t.Fatalf("inject dirty row: %v", err)
		}
		_ = s.Close()

		_, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if !errors.Is(openErr, store.ErrDirtyMigration) {
			t.Fatalf("Open on dirty migration err = %v, want ErrDirtyMigration", openErr)
		}

		// Verify startup did NOT clear or modify the dirty row.
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("raw sql.Open: %v", err)
		}
		defer func() { _ = raw.Close() }()
		var count int
		if err := raw.QueryRowContext(ctx, "SELECT COUNT(*) FROM goose_db_version WHERE version_id = 3 AND is_applied = 0").Scan(&count); err != nil {
			t.Fatalf("verify dirty row preserved: %v", err)
		}
		if count != 1 {
			t.Fatalf("dirty row count = %d, want 1 (must never auto-clear)", count)
		}
	})

	t.Run("NewerSchemaVersionRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "newer.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("initial Open: %v", err)
		}
		db := s.RawDBForTesting()
		if _, err := db.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (999, 1)"); err != nil {
			t.Fatalf("inject newer version: %v", err)
		}
		_ = s.Close()

		if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooNew) {
			t.Fatalf("Open on newer schema err = %v, want ErrSchemaTooNew", openErr)
		}
	})

	t.Run("FailingSQLMigrationRollsBack", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "fail_sql.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("initial Open: %v", err)
		}
		_ = s.Close()

		badFS := fstest.MapFS{
			"00001_p1_schema.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00002_installation.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00003_audit_events_retain_deleted_network.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00004_node_endpoint.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00005_unique_node_names.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00006_history_epoch.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00007_node_address_reservations.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00008_relays.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00009_accounts.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00010_sessions.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00011_management_replays.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00012_policy_revisions.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00013_node_netmap_filter.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00014_owners_and_tags.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00015_join_requests.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00016_dns.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00017_api_tokens.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00018_subnet_routes.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00019_exit_nodes.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nSELECT 1;\n"),
			},
			"00020_bad.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nCREATE TABLE should_rollback (id INTEGER PRIMARY KEY);\nTHIS IS INVALID SQL;\n"),
			},
		}
		if _, openErr := sqlite.OpenWithMigrationsForTesting(ctx, sqlite.Config{Path: dbPath}, badFS); openErr == nil {
			t.Fatal("expected failing SQL migration to fail startup")
		}

		// ADR-036: the failing migration must roll back its DDL and version insert completely.
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("raw sql.Open: %v", err)
		}
		defer func() { _ = raw.Close() }()
		var tableCount int
		if err := raw.QueryRowContext(ctx, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='should_rollback'").Scan(&tableCount); err != nil {
			t.Fatalf("check table rollback: %v", err)
		}
		if tableCount != 0 {
			t.Fatalf("should_rollback table exists after failed migration")
		}
		var badCount int
		if err := raw.QueryRowContext(ctx, "SELECT COUNT(*) FROM goose_db_version WHERE version_id = 20").Scan(&badCount); err != nil {
			t.Fatalf("check version 20 rollback: %v", err)
		}
		if badCount != 0 {
			t.Fatalf("goose_db_version retained version 20 row after failed migration: count=%d", badCount)
		}
	})

	t.Run("MissingTableSchemaValidationFails", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing_table.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("initial Open: %v", err)
		}
		db := s.RawDBForTesting()
		if _, err := db.ExecContext(ctx, "DROP TABLE echo_grants"); err != nil {
			t.Fatalf("drop table: %v", err)
		}
		_ = s.Close()

		if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); openErr == nil {
			t.Fatal("expected schema validation failure when required table is missing")
		}
	})

	t.Run("ConcurrentOpenGooseLocking", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "concurrent_open.db")
		const openers = 6
		var wg sync.WaitGroup
		errs := make(chan error, openers)
		start := make(chan struct{})
		for i := 0; i < openers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				st, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
				if err != nil {
					errs <- err
					return
				}
				_ = st.Close()
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent sqlite.Open failed: %v", err)
		}
	})
}

func TestSQLite_PolicyRevisionExhaustion(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "rev_exhaust.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700030000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "rev-max-net",
		IPv4Prefix:       "100.64.210.0/24",
		IPv6ULAPrefix:    "fd12:3456:0210::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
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

	enrollNode := func(octet byte, name string) store.ID {
		ip4 := [4]byte{100, 64, 210, octet}
		var ip6 [16]byte
		ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, octet
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte("rev-" + name),
			MachinePubKey:  randBytes32(t),
			NodePubKey:     randBytes32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			StaticIPv4:     &ip4,
			StaticIPv6:     &ip6,
			NowUnix:        now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          testAudit("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	nA := enrollNode(2, "a")
	nB := enrollNode(3, "b")

	// Set policy_revision = 2^63-1 (math.MaxInt64).
	if _, err := s.RawDBForTesting().ExecContext(ctx, "UPDATE networks SET policy_revision = ? WHERE network_id = ?", int64(math.MaxInt64), netID[:]); err != nil {
		t.Fatalf("set max policy_revision: %v", err)
	}

	auditsBefore, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}

	gid := mustID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netID,
		SourceNodeID: nA,
		DestNodeID:   nB,
		CreatedAt:    now + 2,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        testAudit("grant.create", "echo_grant", &gid, now+2),
	}); !errors.Is(err, store.ErrRevisionExhausted) {
		t.Fatalf("CreateEchoGrant at max revision err = %v, want ErrRevisionExhausted", err)
	}

	// Verify zero domain, grant, audit, or revision change occurred.
	grants, err := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListEchoGrants: %v", err)
	}
	if len(grants.Items) != 0 {
		t.Fatalf("expected 0 echo grants after revision exhaustion, got %d", len(grants.Items))
	}
	auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents after: %v", err)
	}
	if len(auditsAfter.Items) != len(auditsBefore.Items) {
		t.Fatalf("audit count changed on revision exhaustion")
	}

	// Restore valid policy_revision, then exhaust netmap_outbox AUTOINCREMENT sequence (2^63-1).
	if _, err := s.RawDBForTesting().ExecContext(ctx, "UPDATE networks SET policy_revision = 5 WHERE network_id = ?", netID[:]); err != nil {
		t.Fatalf("restore policy_revision: %v", err)
	}
	if _, err := s.RawDBForTesting().ExecContext(ctx, "UPDATE sqlite_sequence SET seq = ? WHERE name = 'netmap_outbox'", int64(math.MaxInt64)); err != nil {
		t.Fatalf("set max sqlite_sequence: %v", err)
	}
	gid2 := mustID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid2,
		NetworkID:    netID,
		SourceNodeID: nA,
		DestNodeID:   nB,
		CreatedAt:    now + 3,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        testAudit("grant.create", "echo_grant", &gid2, now+3),
	}); !errors.Is(err, store.ErrOutboxExhausted) {
		t.Fatalf("CreateEchoGrant at max outbox seq err = %v, want ErrOutboxExhausted", err)
	}
	grantsAfterOutbox, err := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListEchoGrants after outbox exhaustion: %v", err)
	}
	if len(grantsAfterOutbox.Items) != 0 {
		t.Fatalf("expected 0 echo grants after outbox exhaustion")
	}
	netAfterOutbox, err := s.GetNetwork(ctx, netID)
	if err != nil {
		t.Fatalf("GetNetwork after outbox exhaustion: %v", err)
	}
	if netAfterOutbox.PolicyRevision != 5 {
		t.Fatalf("policy_revision changed on outbox exhaustion: got %d, want 5", netAfterOutbox.PolicyRevision)
	}
}

func TestSQLite_FaultInjectionAtomicRollback(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "faults.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700040000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "fault-net",
		IPv4Prefix:       "100.64.220.0/24",
		IPv6ULAPrefix:    "fd12:3456:0220::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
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

	enrollNode := func(octet byte, name string) store.ID {
		ip4 := [4]byte{100, 64, 220, octet}
		var ip6 [16]byte
		ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, octet
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte("flt-" + name),
			MachinePubKey:  randBytes32(t),
			NodePubKey:     randBytes32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			StaticIPv4:     &ip4,
			StaticIPv6:     &ip6,
			NowUnix:        now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          testAudit("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	nA := enrollNode(2, "a")
	nB := enrollNode(3, "b")

	for _, step := range []sqlite.FaultStep{
		sqlite.FaultRevisionBump,
		sqlite.FaultAuditInsert,
		sqlite.FaultOutboxInsert,
		sqlite.FaultCommit,
	} {
		t.Run("CreateEchoGrant_"+string(step), func(t *testing.T) {
			netBefore, err := s.GetNetwork(ctx, netID)
			if err != nil {
				t.Fatalf("GetNetwork: %v", err)
			}
			auditsBefore, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents: %v", err)
			}
			snapBefore, err := s.ReadNetworkSnapshotForNode(ctx, netID, nA)
			if err != nil {
				t.Fatalf("ReadNetworkSnapshotForNode: %v", err)
			}

			s.SetFaultHookForTesting(step)
			gid := mustID(t)
			_, grantErr := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
				GrantID:      gid,
				NetworkID:    netID,
				SourceNodeID: nA,
				DestNodeID:   nB,
				CreatedAt:    now + 5,
				CreatedBy:    "cli:zedhub-controller-admin",
				Audit:        testAudit("grant.create", "echo_grant", &gid, now+5),
			})
			s.SetFaultHookForTesting("")
			if grantErr == nil {
				t.Fatalf("expected injected fault at %s", step)
			}

			netAfter, err := s.GetNetwork(ctx, netID)
			if err != nil {
				t.Fatalf("GetNetwork after rollback: %v", err)
			}
			if !reflect.DeepEqual(netAfter, netBefore) {
				t.Fatalf("network changed on rollback at %s", step)
			}
			grantsAfter, err := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListEchoGrants after rollback: %v", err)
			}
			if len(grantsAfter.Items) != 0 {
				t.Fatalf("echo_grants not rolled back at %s", step)
			}
			auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents after rollback: %v", err)
			}
			if !reflect.DeepEqual(auditsAfter, auditsBefore) {
				t.Fatalf("audit_events changed on rollback at %s", step)
			}
			outboxAfter, err := s.ListOutboxAfter(ctx, netID, snapBefore.HighWaterCommitPos, 100)
			if err != nil {
				t.Fatalf("ListOutboxAfter rollback: %v", err)
			}
			if len(outboxAfter) != 0 {
				t.Fatalf("netmap_outbox changed on rollback at %s", step)
			}
		})
	}

	// Create valid grant, then inject faults on DeleteEchoGrant.
	gid := mustID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netID,
		SourceNodeID: nA,
		DestNodeID:   nB,
		CreatedAt:    now + 10,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        testAudit("grant.create", "echo_grant", &gid, now+10),
	}); err != nil {
		t.Fatalf("CreateEchoGrant: %v", err)
	}

	for _, step := range []sqlite.FaultStep{
		sqlite.FaultRevisionBump,
		sqlite.FaultAuditInsert,
		sqlite.FaultOutboxInsert,
		sqlite.FaultCommit,
	} {
		t.Run("DeleteEchoGrant_"+string(step), func(t *testing.T) {
			netBefore, err := s.GetNetwork(ctx, netID)
			if err != nil {
				t.Fatalf("GetNetwork before delete: %v", err)
			}
			grantsBefore, err := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListEchoGrants before delete: %v", err)
			}
			auditsBefore, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents before delete: %v", err)
			}
			snapBefore, err := s.ReadNetworkSnapshotForNode(ctx, netID, nA)
			if err != nil {
				t.Fatalf("ReadNetworkSnapshotForNode before delete: %v", err)
			}

			s.SetFaultHookForTesting(step)
			delErr := s.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
				NetworkID:    netID,
				SourceNodeID: nA,
				DestNodeID:   nB,
				NowUnix:      now + 11,
				Audit:        testAudit("grant.revoke", "echo_grant", &gid, now+11),
			})
			s.SetFaultHookForTesting("")
			if delErr == nil {
				t.Fatalf("expected injected fault at %s", step)
			}

			netAfter, err := s.GetNetwork(ctx, netID)
			if err != nil {
				t.Fatalf("GetNetwork after delete rollback: %v", err)
			}
			if !reflect.DeepEqual(netAfter, netBefore) {
				t.Fatalf("network changed on delete rollback at %s", step)
			}
			grantsAfter, err := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListEchoGrants after delete rollback: %v", err)
			}
			if !reflect.DeepEqual(grantsAfter, grantsBefore) {
				t.Fatalf("echo_grants delete was not rolled back at %s", step)
			}
			auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if err != nil {
				t.Fatalf("ListAuditEvents after delete rollback: %v", err)
			}
			if !reflect.DeepEqual(auditsAfter, auditsBefore) {
				t.Fatalf("audit_events changed on delete rollback at %s", step)
			}
			outboxAfter, err := s.ListOutboxAfter(ctx, netID, snapBefore.HighWaterCommitPos, 100)
			if err != nil {
				t.Fatalf("ListOutboxAfter delete rollback: %v", err)
			}
			if len(outboxAfter) != 0 {
				t.Fatalf("netmap_outbox changed on delete rollback at %s", step)
			}
		})
	}
}

func TestSQLite_ImmediateWriteContentionSerializes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dbPath := filepath.Join(t.TempDir(), "immediate.db")
	s, err := sqlite.Open(ctx, sqlite.Config{
		Path:         dbPath,
		MaxOpenConns: 2,
		MaxIdleConns: 2,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// P1-01/ADR-061: observe the worker acquiring the other pool connection
	// before releasing the write lock; elapsed time alone cannot prove contention.
	db := s.RawDBForTesting()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	defer func() {
		_, _ = c.ExecContext(context.Background(), "ROLLBACK")
		_ = c.Close()
	}()
	// Pre-open the other connection so InUse observes acquisition rather than
	// connection initialization, which itself can access the database (ADR-061).
	warm, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("warm worker connection: %v", err)
	}
	if err := warm.Close(); err != nil {
		t.Fatalf("return worker connection: %v", err)
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = c.Close()
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}

	netID := mustID(t)
	done := make(chan error, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_, createErr := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        netID,
			Name:             "contended-net",
			IPv4Prefix:       "100.64.230.0/24",
			IPv6ULAPrefix:    "fd12:3456:0230::/48",
			NodeKeyLifetimeS: 86400,
			NowUnix:          1700050000,
			Audit:            testAudit("network.create", "network", &netID, 1700050000),
		})
		done <- createErr
	}()
	defer func() {
		// P1-01: release the holder before joining, including Fatal paths.
		_, _ = c.ExecContext(context.Background(), "ROLLBACK")
		_ = c.Close()
		cancel()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			t.Error("contended worker did not exit after holder release and cancellation")
		}
	}()

	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for db.Stats().InUse != 2 {
		select {
		case err := <-done:
			t.Fatalf("worker returned before lock release: %v", err)
		case <-ctx.Done():
			t.Fatalf("worker did not acquire a connection: %v", ctx.Err())
		case <-poll.C:
		}
	}
	select {
	case err := <-done:
		t.Fatalf("worker returned while holder retained write lock: %v", err)
	default:
	}
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		t.Fatalf("COMMIT holder: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("contended CreateNetwork failed: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("worker did not finish after lock release: %v", ctx.Err())
	}
	if _, err := s.GetNetwork(ctx, netID); err != nil {
		t.Fatalf("contended network was not committed: %v", err)
	}
}

func TestSQLite_UpgradeFromV1PreservesData(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v1.db")

	v1SQL, err := os.ReadFile(filepath.Join("migrations", "00001_p1_schema.sql"))
	if err != nil {
		t.Fatalf("read v1 migration: %v", err)
	}
	v1FS := fstest.MapFS{
		"00001_p1_schema.sql": &fstest.MapFile{Data: v1SQL},
	}

	// Open with v1 only (note: OpenWithMigrationsForTesting runs validatePostMigrationDB;
	// so seed a v1 DB by applying only migration 1 via a raw Goose up or SQLite open).
	// Wait: validatePostMigrationDB checks requiredApplicationTables; let's create the v1 DB
	// directly with v1SQL + goose_db_version(0 and 1) to simulate an authentic v1 database
	// created before migration 2 existed.
	_ = v1FS
	raw, err := sql.Open("sqlite", dbPath+"?_txlock=immediate&_error_rc=1")
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	if _, err := raw.ExecContext(ctx, "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;"); err != nil {
		_ = raw.Close()
		t.Fatalf("set v1 pragmas: %v", err)
	}
	if _, err := raw.ExecContext(ctx, `
		CREATE TABLE goose_db_version (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			version_id INTEGER NOT NULL,
			is_applied INTEGER NOT NULL,
			tstamp TIMESTAMP DEFAULT (datetime('now'))
		);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (1, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatalf("create v1 goose_db_version: %v", err)
	}
	if _, err := raw.ExecContext(ctx, string(v1SQL)); err != nil {
		_ = raw.Close()
		t.Fatalf("exec v1 schema: %v", err)
	}

	// Insert v1 domain data (network, credential, node, audit, outbox).
	now := int64(1700060000)
	netID := mustID(t)
	credID := mustID(t)
	nodeID := mustID(t)
	keyID := mustID(t)
	allocID := mustID(t)
	eventID := mustID(t)
	mPub := randBytes32(t)
	nPub := randBytes32(t)
	salt := randBytes32(t)
	tag := randBytes32(t)
	ver := randBytes32(t)
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
		 VALUES (?, 'v1-net', '100.64.240.0/24', 'fd12:3456:0240::/48', 0, 86400, 1, ?, ?)`,
		netID[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 network: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO preauth_credentials (credential_id, network_id, verifier_version, salt, lookup_tag, verifier, reusable, use_count, created_at, expires_at, created_by)
		 VALUES (?, ?, 1, ?, ?, ?, 1, 1, ?, ?, 'cli:zedhub-controller-admin')`,
		credID[:], netID[:], salt[:], tag[:], ver[:], now, now+3600,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 credential: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, created_at, updated_at, removed_at)
		 VALUES (?, ?, ?, 'active', 'v1-node', ?, ?, NULL)`,
		nodeID[:], netID[:], mPub[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 node: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO node_public_keys (key_id, network_id, node_id, node_pubkey, disco_pubkey, created_at, expires_at, superseded_at)
		 VALUES (?, ?, ?, ?, NULL, ?, ?, NULL)`,
		keyID[:], netID[:], nodeID[:], nPub[:], now, now+86400,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 key: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO address_allocations (allocation_id, network_id, node_id, ipv4, ipv6, allocated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		allocID[:], netID[:], nodeID[:], []byte{100, 64, 240, 2}, []byte{0xfd, 0x12, 0x34, 0x56, 0x02, 0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 allocation: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO audit_events (event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at)
		 VALUES (?, ?, 'cli:zedhub-controller-admin', 'network.create', 'network', ?, 'success', '{}', ?)`,
		eventID[:], netID[:], netID[:], now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 audit: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO netmap_outbox (network_id, policy_revision, scope_node_id, change_kind, committed_at)
		 VALUES (?, 1, ?, 'node.enrolled', ?)`,
		netID[:], nodeID[:], now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v1 outbox: %v", err)
	}
	_ = raw.Close()

	// Upgrade by opening normally with embedded migrations (v1 -> v8).
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open upgrade v1->v11: %v", err)
	}
	defer func() { _ = s.Close() }()

	schemaVer, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if schemaVer != 19 {
		t.Fatalf("SchemaVersion = %d, want 19", schemaVer)
	}
	// ADR-142: upgrading a populated database backfills durable reservations.
	var reservations int
	if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT count(*) FROM node_address_reservations r JOIN address_allocations a ON r.node_id = a.node_id AND r.network_id = a.network_id AND r.ipv4 = a.ipv4 AND r.ipv6 = a.ipv6`).Scan(&reservations); err != nil || reservations != 1 {
		t.Fatalf("upgraded reservations = %d, %v", reservations, err)
	}

	// Verify all v1 data survived upgrade intact.
	netGot, err := s.GetNetwork(ctx, netID)
	if err != nil {
		t.Fatalf("GetNetwork after upgrade: %v", err)
	}
	if netGot.Name != "v1-net" || netGot.PolicyRevision != 1 {
		t.Fatalf("upgraded network mismatch: %+v", netGot)
	}
	nodeGot, err := s.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatalf("GetNode after upgrade: %v", err)
	}
	if nodeGot.Node.Name != "v1-node" || nodeGot.Allocation.IPv4 != [4]byte{100, 64, 240, 2} {
		t.Fatalf("upgraded node mismatch: %+v", nodeGot)
	}
	// ADR-205: nodes from before owners and tags have neither.
	if nodeGot.Node.OwnerUserID != nil || len(nodeGot.TagIDs) != 0 {
		t.Fatalf("upgraded node has an owner or tags: %+v", nodeGot)
	}
	audits, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 10})
	if err != nil || len(audits.Items) != 1 || audits.Items[0].EventID != eventID {
		t.Fatalf("upgraded audits mismatch: items=%+v err=%v", audits, err)
	}
	outbox, err := s.ListOutboxAfter(ctx, netID, 0, 10)
	if err != nil || len(outbox) != 1 || outbox[0].PolicyRevision != 1 {
		t.Fatalf("upgraded outbox mismatch: items=%+v err=%v", outbox, err)
	}

	// Upgraded installation starts unbootstrapped and can be bootstrapped once.
	if _, err := s.GetInstallation(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetInstallation after v1->v2 upgrade err = %v, want ErrNotFound", err)
	}
	instID := mustID(t)
	if _, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now + 50,
		Audit:          testAudit(store.AuditActionSystemBootstrap, "installation", &instID, now+50),
	}); err != nil {
		t.Fatalf("BootstrapInstallation after upgrade: %v", err)
	}
}

func TestSQLite_UpgradeFromV2PreservesData(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v2.db")

	v1SQL, err := os.ReadFile(filepath.Join("migrations", "00001_p1_schema.sql"))
	if err != nil {
		t.Fatalf("read v1 migration: %v", err)
	}
	v2SQL, err := os.ReadFile(filepath.Join("migrations", "00002_installation.sql"))
	if err != nil {
		t.Fatalf("read v2 migration: %v", err)
	}

	raw, err := sql.Open("sqlite", dbPath+"?_txlock=immediate&_error_rc=1")
	if err != nil {
		t.Fatalf("raw sql.Open: %v", err)
	}
	if _, err := raw.ExecContext(ctx, "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;"); err != nil {
		_ = raw.Close()
		t.Fatalf("set v2 pragmas: %v", err)
	}
	if _, err := raw.ExecContext(ctx, `
		CREATE TABLE goose_db_version (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			version_id INTEGER NOT NULL,
			is_applied INTEGER NOT NULL,
			tstamp TIMESTAMP DEFAULT (datetime('now'))
		);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (1, 1);
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (2, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatalf("create v2 goose_db_version: %v", err)
	}
	if _, err := raw.ExecContext(ctx, string(v1SQL)); err != nil {
		_ = raw.Close()
		t.Fatalf("exec v1 schema: %v", err)
	}
	if _, err := raw.ExecContext(ctx, string(v2SQL)); err != nil {
		_ = raw.Close()
		t.Fatalf("exec v2 schema: %v", err)
	}

	now := int64(1700060500)
	instID := mustID(t)
	netID := mustID(t)
	eventID := mustID(t)
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (1, ?, ?)`,
		instID.String(), now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v2 installation: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
		 VALUES (?, 'v2-empty-net', '100.64.241.0/24', 'fd12:3456:0241::/48', 0, 86400, 0, ?, ?)`,
		netID[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v2 network: %v", err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO audit_events (event_id, network_id, actor, action, target_type, target_id, outcome, metadata_json, occurred_at)
		 VALUES (?, ?, 'host command: admin network create', 'network.create', 'network', ?, 'success', '{}', ?)`,
		eventID[:], netID[:], netID[:], now,
	); err != nil {
		_ = raw.Close()
		t.Fatalf("insert v2 audit: %v", err)
	}
	_ = raw.Close()

	// Before daemon migration, OpenExisting refuses the older v2 schema without migrating (ADR-080).
	if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooOld) {
		t.Fatalf("OpenExisting on v2 schema err = %v, want ErrSchemaTooOld", openErr)
	}

	// Daemon Open migrates v2 -> v4 forward cleanly.
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open upgrade v2->v4: %v", err)
	}
	defer func() { _ = s.Close() }()

	ver, err := s.SchemaVersion(ctx)
	if err != nil || ver != 19 {
		t.Fatalf("SchemaVersion = %d (err=%v), want 19", ver, err)
	}

	inst, err := s.GetInstallation(ctx)
	if err != nil || inst.InstallationID != instID {
		t.Fatalf("upgraded installation mismatch: inst=%+v err=%v", inst, err)
	}

	// After v3 migration, deleting the empty network succeeds and retains its historical audit event.
	if err := s.DeleteNetwork(ctx, store.DeleteNetworkParams{
		NetworkID: netID,
		Audit:     testAudit(store.AuditActionNetworkDelete, "network", &netID, now+10),
	}); err != nil {
		t.Fatalf("DeleteNetwork after v2->v3 upgrade: %v", err)
	}
	audits, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 10})
	if err != nil || len(audits.Items) != 2 {
		t.Fatalf("retained audit count after empty network delete = %d (err=%v), want 2", len(audits.Items), err)
	}
}

func TestSQLite_PruneCountsOnlyCommittedRows(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	s.SetFaultHookForTesting(sqlite.FaultCommit)
	n, err := s.PruneAuditEvents(t.Context(), store.PruneAuditParams{
		CutoffUnix: now + 1,
		Audit:      testAudit("audit.prune", "audit", nil, now+2),
	})
	if !errors.Is(err, store.ErrStorage) {
		t.Fatalf("prune error = %v, want ErrStorage", err)
	}
	page, err := s.ListAuditEvents(t.Context(), &netID, store.PageRequest{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("expected the network creation event after rollback, got %v, %v", page, err)
	}
	if n != 0 {
		t.Fatalf("rolled-back prune reported %d deleted rows, want 0", n)
	}
}

func TestSQLite_DirtyOlderAndNewerRefused(t *testing.T) {
	ctx := context.Background()

	t.Run("SchemaVersionIsCurrent", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "current.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		defer func() { _ = s.Close() }()

		ver, err := s.SchemaVersion(ctx)
		if err != nil {
			t.Fatalf("SchemaVersion: %v", err)
		}
		if ver != 19 {
			t.Fatalf("SchemaVersion = %d, want 19", ver)
		}
	})

	t.Run("OpenExistingRefusesMissingDBWithoutCreating", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing.db")
		if _, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(err, store.ErrSchemaUninitialized) {
			t.Fatalf("OpenExisting missing db err = %v, want ErrSchemaUninitialized", err)
		}
		if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("OpenExisting created missing database file")
		}
	})

	t.Run("MissingInstallationTableRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing_inst.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		if _, err := s.RawDBForTesting().ExecContext(ctx, "DROP TABLE installation"); err != nil {
			t.Fatalf("DROP TABLE installation: %v", err)
		}
		_ = s.Close()

		if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			t.Fatalf("Open without installation table err = %v, want ErrDirtyMigration", openErr)
		}
		if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			t.Fatalf("OpenExisting without installation table err = %v, want ErrDirtyMigration", openErr)
		}
	})

	t.Run("DirtyVersionFourIsAppliedZeroRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "dirty_v4.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		if _, err := s.RawDBForTesting().ExecContext(ctx, "UPDATE goose_db_version SET is_applied = 0 WHERE version_id = 4"); err != nil {
			t.Fatalf("mark version 4 dirty: %v", err)
		}
		_ = s.Close()

		if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			t.Fatalf("Open with dirty v4 err = %v, want ErrDirtyMigration", openErr)
		}
		if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			t.Fatalf("OpenExisting with dirty v4 err = %v, want ErrDirtyMigration", openErr)
		}
	})

	t.Run("NewerVersionRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "newer.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		if _, err := s.RawDBForTesting().ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (99, 1)"); err != nil {
			t.Fatalf("insert v99: %v", err)
		}
		_ = s.Close()

		if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooNew) {
			t.Fatalf("Open with v99 schema err = %v, want ErrSchemaTooNew", openErr)
		}
		if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooNew) {
			t.Fatalf("OpenExisting with v99 schema err = %v, want ErrSchemaTooNew", openErr)
		}
	})

	t.Run("MissingHistoryEpochTableOrRowRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing_epoch.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		if _, err := s.RawDBForTesting().ExecContext(ctx, "DELETE FROM history_epoch"); err != nil {
			t.Fatalf("DELETE FROM history_epoch: %v", err)
		}
		_ = s.Close()

		if badStore, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("Open with empty history_epoch err = %v, want ErrDirtyMigration", openErr)
		}
		if badStore, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("OpenExisting with empty history_epoch err = %v, want ErrDirtyMigration", openErr)
		}

		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("raw sql.Open: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "DROP TABLE history_epoch"); err != nil {
			_ = raw.Close()
			t.Fatalf("DROP TABLE history_epoch: %v", err)
		}
		_ = raw.Close()

		if badStore, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("Open without history_epoch err = %v, want ErrDirtyMigration", openErr)
		}
		if badStore, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("OpenExisting without history_epoch err = %v, want ErrDirtyMigration", openErr)
		}
	})

	t.Run("SkippedIntermediateOrDuplicateMigrationRefused", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "gap_version.db")
		s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		if _, err := s.RawDBForTesting().ExecContext(ctx, "DELETE FROM goose_db_version WHERE version_id = 5"); err != nil {
			t.Fatalf("delete v5 row: %v", err)
		}
		_ = s.Close()

		if badStore, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("Open with skipped v5 err = %v, want ErrDirtyMigration", openErr)
		}
		if badStore, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("OpenExisting with skipped v5 err = %v, want ErrDirtyMigration", openErr)
		}

		dupPath := filepath.Join(t.TempDir(), "dup_version.db")
		s2, err := sqlite.Open(ctx, sqlite.Config{Path: dupPath})
		if err != nil {
			t.Fatalf("sqlite.Open dup: %v", err)
		}
		if _, err := s2.RawDBForTesting().ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (4, 1)"); err != nil {
			t.Fatalf("insert duplicate v4: %v", err)
		}
		_ = s2.Close()

		if badStore, openErr := sqlite.Open(ctx, sqlite.Config{Path: dupPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("Open with duplicate v4 err = %v, want ErrDirtyMigration", openErr)
		}
		if badStore, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dupPath}); !errors.Is(openErr, store.ErrDirtyMigration) {
			if badStore != nil {
				_ = badStore.Close()
			}
			t.Fatalf("OpenExisting with duplicate v4 err = %v, want ErrDirtyMigration", openErr)
		}
	})
}

func TestSQLite_UpgradeFromV4DuplicateNodeNamesFailsClosed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v4_dup_names.db")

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
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1), (3, 1), (4, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	for _, mig := range []string{
		"00001_p1_schema.sql",
		"00002_installation.sql",
		"00003_audit_events_retain_deleted_network.sql",
		"00004_node_endpoint.sql",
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

	now := int64(1700062000)
	netID := mustID(t)
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
		 VALUES (?, 'dup-name-net', '100.64.242.0/24', 'fd12:3456:0242::/48', 0, 86400, 0, ?, ?)`,
		netID[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		nid := mustID(t)
		mPub := randBytes32(t)
		if _, err := raw.ExecContext(ctx,
			`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, created_at, updated_at, removed_at)
			 VALUES (?, ?, ?, 'active', 'shared-legacy-name', ?, ?, NULL)`,
			nid[:], netID[:], mPub[:], now+int64(i), now+int64(i),
		); err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
	}
	_ = raw.Close()

	// Migration 5 must fail closed on duplicate node names without modifying schema version.
	if _, openErr := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrConflict) {
		t.Fatalf("Open v4->v7 with duplicate node names err = %v, want ErrConflict", openErr)
	}

	checkDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = checkDB.Close() }()
	var maxVer int64
	if err := checkDB.QueryRowContext(ctx, "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1").Scan(&maxVer); err != nil {
		t.Fatal(err)
	}
	if maxVer != 4 {
		t.Fatalf("max applied version after failed migration 5 = %d, want 4", maxVer)
	}
}

func TestSQLite_UpgradeFromV6PreservesEpochAndBackfillsRemovedReservations(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v6.db")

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
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1), (3, 1), (4, 1), (5, 1), (6, 1);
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

	now := int64(1700063000)
	if _, err := raw.ExecContext(ctx, `UPDATE history_epoch SET value = 42 WHERE singleton_key = 1`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	netID := mustID(t)
	nodeID := mustID(t)
	keyID := mustID(t)
	allocID := mustID(t)
	mPub := randBytes32(t)
	nPub := randBytes32(t)
	ip4 := []byte{100, 64, 243, 2}
	ip6 := []byte{0xfd, 0x12, 0x34, 0x56, 0x02, 0x43, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO networks (network_id, name, ipv4_prefix, ipv6_ula_prefix, require_approval, node_key_lifetime_s, policy_revision, created_at, updated_at)
		 VALUES (?, 'v6-net', '100.64.243.0/24', 'fd12:3456:0243::/48', 0, 86400, 2, ?, ?)`,
		netID[:], now, now,
	); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx,
		`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, endpoint, created_at, updated_at, removed_at)
		 VALUES (?, ?, ?, 'removed', 'v6-removed-node', '198.51.100.2:51820', ?, ?, ?)`,
		nodeID[:], netID[:], mPub[:], now, now+1, now+1,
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

	if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooOld) {
		t.Fatalf("OpenExisting on v6 schema err = %v, want ErrSchemaTooOld", openErr)
	}

	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open upgrade v6->v7: %v", err)
	}
	defer func() { _ = s.Close() }()

	epoch, err := s.NextHistoryEpoch(ctx)
	if err != nil {
		t.Fatalf("NextHistoryEpoch after v6->v7 upgrade: %v", err)
	}
	if epoch != 43 {
		t.Fatalf("NextHistoryEpoch after v6->v7 upgrade = %d, want 43", epoch)
	}

	// Prune the migrated removed node and confirm its address reservation survives.
	if _, err := s.PruneRemovedNodes(ctx, now+1+store.RemovedNodeRetentionSeconds+1, store.MaxMaintenanceBatchRows); err != nil {
		t.Fatalf("PruneRemovedNodes: %v", err)
	}
	var resCount int
	if err := s.RawDBForTesting().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM node_address_reservations WHERE network_id = ? AND node_id = ? AND ipv4 = ? AND ipv6 = ?`,
		netID[:], nodeID[:], ip4, ip6,
	).Scan(&resCount); err != nil || resCount != 1 {
		t.Fatalf("backfilled reservation count after prune = %d (err=%v), want 1", resCount, err)
	}
}

func TestSQLite_UpgradeFromV3AndSetNodeEndpoint(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "upgrade_v3.db")

	v1SQL, err := os.ReadFile(filepath.Join("migrations", "00001_p1_schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	v2SQL, err := os.ReadFile(filepath.Join("migrations", "00002_installation.sql"))
	if err != nil {
		t.Fatal(err)
	}
	v3SQL, err := os.ReadFile(filepath.Join("migrations", "00003_audit_events_retain_deleted_network.sql"))
	if err != nil {
		t.Fatal(err)
	}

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
		INSERT INTO goose_db_version (version_id, is_applied) VALUES (0, 1), (1, 1), (2, 1), (3, 1);
	`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	for _, ddl := range []string{string(v1SQL), string(v2SQL), string(v3SQL)} {
		if _, err := raw.ExecContext(ctx, ddl); err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
	}
	_ = raw.Close()

	if _, openErr := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath}); !errors.Is(openErr, store.ErrSchemaTooOld) {
		t.Fatalf("OpenExisting on v3 schema err = %v, want ErrSchemaTooOld", openErr)
	}

	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open upgrade v3->v11: %v", err)
	}
	defer func() { _ = s.Close() }()
	if ver, err := s.SchemaVersion(ctx); err != nil || ver != 19 {
		t.Fatalf("SchemaVersion = %d (err=%v), want 19", ver, err)
	}
}

func TestSQLite_InstallationTableConstraints(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "inst_constraints.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	db := s.RawDBForTesting()
	validID := mustID(t).String()

	// Uppercase UUID rejected by canonical lowercase CHECK.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (1, ?, 1700060000)`,
		strings.ToUpper(validID),
	); err == nil {
		t.Fatal("expected uppercase installation_id to fail CHECK constraint")
	}

	// Non-36-char UUID rejected.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (1, 'not-a-uuid', 1700060000)`,
	); err == nil {
		t.Fatal("expected malformed installation_id to fail CHECK constraint")
	}

	// Non-1 singleton_key rejected by CHECK (singleton_key = 1).
	if _, err := db.ExecContext(ctx,
		`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (2, ?, 1700060000)`,
		validID,
	); err == nil {
		t.Fatal("expected singleton_key=2 to fail CHECK constraint")
	}

	// Valid row succeeds, and implicit/omitted singleton_key second row is rejected.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO installation (singleton_key, installation_id, bootstrapped_at) VALUES (1, ?, 1700060000)`,
		validID,
	); err != nil {
		t.Fatalf("insert valid installation row: %v", err)
	}
	secondID := mustID(t).String()
	if _, err := db.ExecContext(ctx,
		`INSERT INTO installation (installation_id, bootstrapped_at) VALUES (?, 1700060001)`,
		secondID,
	); err == nil {
		t.Fatal("expected second installation row to be impossible")
	}
}

func TestSQLite_BootstrapAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "bootstrap_rollback.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700061000)
	for _, step := range []sqlite.FaultStep{sqlite.FaultAuditInsert, sqlite.FaultCommit} {
		instID := mustID(t)
		s.SetFaultHookForTesting(step)
		_, bErr := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
			InstallationID: instID,
			BootstrappedAt: now,
			Audit:          testAudit(store.AuditActionSystemBootstrap, "installation", &instID, now),
		})
		s.SetFaultHookForTesting("")
		if bErr == nil {
			t.Fatalf("expected fault injection failure at %s", step)
		}

		if _, err := s.GetInstallation(ctx); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("GetInstallation after %s rollback err = %v, want ErrNotFound", step, err)
		}
		var rowCount int
		if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT COUNT(*) FROM installation`).Scan(&rowCount); err != nil {
			t.Fatalf("count installation rows: %v", err)
		}
		if rowCount != 0 {
			t.Fatalf("installation row count after %s rollback = %d, want 0", step, rowCount)
		}
		audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
		if err != nil {
			t.Fatalf("ListAuditEvents: %v", err)
		}
		if len(audits.Items) != 0 {
			t.Fatalf("audit count after %s rollback = %d, want 0", step, len(audits.Items))
		}
	}

	// Subsequent clean bootstrap succeeds.
	instID := mustID(t)
	if _, err := s.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now + 1,
		Audit:          testAudit(store.AuditActionSystemBootstrap, "installation", &instID, now+1),
	}); err != nil {
		t.Fatalf("clean BootstrapInstallation after rollback: %v", err)
	}
}

func TestSQLite_WALRetryHonorsContextCancellation(t *testing.T) {
	// Hold an exclusive transaction on a DELETE-mode connection so PRAGMA journal_mode = WAL
	// immediately returns SQLITE_BUSY and enters the ADR-074 15ms retry loop.
	dbPath := filepath.Join(t.TempDir(), "wal_cancel.db")
	holder, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open holder db: %v", err)
	}
	defer func() { _ = holder.Close() }()

	if _, err := holder.ExecContext(context.Background(), "CREATE TABLE seed (x INTEGER); BEGIN EXCLUSIVE;"); err != nil {
		t.Fatalf("holder BEGIN EXCLUSIVE: %v", err)
	}

	// Exercise ensureWALMode directly with busy_timeout=0 so every attempt hits the ADR-074 wait path.
	drv := &moderncsqlite.Driver{}
	rawConn, err := drv.Open(dbPath)
	if err != nil {
		t.Fatalf("drv.Open: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	execConn, ok := rawConn.(moderncsqlite.ExecQuerierContext)
	if !ok {
		t.Fatalf("rawConn does not implement ExecQuerierContext")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()

	start := time.Now()
	walErr := sqlite.EnsureWALModeForTesting(ctx, execConn)
	elapsed := time.Since(start)
	if !errors.Is(walErr, context.DeadlineExceeded) && !errors.Is(walErr, context.Canceled) {
		t.Fatalf("EnsureWALModeForTesting err = %v, want context cancellation", walErr)
	}
	if elapsed > 1000*time.Millisecond {
		t.Fatalf("WAL retry ignored context cancellation and waited %v", elapsed)
	}

	// Also verify sqlite.Open itself honors context cancellation when contended on WAL switch.
	openCtx, openCancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer openCancel()
	openStart := time.Now()
	_, openErr := sqlite.Open(openCtx, sqlite.Config{Path: dbPath})
	openElapsed := time.Since(openStart)
	if !errors.Is(openErr, context.DeadlineExceeded) && !errors.Is(openErr, context.Canceled) {
		t.Fatalf("sqlite.Open err = %v, want context cancellation", openErr)
	}
	if openElapsed > 1000*time.Millisecond {
		t.Fatalf("sqlite.Open WAL retry waited %v past context deadline", openElapsed)
	}

	_, _ = holder.ExecContext(context.Background(), "COMMIT")
}

func TestSQLite_UpdateNetworkRequireApprovalToggle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "stored_approval.db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700070000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "approval-net",
		IPv4Prefix:       "100.64.250.0/24",
		IPv6ULAPrefix:    "fd12:3456:0250::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit(store.AuditActionNetworkCreate, "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	on, off := true, false
	// Enable require_approval with an atomic audit event carrying before/after.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	if _, err := s.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:        netID,
		Name:             "approval-net",
		IPv4Prefix:       "100.64.250.0/24",
		RequireApproval:  &on,
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 5,
		Audit:            testAudit(store.AuditActionNetworkUpdate, "network", &netID, now+5),
	}); !errors.Is(err, store.ErrStorage) {
		t.Fatalf("audit fault err = %v, want ErrStorage", err)
	}
	s.SetFaultHookForTesting("")
	got, err := s.GetNetwork(ctx, netID)
	if err != nil || got.RequireApproval {
		t.Fatalf("after audit fault got=%+v err=%v, want require_approval=false", got, err)
	}

	got, err = s.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:        netID,
		Name:             "approval-net",
		IPv4Prefix:       "100.64.250.0/24",
		RequireApproval:  &on,
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 10,
		Audit:            testAudit(store.AuditActionNetworkUpdate, "network", &netID, now+10),
	})
	if err != nil || !got.RequireApproval {
		t.Fatalf("enable require_approval got=%+v err=%v", got, err)
	}

	// nil keeps the stored require_approval value.
	got, err = s.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:        netID,
		Name:             "renamed-net",
		IPv4Prefix:       "100.64.250.0/24",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 20,
		Audit:            testAudit(store.AuditActionNetworkUpdate, "network", &netID, now+20),
	})
	if err != nil || !got.RequireApproval || got.Name != "renamed-net" {
		t.Fatalf("keep require_approval got=%+v err=%v", got, err)
	}

	// Disable require_approval again.
	got, err = s.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:        netID,
		Name:             "renamed-net",
		IPv4Prefix:       "100.64.250.0/24",
		RequireApproval:  &off,
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 30,
		Audit:            testAudit(store.AuditActionNetworkUpdate, "network", &netID, now+30),
	})
	if err != nil || got.RequireApproval {
		t.Fatalf("disable require_approval got=%+v err=%v", got, err)
	}

	audits, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	var updates []string
	for _, ev := range audits.Items {
		if ev.Action == store.AuditActionNetworkUpdate {
			updates = append(updates, ev.MetadataJSON)
		}
	}
	if len(updates) != 3 {
		t.Fatalf("got %d network.update audit events, want 3", len(updates))
	}
	if !strings.Contains(updates[0], `"requireApprovalBefore":false`) || !strings.Contains(updates[0], `"requireApprovalAfter":true`) {
		t.Fatalf("enable audit metadata = %s", updates[0])
	}
	if strings.Contains(updates[1], "requireApproval") {
		t.Fatalf("unchanged audit metadata = %s", updates[1])
	}
	if !strings.Contains(updates[2], `"requireApprovalBefore":true`) || !strings.Contains(updates[2], `"requireApprovalAfter":false`) {
		t.Fatalf("disable audit metadata = %s", updates[2])
	}
}

// stateAction names the audit action that leads to a node state.
var stateAction = map[store.NodeState]string{
	store.NodeStateActive: store.AuditActionNodeEnable, store.NodeStateDisabled: store.AuditActionNodeDisable,
	store.NodeStateExpired: store.AuditActionNodeExpire, store.NodeStateRemoved: store.AuditActionNodeRemove,
}

func testAudit(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "cli:zedhub-controller-admin",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: `{}`,
		OccurredAt:   now,
	}
}

func mustID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	return id
}

func randBytes32(t *testing.T) [32]byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

var _ = fmt.Sprintf
