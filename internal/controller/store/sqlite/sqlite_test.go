package sqlite_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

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
		Audit:           testAudit("preauthkey.create", "preauth_credential", &credID, now),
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
		Audit:           testAudit("preauthkey.create", "preauth_credential", &credID, now),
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
		if _, err := db.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (2, 0)"); err != nil {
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
		if err := raw.QueryRowContext(ctx, "SELECT COUNT(*) FROM goose_db_version WHERE version_id = 2 AND is_applied = 0").Scan(&count); err != nil {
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
			"00002_bad.sql": &fstest.MapFile{
				Data: []byte("-- +goose Up\nCREATE TABLE should_rollback (id INTEGER PRIMARY KEY);\nTHIS IS INVALID SQL;\n"),
			},
		}
		if _, openErr := sqlite.OpenWithMigrationsForTesting(ctx, sqlite.Config{Path: dbPath}, badFS); openErr == nil {
			t.Fatal("expected failing SQL migration to fail startup")
		}

		// Transactional DDL must have rolled back 00002 completely.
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
		Audit:           testAudit("preauthkey.create", "preauth_credential", &cid, now),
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
	grantsAfterOutbox, _ := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
	if len(grantsAfterOutbox.Items) != 0 {
		t.Fatalf("expected 0 echo grants after outbox exhaustion")
	}
	netAfterOutbox, _ := s.GetNetwork(ctx, netID)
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
		Audit:           testAudit("preauthkey.create", "preauth_credential", &cid, now),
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

			netAfter, _ := s.GetNetwork(ctx, netID)
			if netAfter.PolicyRevision != netBefore.PolicyRevision {
				t.Fatalf("policy_revision changed on rollback at %s: %d != %d", step, netAfter.PolicyRevision, netBefore.PolicyRevision)
			}
			grantsAfter, _ := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
			if len(grantsAfter.Items) != 0 {
				t.Fatalf("echo_grants not rolled back at %s", step)
			}
			auditsAfter, _ := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if len(auditsAfter.Items) != len(auditsBefore.Items) {
				t.Fatalf("audit_events changed on rollback at %s", step)
			}
			outboxAfter, _ := s.ListOutboxAfter(ctx, netID, snapBefore.HighWaterCommitPos, 100)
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
	} {
		t.Run("DeleteEchoGrant_"+string(step), func(t *testing.T) {
			netBefore, _ := s.GetNetwork(ctx, netID)
			auditsBefore, _ := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			snapBefore, _ := s.ReadNetworkSnapshotForNode(ctx, netID, nA)

			s.SetFaultHookForTesting(step)
			delErr := s.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
				NetworkID:    netID,
				SourceNodeID: nA,
				DestNodeID:   nB,
				NowUnix:      now + 11,
				Audit:        testAudit("grant.delete", "echo_grant", &gid, now+11),
			})
			s.SetFaultHookForTesting("")
			if delErr == nil {
				t.Fatalf("expected injected fault at %s", step)
			}

			netAfter, _ := s.GetNetwork(ctx, netID)
			if netAfter.PolicyRevision != netBefore.PolicyRevision {
				t.Fatalf("policy_revision changed on delete rollback at %s", step)
			}
			grantsAfter, _ := s.ListEchoGrants(ctx, netID, store.PageRequest{Limit: 100})
			if len(grantsAfter.Items) != 1 {
				t.Fatalf("echo_grants delete was not rolled back at %s", step)
			}
			auditsAfter, _ := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
			if len(auditsAfter.Items) != len(auditsBefore.Items) {
				t.Fatalf("audit_events changed on delete rollback at %s", step)
			}
			outboxAfter, _ := s.ListOutboxAfter(ctx, netID, snapBefore.HighWaterCommitPos, 100)
			if len(outboxAfter) != 0 {
				t.Fatalf("netmap_outbox changed on delete rollback at %s", step)
			}
		})
	}
}

func TestSQLite_ImmediateWriteContentionSerializes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "immediate.db")
	s, err := sqlite.Open(ctx, sqlite.Config{
		Path:         dbPath,
		MaxOpenConns: 4,
		MaxIdleConns: 4,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Hold an immediate write lock on one raw connection briefly (150ms, well under 5000ms busy_timeout)
	// while a repository write executes concurrently, verifying it waits and commits cleanly.
	db := s.RawDBForTesting()
	c, err := db.Conn(ctx)
	if err != nil {
		t.Fatalf("db.Conn: %v", err)
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = c.Close()
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		netID := mustID(t)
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

	time.Sleep(150 * time.Millisecond)
	if _, err := c.ExecContext(ctx, "COMMIT"); err != nil {
		_ = c.Close()
		t.Fatalf("COMMIT holder: %v", err)
	}
	_ = c.Close()

	if err := <-done; err != nil {
		t.Fatalf("contended CreateNetwork failed: %v", err)
	}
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
