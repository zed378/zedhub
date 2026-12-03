package sqlite_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestNodeNameUniqueMigrationRejectsExistingDuplicatesWithoutRenaming(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	legacyMigrations := fstest.MapFS{}
	for version := 1; version <= 4; version++ {
		name := fmt.Sprintf("%05d_%s.sql", version, []string{"p1_schema", "installation", "audit_events_retain_deleted_network", "node_endpoint"}[version-1])
		data, err := os.ReadFile(filepath.Join("migrations", name))
		if err != nil {
			t.Fatalf("read legacy migration %s: %v", name, err)
		}
		legacyMigrations[name] = &fstest.MapFile{Data: data}
	}
	s, err := sqlite.OpenWithMigrationsForTesting(ctx, sqlite.Config{Path: dbPath}, legacyMigrations)
	if err != nil {
		t.Fatalf("open schema at migration 4: %v", err)
	}
	netID := mustID(t)
	now := int64(1700000000)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: netID, Name: "duplicate-name-net", IPv4Prefix: "100.64.30.0/24",
		IPv6ULAPrefix: "fd12:3456:0030::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
		Audit: testAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	for i := byte(1); i <= 2; i++ {
		nodeID, machineKey := make([]byte, 16), make([]byte, 32)
		nodeID[0], machineKey[0] = i, i
		if _, err := s.RawDBForTesting().ExecContext(ctx,
			`INSERT INTO nodes (node_id, network_id, machine_pubkey, state, name, created_at, updated_at, removed_at) VALUES (?, ?, ?, 'active', ?, ?, ?, NULL)`,
			nodeID, netID[:], machineKey, "duplicate", now, now); err != nil {
			t.Fatalf("insert legacy node %d: %v", i, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close schema at migration 4: %v", err)
	}

	if _, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath}); err == nil {
		t.Fatal("sqlite.Open accepted duplicate node names during unique-index migration")
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open database to verify rows: %v", err)
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(ctx, `SELECT name FROM nodes ORDER BY node_id`)
	if err != nil {
		t.Fatalf("query names after failed migration: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan node name: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate names: %v", err)
	}
	if len(names) != 2 || names[0] != "duplicate" || names[1] != "duplicate" {
		t.Fatalf("names after rejected migration = %v, want both legacy duplicates unchanged", names)
	}
}
