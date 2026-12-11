package abuse

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

func TestAB21_RepositoryErrorsAndMigrationDiagnosticsRedactSecrets(t *testing.T) {
	ctx := context.Background()
	canary := "SYNTHETIC_SECRET_" + "ab21_store_canary"

	dir := t.TempDir()
	dbPath := filepath.Join(dir, canary+".db")
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700013000)
	netID := newID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab21-store-net",
		IPv4Prefix:       "100.64.130.0/24",
		IPv6ULAPrefix:    "fd12:3456:0130::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            auditFor("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := random32(t)
	_, enrollErr := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte(canary),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "ab21-node",
		PresentedToken: []byte(canary),
		Pepper:         pepper,
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+1),
	})
	if enrollErr == nil {
		t.Fatal("expected enrollment failure")
	}

	// Duplicate network error must not leak internal SQL/table/path or sentinel.
	dupID := newID(t)
	_, dupErr := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        dupID,
		Name:             "ab21-store-net",
		IPv4Prefix:       "100.64.131.0/24",
		IPv6ULAPrefix:    "fd12:3456:0131::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 2,
		Audit:            auditFor("network.create", "network", &dupID, now+2),
	})
	if dupErr == nil {
		t.Fatal("expected duplicate network error")
	}

	// Non-database file open failure must not leak filesystem path containing canary.
	badPath := filepath.Join(dir, canary+"-notadb.db")
	if writeErr := os.WriteFile(badPath, []byte("not a sqlite file"), 0o600); writeErr != nil {
		t.Fatalf("WriteFile: %v", writeErr)
	}
	_, openErr := sqlite.Open(ctx, sqlite.Config{Path: badPath})
	if openErr == nil {
		t.Fatal("expected open error on non-sqlite file")
	}

	for name, candidate := range map[string]error{
		"enroll": enrollErr,
		"dup":    dupErr,
		"open":   openErr,
	} {
		msg := candidate.Error()
		if strings.Contains(msg, canary) {
			t.Fatalf("%s error leaked synthetic canary", name)
		}
		if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(msg)); scanErr != nil {
			t.Fatalf("%s error failed diag scan: %v", name, scanErr)
		}
	}
}
