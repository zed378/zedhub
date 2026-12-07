package admin_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// AB-01/AB-21: rejected issuance must leave neither credential nor audit state;
// checking only the exit category would miss a partially committed credential.
func TestAB01_AB21_RejectedIssuanceHasNoPersistentEffects(t *testing.T) {
	dbPath := initTestDB(t)
	opts := testOpts(0)
	pepperPath := writeTestPepperFile(t, filepath.Join(t.TempDir(), "secrets"))
	var out, diagnostic bytes.Buffer
	run := func(args ...string) int {
		t.Helper()
		out.Reset()
		diagnostic.Reset()
		return admin.RunWithOptions(t.Context(), append(args, "--db", dbPath), &out, &diagnostic, "test", opts)
	}
	if run("admin", "network", "create", "--name", "issuance", "--ipv4-prefix", "10.68.0.0/24") != admin.ExitOK {
		t.Fatal("network setup failed")
	}
	repo, err := sqlite.OpenExisting(t.Context(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()
	network, err := repo.GetNetworkByName(t.Context(), "issuance")
	if err != nil {
		t.Fatal(err)
	}
	before, err := repo.ListAuditEvents(t.Context(), nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{
		{"--expiry", "0s"}, {"--expiry", "-1h"}, {"--expiry", "24h1s"},
		{"--expiry", "synthetic-invalid-secret"}, {"--tags", "synthetic-tags-secret"},
	} {
		args := []string{"admin", "preauth-key", "create", "--network", "issuance", "--pepper-file", pepperPath}
		if code := run(append(args, flags...)...); code != admin.ExitUsage {
			t.Fatalf("invalid issuance exit=%d", code)
		}
		if out.Len() != 0 || strings.Contains(diagnostic.String(), "synthetic-") {
			t.Fatal("rejected issuance disclosed success or untrusted input")
		}
		credentials, err := repo.ListPreAuthCredentials(t.Context(), network.NetworkID, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		audits, err := repo.ListAuditEvents(t.Context(), nil, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		if len(credentials.Items) != 0 || len(audits.Items) != len(before.Items) {
			t.Fatal("rejected issuance changed credential or audit state")
		}
	}
	if code := run("admin", "preauth-key", "create", "--network", "issuance", "--pepper-file", pepperPath, "--expiry", "24h"); code != admin.ExitOK {
		t.Fatalf("valid expiry boundary exit=%d", code)
	}
	credentials, err := repo.ListPreAuthCredentials(t.Context(), network.NetworkID, store.PageRequest{Limit: 100})
	if err != nil || len(credentials.Items) != 1 {
		t.Fatal("valid issuance control did not commit one credential")
	}
}
