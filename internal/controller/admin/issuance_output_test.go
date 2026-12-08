package admin_test

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

type rejectedKeyOutput struct {
	partial bool
	noError bool
	payload string
}

func (w *rejectedKeyOutput) Write(p []byte) (int, error) {
	w.payload = string(p)
	n := 0
	if w.partial {
		n = len(p) / 2
	}
	if w.noError {
		return n, nil
	}
	return n, errors.New(string(p))
}

// P1-05/AB-21: failure to deliver the one-time secret must not report success
// or repeat the secret through a writer's untrusted error message.
func TestAB21_PreAuthIssuanceOutputFailure(t *testing.T) {
	for _, tc := range []struct {
		name             string
		partial, noError bool
	}{
		{name: "rejected"},
		{name: "partial", partial: true},
		{name: "zero without error", noError: true},
		{name: "short without error", partial: true, noError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			dbPath := initTestDB(t)
			opts := testOpts(0)
			pepperPath := writeTestPepperFile(t, filepath.Join(t.TempDir(), "secrets"))
			var diagnostic bytes.Buffer
			for _, args := range [][]string{
				{"admin", "bootstrap", "--db", dbPath},
				{"admin", "network", "create", "--db", dbPath, "--name", "issuance", "--ipv4-prefix", "10.66.0.0/24"},
			} {
				if code := admin.RunWithOptions(ctx, args, io.Discard, &diagnostic, "test", opts); code != admin.ExitOK {
					t.Fatalf("setup exit=%d", code)
				}
			}
			output := &rejectedKeyOutput{partial: tc.partial, noError: tc.noError}
			code := admin.RunWithOptions(ctx, []string{
				"admin", "preauth-key", "create", "--db", dbPath,
				"--network", "issuance", "--pepper-file", pepperPath,
			}, output, &diagnostic, "test", opts)
			if !strings.Contains(output.payload, "key=zhpa_") {
				t.Fatal("did not reach one-time secret delivery")
			}
			if code != admin.ExitError {
				t.Fatalf("failed secret delivery exit=%d, want %d", code, admin.ExitError)
			}
			if diagnostic.Len() == 0 || strings.Contains(diagnostic.String(), "zhpa_") || strings.Contains(diagnostic.String(), output.payload) {
				t.Fatal("missing or secret-bearing failure diagnostic")
			}
			repo, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = repo.Close() }()
			network, err := repo.GetNetworkByName(ctx, "issuance")
			if err != nil {
				t.Fatal(err)
			}
			credentials, err := repo.ListPreAuthCredentials(ctx, network.NetworkID, store.PageRequest{Limit: 10})
			if err != nil || len(credentials.Items) != 1 {
				t.Fatal("delivery failure changed committed credential state")
			}
			audits, err := repo.ListAuditEvents(ctx, &network.NetworkID, store.PageRequest{Limit: 10})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, event := range audits.Items {
				if strings.Contains(event.MetadataJSON, "zhpa_") {
					t.Fatal("secret reached audit metadata")
				}
				found = found || event.Action == "preauth_key.create"
			}
			if !found {
				t.Fatal("committed issuance has no audit event")
			}
		})
	}
}
