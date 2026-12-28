package abuse

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

func TestAB15_RemoteManagementAPI_DeniedInP1(t *testing.T) {
	srv := httptest.NewUnstartedServer(httpapi.NewHandler())
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	client := srv.Client()

	// GET /healthz returns 200 ok with zero state disclosure.
	resp, err := client.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || body.String() != "ok\n" {
		t.Fatalf("GET /healthz = %d %q, want 200 ok", resp.StatusCode, body.String())
	}

	routes := []string{
		"/api/v1/networks",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001/nodes",
		"/api/v1/networks/00000000-0000-4000-8000-000000000001/preauth-keys",
		"/api/v1/health",
	}
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete}
	for _, route := range routes {
		for _, method := range methods {
			req, reqErr := http.NewRequest(method, srv.URL+route, strings.NewReader(`{"name":"SYNTHETIC_SECRET_body"}`))
			if reqErr != nil {
				t.Fatalf("NewRequest: %v", reqErr)
			}
			req.Header.Set("Authorization", "Bearer "+"SYNTHETIC_SECRET_token")
			r, doErr := client.Do(req)
			if doErr != nil {
				t.Fatalf("%s %s: %v", method, route, doErr)
			}
			var rBody bytes.Buffer
			_, _ = rBody.ReadFrom(r.Body)
			_ = r.Body.Close()

			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want 403", method, route, r.StatusCode)
			}
			if r.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s Cache-Control = %q, want no-store", method, route, r.Header.Get("Cache-Control"))
			}
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/problem+json") {
				t.Fatalf("%s %s Content-Type = %q, want application/problem+json", method, route, r.Header.Get("Content-Type"))
			}
			var pd httpapi.ProblemDetails
			if err := json.Unmarshal(rBody.Bytes(), &pd); err != nil {
				t.Fatalf("%s %s invalid ProblemDetails: %v", method, route, err)
			}
			if scanErr := diag.ScanForSecretPatterns(context.Background(), bytes.NewReader(rBody.Bytes())); scanErr != nil {
				t.Fatalf("%s %s leaked secret pattern: %v", method, route, scanErr)
			}
		}
	}
}

func TestAB15_Network_CrossScopeAndNonEmptyDeleteRejected(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "frozen-net",
		"--ipv4-prefix", "100.64.90.0/24",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("create frozen-net exit = %d, stderr=%q", code, stderr.String())
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	net, err := s.GetNetworkByName(ctx, "frozen-net")
	if err != nil {
		_ = s.Close()
		t.Fatalf("GetNetworkByName: %v", err)
	}

	// Enroll and then remove a node; ADR-078 keeps the network frozen even when only removed nodes exist.
	now := int64(1700090000)
	pepper := random32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	cid := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       net.NetworkID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		_ = s.Close()
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}
	res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      net.NetworkID,
		ClientOpID:     []byte("ab15-freeze"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "n1",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    ipam.AllocateLowestFree,
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+1),
	})
	if err != nil {
		_ = s.Close()
		t.Fatalf("EnrollNode: %v", err)
	}
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: net.NetworkID,
		NodeID:    res.Node.Node.NodeID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   now + 2,
		Audit:     auditFor("node.remove", "node", &res.Node.Node.NodeID, now+2),
	}); err != nil {
		_ = s.Close()
		t.Fatalf("TransitionNodeState removed: %v", err)
	}
	_ = s.Close()

	// Populated/frozen network prefix change must fail closed.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", net.NetworkID.String(),
		"--db", dbPath,
		"--ipv4-prefix", "100.64.91.0/24",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("frozen prefix update exit = %d, want %d (stderr=%q)", code, admin.ExitConflict, stderr.String())
	}

	// Populated/frozen network delete must fail closed.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "delete", net.NetworkID.String(),
		"--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("frozen network delete exit = %d, want %d (stderr=%q)", code, admin.ExitConflict, stderr.String())
	}

	// Non-canonical uppercase UUID rejected without normalizing (ADR-062).
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "get", strings.ToUpper(net.NetworkID.String()),
		"--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitUsage {
		t.Fatalf("uppercase UUID exit = %d, want %d (stderr=%q)", code, admin.ExitUsage, stderr.String())
	}

	// Nonexistent network ID rejected cleanly.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "delete", newID(t).String(),
		"--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitNotFound {
		t.Fatalf("missing network delete exit = %d, want %d (stderr=%q)", code, admin.ExitNotFound, stderr.String())
	}
}

func TestAB21_AdminAndAPIDenial_NoSecretsOrInternalsInOutput(t *testing.T) {
	ctx := context.Background()
	dbPath := openAdminTestDB(t)
	opts := adminTestOpts(0)

	const envCanary = "SYNTHETIC_SECRET_env_sudo_user"
	const argCanary = "SYNTHETIC_SECRET_arg_canary"
	t.Setenv("SUDO_USER", envCanary)
	t.Setenv("ZEDHUB_TEST_SECRET", envCanary)

	var combined bytes.Buffer
	runCase := func(args ...string) {
		var out, errBuf bytes.Buffer
		_ = admin.RunWithOptions(ctx, args, &out, &errBuf, "dev", opts)
		combined.Write(out.Bytes())
		combined.Write(errBuf.Bytes())
	}

	// Success paths with SUDO_USER canary in environment (ADR-075 must ignore SUDO_USER).
	runCase("admin", "bootstrap", "--db", dbPath)
	runCase("admin", "network", "create", "--db", dbPath, "--name", "clean-net", "--ipv4-prefix", "100.64.95.0/24")

	// Error / invalid / conflict paths carrying argCanary in flags and targets.
	runCase("admin", "network", "create", "--db", dbPath, "--name", "bad-cidr", "--ipv4-prefix", argCanary)
	runCase("admin", "network", "create", "--db", dbPath, "--name", argCanary, "--ipv4-prefix", "100.64.95.0/28")
	runCase("admin", "network", "create", "--db", dbPath, "--unknown-flag", argCanary)
	runCase("admin", "network", "list", "--db", dbPath, "--limit", argCanary)
	runCase("admin", "network", "list", "--db", dbPath, "--cursor", argCanary)
	runCase("admin", "network", "get", argCanary, "--db", dbPath)
	runCase("admin", "bootstrap", "--db", dbPath, "--pepper-file", "/nonexistent/"+argCanary)

	// Unprivileged denial path.
	nonRoot := adminTestOpts(1000)
	var uOut, uErr bytes.Buffer
	_ = admin.RunWithOptions(ctx, []string{"admin", "network", "create", "--db", dbPath, "--name", argCanary, "--ipv4-prefix", "100.64.96.0/24"}, &uOut, &uErr, "dev", nonRoot)
	combined.Write(uOut.Bytes())
	combined.Write(uErr.Bytes())

	// Also ensure DB path containing canary never leaks on missing DB error.
	missingCanaryDB := filepath.Join(t.TempDir(), argCanary+".db")
	runCase("admin", "bootstrap", "--db", missingCanaryDB)
	_ = os.RemoveAll(missingCanaryDB)

	outStr := combined.String()
	for _, forbidden := range []string{envCanary, argCanary, "CREATE TABLE", "SELECT ", "goroutine ", "runtime/debug"} {
		if strings.Contains(outStr, forbidden) {
			t.Fatalf("CLI output leaked forbidden substring %q in:\n%s", forbidden, outStr)
		}
	}
	if scanErr := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(outStr)); scanErr != nil {
		t.Fatalf("CLI output failed diag secret scan: %v", scanErr)
	}

	// Verify AuditEvents contain zero synthetic sentinels.
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	for _, ev := range audits.Items {
		joined := ev.Actor + " " + ev.Action + " " + ev.MetadataJSON
		if strings.Contains(joined, envCanary) || strings.Contains(joined, argCanary) {
			t.Fatalf("audit event leaked synthetic canary: %+v", ev)
		}
	}
}
