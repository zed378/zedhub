package admin_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func initTestDB(t *testing.T) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "state", "controller.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	_ = s.Close()
	return dbPath
}

func testOpts(euid int, locals ...netip.Prefix) admin.Options {
	fixed := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	return admin.Options{
		HostGuard: admin.NewHostGuardForTesting(func() int { return euid }),
		Now:       func() time.Time { return fixed },
		LocalPrefixes: func() ([]netip.Prefix, error) {
			return locals, nil
		},
	}
}

func TestAdminCLI_BootstrapAndNetworkLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := initTestDB(t)
	opts := testOpts(0, netip.MustParsePrefix("192.168.50.0/24"))

	// Bootstrap succeeds once, records "host command" actor (ADR-075), and rejects repeat.
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("bootstrap exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "installation_id=") {
		t.Fatalf("unexpected bootstrap output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitConflict {
		t.Fatalf("repeat bootstrap exit = %d, want %d (stderr=%q)", code, admin.ExitConflict, stderr.String())
	}

	// Create network with 100.64.0.0/10 overlap advisory.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "corp-net",
		"--ipv4-prefix", "100.64.10.0/24",
		"--key-expiry", "90d",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("network create exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "name=corp-net") || !strings.Contains(stdout.String(), "100.64.0.0/10") {
		t.Fatalf("unexpected network create output: %q", stdout.String())
	}

	// Create network overlapping local host route emits ADR-078 warning without failing.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "network", "create",
		"--db", dbPath,
		"--name", "lan-overlap",
		"--ipv4-prefix", "192.168.50.0/24",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("overlap network create exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "shadow overlay addresses") {
		t.Fatalf("missing local route overlap warning in: %q", stdout.String())
	}

	// List networks.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{"admin", "network", "list", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("network list exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "corp-net") || !strings.Contains(stdout.String(), "lan-overlap") {
		t.Fatalf("network list missing networks: %q", stdout.String())
	}

	// Inspect / get network by name.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{"admin", "network", "inspect", "corp-net", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("network inspect exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "nodes_total=0") {
		t.Fatalf("network inspect output missing counts: %q", stdout.String())
	}

	// Update empty network prefix & name.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "corp-net",
		"--db", dbPath,
		"--name", "corp-net-v2",
		"--ipv4-prefix", "10.99.0.0/22",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("network update exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "name=corp-net-v2") || !strings.Contains(stdout.String(), "ipv4_prefix=10.99.0.0/22") {
		t.Fatalf("unexpected network update output: %q", stdout.String())
	}

	// Delete empty network succeeds and retains audit history.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{"admin", "network", "delete", "corp-net-v2", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("network delete exit = %d, stderr=%q", code, stderr.String())
	}

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(audits.Items) < 4 {
		t.Fatalf("expected >= 4 retained audit events, got %d", len(audits.Items))
	}
	for _, ev := range audits.Items {
		if !strings.HasPrefix(ev.Actor, "host command") {
			t.Fatalf("unexpected audit actor %q (want host command prefix)", ev.Actor)
		}
	}
}

func TestAdminCLI_OlderDirtyAndNewerSchemasRefused(t *testing.T) {
	ctx := context.Background()
	opts := testOpts(0)

	t.Run("MissingUninitializedDBRefusedWithoutCreation", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "nope.db")
		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", missingPath}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitSchema {
			t.Fatalf("missing DB exit = %d, want %d (stderr=%q)", code, admin.ExitSchema, stderr.String())
		}
		if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
			t.Fatalf("admin CLI created missing DB file")
		}
	})

	t.Run("OlderSchemaV2RefusedWithoutMigrating", func(t *testing.T) {
		dbPath := initTestDB(t)
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "DELETE FROM goose_db_version WHERE version_id > 2"); err != nil {
			_ = raw.Close()
			t.Fatalf("downgrade goose version to 2: %v", err)
		}
		_ = raw.Close()

		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{"admin", "network", "list", "--db", dbPath}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitSchema {
			t.Fatalf("older schema exit = %d, want %d (stderr=%q)", code, admin.ExitSchema, stderr.String())
		}

		// Confirm CLI did NOT migrate v2 back to v3.
		raw2, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = raw2.Close() }()
		var maxVer int64
		if err := raw2.QueryRowContext(ctx, "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1").Scan(&maxVer); err != nil {
			t.Fatalf("query version: %v", err)
		}
		if maxVer != 2 {
			t.Fatalf("admin CLI mutated schema version to %d, want 2", maxVer)
		}
	})

	t.Run("DirtySchemaRefused", func(t *testing.T) {
		dbPath := initTestDB(t)
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "UPDATE goose_db_version SET is_applied = 0 WHERE version_id = 4"); err != nil {
			_ = raw.Close()
			t.Fatalf("mark dirty: %v", err)
		}
		_ = raw.Close()

		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitSchema {
			t.Fatalf("dirty schema exit = %d, want %d (stderr=%q)", code, admin.ExitSchema, stderr.String())
		}
	})

	t.Run("NewerSchemaRefused", func(t *testing.T) {
		dbPath := initTestDB(t)
		raw, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		if _, err := raw.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (99, 1)"); err != nil {
			_ = raw.Close()
			t.Fatalf("insert newer version: %v", err)
		}
		_ = raw.Close()

		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitSchema {
			t.Fatalf("newer schema exit = %d, want %d (stderr=%q)", code, admin.ExitSchema, stderr.String())
		}
	})
}

func TestAdminCLI_BusyReturnsDistinctErrorWithoutRetry(t *testing.T) {
	ctx := context.Background()
	dbPath := initTestDB(t)
	opts := testOpts(0)

	// Hold an immediate write lock on the database past busy_timeout (5000ms initial value).
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = raw.Close() }()
	conn, err := raw.Conn(ctx)
	if err != nil {
		t.Fatalf("raw.Conn: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("BEGIN IMMEDIATE: %v", err)
	}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts)
	elapsed := time.Since(start)
	if code != admin.ExitBusy {
		t.Fatalf("busy bootstrap exit = %d, want %d (stderr=%q)", code, admin.ExitBusy, stderr.String())
	}
	// Single attempt with 5000ms busy_timeout should not retry for another 5s+.
	if elapsed > 9*time.Second {
		t.Fatalf("busy bootstrap took %v, appears to have retried", elapsed)
	}

	if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatalf("ROLLBACK: %v", err)
	}

	// Confirm no bootstrap state or audit row was written and no background replay occurs.
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("OpenExisting: %v", err)
	}
	defer func() { _ = s.Close() }()
	if _, err := s.GetInstallation(ctx); err == nil {
		t.Fatal("installation unexpectedly bootstrapped after busy failure")
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil || len(audits.Items) != 0 {
		t.Fatalf("expected 0 audits after busy failure, got %d (err=%v)", len(audits.Items), err)
	}
}

func TestServe_RequiresPepperAndTLS(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dbPath := filepath.Join(base, "db", "controller.db")
	pepperPath := filepath.Join(base, "secrets", "pepper.key")
	if err := os.MkdirAll(filepath.Dir(pepperPath), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(pepperPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatalf("WriteFile pepper: %v", err)
	}
	certPath, keyPath := writeSelfSignedPair(t, base)
	opts := testOpts(0)

	// Missing TLS fails closed (no plaintext fallback).
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(ctx, []string{"serve", "--db", dbPath, "--pepper-file", pepperPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitUsage {
		t.Fatalf("serve without TLS exit = %d, want %d", code, admin.ExitUsage)
	}

	// Missing pepper fails closed.
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{"serve", "--controller-id=controller.test", "--db", dbPath, "--tls-cert", certPath, "--tls-key", keyPath}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitDenied {
		t.Fatalf("serve without pepper exit = %d, want %d (stderr=%q)", code, admin.ExitDenied, stderr.String())
	}

	// Valid serve starts TLS 1.3 and shuts down cleanly on context cancel.
	// Wait for the readiness line instead of using a short startup timeout that
	// can expire on a loaded host; keep generous hang guards for startup and
	// shutdown so a stuck run still fails instead of blocking forever.
	const (
		startupHangLimit  = 30 * time.Second
		shutdownHangLimit = 10 * time.Second
	)
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	readyOut := newReadyWriter("TLS 1.3")
	var serveErrBuf syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- admin.RunWithOptions(serveCtx, []string{
			"serve",
			"--controller-id=controller.test",
			"--db", dbPath,
			"--pepper-file", pepperPath,
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--listen", "127.0.0.1:0",
		}, readyOut, &serveErrBuf, "dev", opts)
	}()

	startupTimer := time.NewTimer(startupHangLimit)
	defer startupTimer.Stop()
	var codeOnce int
	exitedEarly := false
	select {
	case <-readyOut.ready:
		cancel()
	case codeOnce = <-exitCh:
		exitedEarly = true
		cancel()
	case <-startupTimer.C:
		cancel()
		t.Fatalf("serve startup hung after %v (stderr=%q)", startupHangLimit, serveErrBuf.String())
	}

	if !exitedEarly {
		shutdownTimer := time.NewTimer(shutdownHangLimit)
		defer shutdownTimer.Stop()
		select {
		case codeOnce = <-exitCh:
		case <-shutdownTimer.C:
			t.Fatalf("serve shutdown hung after %v (stderr=%q)", shutdownHangLimit, serveErrBuf.String())
		}
	}
	code = codeOnce
	if code != admin.ExitOK {
		t.Fatalf("serve exit = %d, stderr=%q", code, serveErrBuf.String())
	}
	if !strings.Contains(readyOut.String(), "TLS 1.3") {
		t.Fatalf("unexpected serve stdout: %q", readyOut.String())
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type readyWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
	token []byte
}

func newReadyWriter(token string) *readyWriter {
	return &readyWriter{
		ready: make(chan struct{}),
		token: []byte(token),
	}
}

func (w *readyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	if bytes.Contains(w.buf.Bytes(), w.token) {
		w.once.Do(func() { close(w.ready) })
	}
	w.mu.Unlock()
	return n, err
}

func (w *readyWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func writeSelfSignedPair(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "zedhub-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestAdminCLI_NetworkRequireApprovalToggle(t *testing.T) {
	ctx := context.Background()
	dbPath := initTestDB(t)
	opts := testOpts(0)

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", "future-net", "--ipv4-prefix", "10.64.0.0/24", "--require-approval=true",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network create exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "require_approval=true") {
		t.Fatalf("network create output missing require_approval=true: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "future-net", "--db", dbPath, "--name", "gated-net",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network update keep exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "require_approval=true") {
		t.Fatalf("network update cleared require_approval: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "gated-net", "--db", dbPath, "--require-approval=false",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network update off exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "require_approval=false") {
		t.Fatalf("network update did not clear require_approval: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "update", "gated-net", "--db", dbPath, "--require-approval=true",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network update on exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "require_approval=true") {
		t.Fatalf("network update did not enable require_approval: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "delete", "gated-net", "--db", dbPath,
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network delete exit = %d, stderr=%q", code, stderr.String())
	}
}

func TestAdminCLI_RootHelpAndVersionFlags(t *testing.T) {
	ctx := context.Background()
	opts := testOpts(1000)

	for _, flagArg := range []string{"-h", "-help", "--help", "help"} {
		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{flagArg}, &stdout, &stderr, "v1.2.3", opts)
		if code != admin.ExitOK {
			t.Fatalf("root %q exit = %d, want %d (stderr=%q)", flagArg, code, admin.ExitOK, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("root %q missing usage output: %q", flagArg, stdout.String())
		}
	}

	for _, verArg := range []string{"-version", "--version"} {
		var stdout, stderr bytes.Buffer
		code := admin.RunWithOptions(ctx, []string{verArg}, &stdout, &stderr, "v1.2.3", opts)
		if code != admin.ExitOK {
			t.Fatalf("root %q exit = %d, want %d (stderr=%q)", verArg, code, admin.ExitOK, stderr.String())
		}
		if strings.TrimSpace(stdout.String()) != "zedhub-controller v1.2.3" {
			t.Fatalf("root %q output = %q", verArg, stdout.String())
		}
	}
}

func TestServe_DirtyAndNewerSchemasRefusedWithoutMutation(t *testing.T) {
	ctx := context.Background()
	opts := testOpts(0)

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, db *sql.DB)
		check func(t *testing.T, db *sql.DB)
	}{
		{
			name: "DirtySchema",
			setup: func(t *testing.T, db *sql.DB) {
				t.Helper()
				if _, err := db.ExecContext(ctx, "UPDATE goose_db_version SET is_applied = 0 WHERE version_id = 4"); err != nil {
					t.Fatalf("mark dirty: %v", err)
				}
			},
			check: func(t *testing.T, db *sql.DB) {
				t.Helper()
				var applied int
				if err := db.QueryRowContext(ctx, "SELECT is_applied FROM goose_db_version WHERE version_id = 4").Scan(&applied); err != nil {
					t.Fatalf("query dirty row: %v", err)
				}
				if applied != 0 {
					t.Fatalf("serve mutated dirty row is_applied = %d, want 0", applied)
				}
			},
		},
		{
			name: "NewerSchema",
			setup: func(t *testing.T, db *sql.DB) {
				t.Helper()
				if _, err := db.ExecContext(ctx, "INSERT INTO goose_db_version (version_id, is_applied) VALUES (99, 1)"); err != nil {
					t.Fatalf("insert newer version: %v", err)
				}
			},
			check: func(t *testing.T, db *sql.DB) {
				t.Helper()
				var maxVer int64
				if err := db.QueryRowContext(ctx, "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1").Scan(&maxVer); err != nil {
					t.Fatalf("query max version: %v", err)
				}
				if maxVer != 99 {
					t.Fatalf("serve mutated max version = %d, want 99", maxVer)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dbDir := filepath.Join(base, "db")
			if err := os.MkdirAll(dbDir, 0o700); err != nil {
				t.Fatal(err)
			}
			dbPath := filepath.Join(dbDir, "controller.db")
			s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
			if err != nil {
				t.Fatalf("sqlite.Open: %v", err)
			}
			_ = s.Close()

			raw, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			tc.setup(t, raw)
			_ = raw.Close()

			pepperPath := filepath.Join(base, "secrets", "pepper.key")
			if err := os.MkdirAll(filepath.Dir(pepperPath), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pepperPath, []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
				t.Fatal(err)
			}
			certPath, keyPath := writeSelfSignedPair(t, base)

			var stdout, stderr bytes.Buffer
			code := admin.RunWithOptions(ctx, []string{
				"serve",
				"--controller-id=controller.test",
				"--db", dbPath,
				"--pepper-file", pepperPath,
				"--tls-cert", certPath,
				"--tls-key", keyPath,
				"--listen", "127.0.0.1:0",
			}, &stdout, &stderr, "dev", opts)
			if code != admin.ExitSchema {
				t.Fatalf("serve exit = %d, want %d (stderr=%q)", code, admin.ExitSchema, stderr.String())
			}

			raw2, err := sql.Open("sqlite", dbPath)
			if err != nil {
				t.Fatalf("sql.Open after serve: %v", err)
			}
			defer func() { _ = raw2.Close() }()
			tc.check(t, raw2)
		})
	}
}
