package admin_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"

	agentcontrol "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	_ "modernc.org/sqlite"
)

func writeTestPepperFile(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	var raw [pepper.Size]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	p := filepath.Join(dir, "pepper.key")
	if err := os.WriteFile(p, raw[:], 0o600); err != nil {
		t.Fatalf("WriteFile pepper: %v", err)
	}
	return p
}

func writeTestServerCertForServe(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "controller.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"controller.test", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certPath, keyPath, pool
}

type syncLineWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	changed chan struct{}
}

func (w *syncLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	select {
	case w.changed <- struct{}{}:
	default:
	}
	return n, err
}

func (w *syncLineWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

var errSnapshotObserved = errors.New("synthetic snapshot observed")

type snapshotProbe struct {
	networkID string
	received  *controlv1.NetmapEnvelope
}

func (*snapshotProbe) BuildSubscribeRequest(_ context.Context, ver controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: ver.Major, ProtocolMinor: ver.Minor}, nil
}

func (p *snapshotProbe) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, env.GetProtocolMinor()); err != nil {
		return err
	}
	if env.NetworkId != p.networkID || env.GetSnapshot() == nil || env.Seq != 1 || env.BaseSeq != 0 {
		return errors.New("unexpected initial netmap")
	}
	p.received = env
	return errSnapshotObserved
}

func TestAdminCLI_PreAuthKeyLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := initTestDB(t)
	pepperPath := writeTestPepperFile(t, filepath.Join(filepath.Dir(filepath.Dir(dbPath)), "secrets"))
	opts := testOpts(0, netip.MustParsePrefix("192.168.50.0/24"))

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("bootstrap failed: %d %s", code, stderr.String())
	}
	for _, netName := range []string{"net-a", "net-b"} {
		stdout.Reset()
		stderr.Reset()
		cidr := "10.60.0.0/16"
		if netName == "net-b" {
			cidr = "10.61.0.0/16"
		}
		code := admin.RunWithOptions(ctx, []string{
			"admin", "network", "create",
			"--db", dbPath, "--name", netName, "--ipv4-prefix", cidr,
		}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitOK {
			t.Fatalf("network create %s failed: %d %s", netName, code, stderr.String())
		}
	}

	// Missing --pepper-file fails closed.
	stdout.Reset()
	stderr.Reset()
	code := admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "create", "--db", dbPath, "--network", "net-a",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitDenied && code != admin.ExitUsage {
		t.Fatalf("create without pepper-file exit = %d, stderr=%q", code, stderr.String())
	}

	// Expiry > 24h rejected (ADR-061 P1 24h ceiling).
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "create",
		"--db", dbPath, "--pepper-file", pepperPath, "--network", "net-a", "--expiry", "25h",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitUsage {
		t.Fatalf("expiry > 24h exit = %d, want %d (stderr=%q)", code, admin.ExitUsage, stderr.String())
	}

	// --tags rejected in P1 (non-empty tags unsupported).
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "create",
		"--db", dbPath, "--pepper-file", pepperPath, "--network", "net-a", "--tags", "tag:prod",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitUsage {
		t.Fatalf("tags in P1 exit = %d, want %d (stderr=%q)", code, admin.ExitUsage, stderr.String())
	}

	// Create valid one-shot and reusable keys.
	var firstCredID, firstRawKey string
	for i, reusable := range []string{"false", "true"} {
		stdout.Reset()
		stderr.Reset()
		code = admin.RunWithOptions(ctx, []string{
			"admin", "preauth-key", "create",
			"--db", dbPath, "--pepper-file", pepperPath, "--network", "net-a",
			"--expiry", "12h", "--reusable=" + reusable,
		}, &stdout, &stderr, "dev", opts)
		if code != admin.ExitOK {
			t.Fatalf("create[%d] exit = %d, stderr=%q", i, code, stderr.String())
		}
		out := stdout.String()
		if strings.Count(out, "zhpa_") != 1 {
			t.Fatalf("create[%d] expected raw key once in stdout, got %q", i, out)
		}
		for _, field := range strings.Fields(out) {
			if strings.HasPrefix(field, "credential_id=") && i == 0 {
				firstCredID = strings.TrimPrefix(field, "credential_id=")
			}
			if strings.HasPrefix(field, "key=") && i == 0 {
				firstRawKey = strings.TrimPrefix(field, "key=")
			}
		}
	}
	if firstCredID == "" || firstRawKey == "" {
		t.Fatalf("failed to parse credential_id/key: %q / %q", firstCredID, firstRawKey)
	}
	if _, err := preauthkey.Parse(firstRawKey); err != nil {
		t.Fatalf("returned preauth key did not parse cleanly: %v", err)
	}

	// List never leaks raw key and supports pagination.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "list", "--db", dbPath, "--network", "net-a", "--limit", "1",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("list exit = %d, stderr=%q", code, stderr.String())
	}
	listOut := stdout.String()
	if strings.Contains(listOut, "zhpa_") || strings.Contains(listOut, firstRawKey) {
		t.Fatalf("preauth-key list leaked secret key: %q", listOut)
	}
	if !strings.Contains(listOut, "next_cursor=") {
		t.Fatalf("expected next_cursor in paginated list: %q", listOut)
	}

	// Audit log contains preauth_key.create without raw key (AB-21).
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 50})
	_ = s.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range audits.Items {
		if strings.Contains(ev.MetadataJSON, "zhpa_") || diag.ScanForSecretPatterns(context.Background(), strings.NewReader(ev.MetadataJSON)) != nil {
			t.Fatalf("audit event leaked secret pattern: %s", ev.MetadataJSON)
		}
	}

	// Cross-network revoke returns ExitNotFound.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "revoke", firstCredID, "--db", dbPath, "--network", "net-b",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitNotFound {
		t.Fatalf("cross-network revoke exit = %d, want %d (stderr=%q)", code, admin.ExitNotFound, stderr.String())
	}

	// Same-network revoke succeeds and reports revoked state.
	stdout.Reset()
	stderr.Reset()
	code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "revoke", firstCredID, "--db", dbPath, "--network", "net-a",
	}, &stdout, &stderr, "dev", opts)
	if code != admin.ExitOK {
		t.Fatalf("revoke exit = %d, stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=revoked") {
		t.Fatalf("unexpected revoke output: %q", stdout.String())
	}

	// Non-root caller denied (ADR-075).
	nonRoot := testOpts(1000)
	stdout.Reset()
	stderr.Reset()
	if code = admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "list", "--db", dbPath, "--network", "net-a",
	}, &stdout, &stderr, "dev", nonRoot); code != admin.ExitDenied {
		t.Fatalf("non-root exit = %d, want %d", code, admin.ExitDenied)
	}
}

func TestAdminCLI_NodeLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := initTestDB(t)
	pepperPath := writeTestPepperFile(t, filepath.Join(filepath.Dir(filepath.Dir(dbPath)), "secrets"))
	opts := testOpts(0, netip.MustParsePrefix("192.168.50.0/24"))

	var stdout, stderr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("bootstrap failed: %d %s", code, stderr.String())
	}
	stdout.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", "corp", "--ipv4-prefix", "10.70.0.0/16", "--key-expiry", "1h",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network create failed: %d %s", code, stderr.String())
	}

	// Create two preauth keys and enroll two nodes directly into store.
	var k1, k2 string
	for i := range 2 {
		stdout.Reset()
		stderr.Reset()
		if code := admin.RunWithOptions(ctx, []string{
			"admin", "preauth-key", "create", "--db", dbPath, "--pepper-file", pepperPath, "--network", "corp",
		}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
			t.Fatalf("preauth create failed: %d %s", code, stderr.String())
		}
		for _, f := range strings.Fields(stdout.String()) {
			if strings.HasPrefix(f, "key=") {
				if i == 0 {
					k1 = strings.TrimPrefix(f, "key=")
				} else {
					k2 = strings.TrimPrefix(f, "key=")
				}
			}
		}
	}

	rawPepper, err := os.ReadFile(pepperPath)
	if err != nil {
		t.Fatal(err)
	}
	var pep [32]byte
	copy(pep[:], rawPepper)

	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	netRec, err := s.GetNetworkByName(ctx, "corp")
	if err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	var nodeIDs []string
	nowUnix := opts.Now().UTC().Unix()
	for i, rawK := range []string{k1, k2} {
		parsed, err := preauthkey.Parse(rawK)
		if err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
		var mPub, wgPub [32]byte
		mPub[0] = byte(i + 1)
		wgPub[0] = byte(i + 10)
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netRec.NetworkID,
			ClientOpID:     []byte{byte(i + 1), 0xaa, 0xbb},
			MachinePubKey:  mPub,
			NodePubKey:     wgPub,
			NodeName:       "node-init-" + string(rune('a'+i)),
			PresentedToken: []byte(parsed.WireValue()),
			Pepper:         pep,
			AllocateIPs:    ipam.AllocateLowestFree,
			NowUnix:        nowUnix,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     "node.enroll",
				TargetType: "node",
				Outcome:    "success",
				OccurredAt: nowUnix,
			},
		})
		if err != nil {
			_ = s.Close()
			t.Fatal(err)
		}
		nodeIDs = append(nodeIDs, res.Node.Node.NodeID.String())
	}
	_ = s.Close()

	// node list (paginated).
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "list", "--db", dbPath, "--network", "corp", "--limit", "1",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node list exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "next_cursor=") {
		t.Fatalf("expected next_cursor in paginated node list: %q", stdout.String())
	}

	// node get / inspect.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "inspect", nodeIDs[0], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node inspect exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=active") {
		t.Fatalf("unexpected inspect output: %q", stdout.String())
	}

	// ADR-091: only an explicit numeric endpoint or a clear operation is accepted.
	for _, tc := range []struct {
		name  string
		flags []string
		code  int
		want  string
	}{
		{"set", []string{"--endpoint", "198.51.100.2:51820"}, admin.ExitOK, "endpoint=198.51.100.2:51820"},
		{"hostname", []string{"--endpoint", "peer.example:51820"}, admin.ExitUsage, ""},
		{"zero-port", []string{"--endpoint", "198.51.100.2:0"}, admin.ExitUsage, ""},
		{"both", []string{"--endpoint", "198.51.100.2:51820", "--clear"}, admin.ExitUsage, ""},
		{"neither", nil, admin.ExitUsage, ""},
		{"clear", []string{"--clear"}, admin.ExitOK, "endpoint=none"},
	} {
		t.Run("endpoint-"+tc.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			args := append([]string{"admin", "node", "set-endpoint", nodeIDs[0], "--db", dbPath, "--network", "corp"}, tc.flags...)
			if code := admin.RunWithOptions(ctx, args, &stdout, &stderr, "dev", opts); code != tc.code {
				t.Fatalf("exit=%d want=%d stderr=%q", code, tc.code, stderr.String())
			}
			if tc.want != "" && !strings.Contains(stdout.String(), tc.want) {
				t.Fatalf("output=%q want %q", stdout.String(), tc.want)
			}
		})
	}

	// A failing endpoint audit must roll back the endpoint, network revision and outbox row.
	faultDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = faultDB.Close() }()
	if _, err := faultDB.ExecContext(ctx, `CREATE TRIGGER fail_endpoint_audit BEFORE INSERT ON audit_events
		WHEN NEW.action = 'node.endpoint.set' BEGIN SELECT RAISE(ABORT, 'injected endpoint audit fault'); END`); err != nil {
		t.Fatalf("create endpoint audit fault trigger: %v", err)
	}
	nodeID, err := store.ParseID(nodeIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	var beforeRevision, beforeEndpointAudits, beforeOutbox int64
	if err := faultDB.QueryRowContext(ctx, `SELECT policy_revision FROM networks WHERE network_id = ?`, netRec.NetworkID[:]).Scan(&beforeRevision); err != nil {
		t.Fatal(err)
	}
	if err := faultDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE network_id = ? AND action = 'node.endpoint.set'`, netRec.NetworkID[:]).Scan(&beforeEndpointAudits); err != nil {
		t.Fatal(err)
	}
	if err := faultDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netRec.NetworkID[:]).Scan(&beforeOutbox); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "set-endpoint", nodeIDs[0], "--db", dbPath, "--network", "corp", "--endpoint", "198.51.100.22:51820",
	}, &stdout, &stderr, "dev", opts); code == admin.ExitOK {
		t.Fatal("endpoint command succeeded despite audit failure")
	}
	var afterRevision, afterEndpointAudits, afterOutbox int64
	if err := faultDB.QueryRowContext(ctx, `SELECT policy_revision FROM networks WHERE network_id = ?`, netRec.NetworkID[:]).Scan(&afterRevision); err != nil {
		t.Fatal(err)
	}
	if err := faultDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE network_id = ? AND action = 'node.endpoint.set'`, netRec.NetworkID[:]).Scan(&afterEndpointAudits); err != nil {
		t.Fatal(err)
	}
	if err := faultDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netRec.NetworkID[:]).Scan(&afterOutbox); err != nil {
		t.Fatal(err)
	}
	checkStore, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	unchangedNode, err := checkStore.GetNode(ctx, netRec.NetworkID, nodeID)
	_ = checkStore.Close()
	if err != nil {
		t.Fatal(err)
	}
	if unchangedNode.Node.Endpoint != "" || afterRevision != beforeRevision || afterEndpointAudits != beforeEndpointAudits || afterOutbox != beforeOutbox {
		t.Fatalf("failed endpoint command changed state: endpoint=%q revision %d->%d endpoint audits %d->%d outbox %d->%d",
			unchangedNode.Node.Endpoint, beforeRevision, afterRevision, beforeEndpointAudits, afterEndpointAudits, beforeOutbox, afterOutbox)
	}

	// node rename.
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "rename", nodeIDs[0], "--db", dbPath, "--network", "corp", "--name", "web-01",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node rename exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "name=web-01") {
		t.Fatalf("unexpected rename output: %q", stdout.String())
	}

	// node disable -> enable.
	stdout.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "disable", nodeIDs[0], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node disable exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=disabled") {
		t.Fatalf("unexpected disable output: %q", stdout.String())
	}
	stdout.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "enable", nodeIDs[0], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node enable exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=active") {
		t.Fatalf("unexpected enable output: %q", stdout.String())
	}

	// Enable rejects expired node key (key_expiry=1h, advance clock 2h).
	laterOpts := testOpts(0)
	laterOpts.Now = func() time.Time { return opts.Now().Add(2 * time.Hour) }
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "disable", nodeIDs[1], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("disable node2 exit=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "enable", nodeIDs[1], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", laterOpts); code != admin.ExitConflict {
		t.Fatalf("enable expired key exit=%d, want %d (stderr=%q)", code, admin.ExitConflict, stderr.String())
	}

	// Remove is terminal tombstone; later rename fails closed with ExitConflict.
	stdout.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "remove", nodeIDs[0], "--db", dbPath, "--network", "corp",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("node remove exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "state=removed") {
		t.Fatalf("unexpected remove output: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "node", "rename", nodeIDs[0], "--db", dbPath, "--network", "corp", "--name", "zombie",
	}, &stdout, &stderr, "dev", opts); code != admin.ExitConflict {
		t.Fatalf("rename removed node exit=%d, want %d (stderr=%q)", code, admin.ExitConflict, stderr.String())
	}
}

func TestServe_TransportAndChallengeWiring(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state", "controller.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		t.Fatal(err)
	}
	opts := testOpts(0, netip.MustParsePrefix("192.168.50.0/24"))
	// Use wall clock for real TLS/RPC challenge verification.
	opts.Now = func() time.Time { return time.Now().UTC() }

	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	pepperPath := writeTestPepperFile(t, filepath.Join(dir, "secrets"))
	certPath, keyPath, pool := writeTestServerCertForServe(t, dir)

	var cliOut, cliErr bytes.Buffer
	if code := admin.RunWithOptions(ctx, []string{"admin", "bootstrap", "--db", dbPath}, &cliOut, &cliErr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("bootstrap failed: %d %s", code, cliErr.String())
	}
	cliOut.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "network", "create", "--db", dbPath, "--name", "serve-net", "--ipv4-prefix", "10.88.0.0/16",
	}, &cliOut, &cliErr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("network create failed: %d %s", code, cliErr.String())
	}
	cliOut.Reset()
	if code := admin.RunWithOptions(ctx, []string{
		"admin", "preauth-key", "create", "--db", dbPath, "--pepper-file", pepperPath, "--network", "serve-net",
	}, &cliOut, &cliErr, "dev", opts); code != admin.ExitOK {
		t.Fatalf("preauth create failed: %d %s", code, cliErr.String())
	}
	var rawPAK string
	for _, f := range strings.Fields(cliOut.String()) {
		if strings.HasPrefix(f, "key=") {
			rawPAK = strings.TrimPrefix(f, "key=")
		}
	}
	pak, err := preauthkey.Parse(rawPAK)
	if err != nil {
		t.Fatal(err)
	}

	s2, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	netRec, err := s2.GetNetworkByName(ctx, "serve-net")
	_ = s2.Close()
	if err != nil {
		t.Fatal(err)
	}

	serveOut := &syncLineWriter{changed: make(chan struct{}, 1)}
	// AB-21: readiness diagnostics no longer disclose the listener address.
	// Reserve an ephemeral test address before passing it explicitly to serve.
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := reservation.Addr().String()
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	var serveErr syncLineWriter
	serveCtx, stopServe := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	var serveCode int
	// P1-06/P1-08: failures after startup must still stop and join the worker.
	t.Cleanup(func() {
		stopServe()
		timer := time.NewTimer(6 * time.Second)
		defer timer.Stop()
		select {
		case <-doneCh:
		case <-timer.C:
			t.Error("serve worker did not stop after cancellation")
		}
	})
	go func() {
		defer close(doneCh)
		serveCode = admin.RunWithOptions(serveCtx, []string{
			"serve",
			"--db", dbPath,
			"--pepper-file", pepperPath,
			"--tls-cert", certPath,
			"--tls-key", keyPath,
			"--listen", listenAddr,
			"--controller-id", "controller.test",
		}, serveOut, &serveErr, "dev", opts)
	}()

	readyCtx, stopReady := context.WithTimeout(ctx, 5*time.Second)
	defer stopReady()
	for !strings.Contains(serveOut.String(), "zedhub-controller listening on configured address (TLS 1.3)") {
		select {
		case <-serveOut.changed:
		case <-doneCh:
			t.Fatalf("serve exited before readiness: exit=%d err=%q", serveCode, serveErr.String())
		case <-readyCtx.Done():
			t.Fatalf("serve did not report readiness; out=%q err=%q", serveOut.String(), serveErr.String())
		}
	}

	// Verify /healthz (200) and /api/v1/networks (403).
	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, NextProtos: []string{"h2"}},
		},
	}
	t.Cleanup(httpClient.CloseIdleConnections)
	resp, err := httpClient.Get("https://" + listenAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read/close /healthz body: %v / %v", readErr, closeErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
	}
	respAPI, err := httpClient.Get("https://" + listenAddr + "/api/v1/networks")
	if err != nil {
		t.Fatalf("GET /api/v1/networks: %v", err)
	}
	_, readErr = io.ReadAll(respAPI.Body)
	closeErr = respAPI.Body.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read/close management denial body: %v / %v", readErr, closeErr)
	}
	if respAPI.StatusCode != http.StatusForbidden {
		t.Fatalf("/api/v1/networks status = %d, want 403", respAPI.StatusCode)
	}

	// P1-08: both enrollment and reconnect deliver a fresh authenticated snapshot.
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	enrollAuth, err := agentcontrol.NewEnrollAuthenticator(agentcontrol.EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   pak,
		ControllerID: "controller.test",
		NetworkID:    netRec.NetworkID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollProbe := &snapshotProbe{networkID: netRec.NetworkID.String()}
	clientEnroll, err := agentcontrol.NewClient(agentcontrol.ClientConfig{
		ControllerURL: "https://" + listenAddr,
		RootCAs:       pool,
		Authenticator: enrollAuth,
		NetmapHandler: enrollProbe,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientEnroll.DialAndRunOnce(ctx); !errors.Is(err, errSnapshotObserved) {
		t.Fatalf("serve enroll err = %v, want snapshot delivery", err)
	}
	self := enrollAuth.EnrolledSelf()
	if self == nil || self.GetNodeId() == "" {
		t.Fatalf("expected EnrolledSelf from serve")
	}
	if enrollProbe.received.RecipientNodeId != self.NodeId {
		t.Fatal("enrollment snapshot recipient mismatch")
	}

	machAuth, err := agentcontrol.NewMachineAuthenticator(agentcontrol.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    netRec.NetworkID.String(),
		NodeID:       self.GetNodeId(),
	})
	if err != nil {
		t.Fatal(err)
	}
	authProbe := &snapshotProbe{networkID: netRec.NetworkID.String()}
	clientAuth, err := agentcontrol.NewClient(agentcontrol.ClientConfig{
		ControllerURL: "https://" + listenAddr,
		RootCAs:       pool,
		Authenticator: machAuth,
		NetmapHandler: authProbe,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := clientAuth.DialAndRunOnce(ctx); !errors.Is(err, errSnapshotObserved) {
		t.Fatalf("serve auth err = %v, want snapshot delivery", err)
	}
	if authProbe.received.RecipientNodeId != self.NodeId {
		t.Fatal("reconnect snapshot recipient mismatch")
	}

	stopServe()
	select {
	case <-doneCh:
		if serveCode != admin.ExitOK {
			t.Fatalf("serve shutdown exit = %d, want 0 (err=%q)", serveCode, serveErr.String())
		}
	case <-ctx.Done():
		t.Fatal("serve shutdown exceeded test deadline")
	}
}
