// Package restore_test exercises a full backup, post-backup mutation, restore,
// and restart cycle of zedhub-controller with TLS, a live relay feed client,
// and enrolled agent control clients on loopback (P5-03, ADR-123, ADR-161, ADR-232).
package restore_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP test helper.
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/auth"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	testControllerID = "controller.restore.test"
	testOrigin       = "https://console.restore.test"
	testPassword     = "synthetic-restore-passphrase-9876"
	testOpTimeout    = 20 * time.Second
)

var preAuthKeyPattern = regexp.MustCompile(`zhpa_[A-Za-z0-9_-]+`)

type memKeyLoader struct {
	mu   sync.RWMutex
	keys map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte
}

func newMemKeyLoader() *memKeyLoader {
	return &memKeyLoader{keys: make(map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte)}
}

func (m *memKeyLoader) Add(seed [relaykey.SeedSize]byte) ([relaykey.KeyIDSize]byte, [relaykey.PublicKeySize]byte) {
	k := relaykey.FromSeed(seed)
	id, _ := k.KeyID()
	pub, _ := k.PublicKey()
	k.Zero()
	m.mu.Lock()
	m.keys[id] = seed
	m.mu.Unlock()
	return id, pub
}

func (m *memKeyLoader) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	m.mu.RLock()
	seed, ok := m.keys[id]
	m.mu.RUnlock()
	if !ok {
		return relaykey.Key{}, relaykey.ErrNotFound
	}
	return relaykey.FromSeed(seed), nil
}

type relaySigner struct{ priv ed25519.PrivateKey }

func (s relaySigner) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignChallenge(s.priv, p)
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type readyWriter struct {
	ready chan struct{}
	once  sync.Once
}

func (w *readyWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(p), nil
}

type chanApplier struct {
	views chan netmap.CandidateView
	errs  chan error
}

func newChanApplier() *chanApplier {
	return &chanApplier{
		views: make(chan netmap.CandidateView, 16),
		errs:  make(chan error, 16),
	}
}

func (a *chanApplier) ApplyView(_ context.Context, view netmap.CandidateView) error {
	select {
	case a.views <- view:
	default:
	}
	return nil
}

func (a *chanApplier) OnIntegrityError(_ context.Context, err error) {
	select {
	case a.errs <- err:
	default:
	}
}

type restoreEnv struct {
	t *testing.T

	dbPath         string
	pepperPath     string
	pepperBytes    [pepper.Size]byte
	totpKeyBytes   [pepper.Size]byte
	backupDir      string
	recipientsPath string
	identityPath   string
	ageIdentity    string

	listenAddr string
	ctrlURL    string
	cert       tls.Certificate
	roots      *x509.CertPool
	relayKeys  *memKeyLoader
	adminOpts  admin.Options

	nowMu sync.Mutex
	now   time.Time

	repo       *sqlite.Store
	ctrlCancel context.CancelFunc
	ctrlDone   chan error
	ctrlLogs   syncBuf

	httpClient *http.Client
}

func newRestoreEnv(t *testing.T) *restoreEnv {
	t.Helper()
	base := t.TempDir()
	dbDir := filepath.Join(base, "db")
	secDir := filepath.Join(base, "secrets")
	backupDir := filepath.Join(base, "backups")
	for _, d := range []string{dbDir, secDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var pepBytes, totpBytes [pepper.Size]byte
	if _, err := rand.Read(pepBytes[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(totpBytes[:]); err != nil {
		t.Fatal(err)
	}
	totpBytes[0] ^= pepBytes[0] ^ 0x55
	pepperPath := filepath.Join(secDir, "controller.pepper")
	if err := os.WriteFile(pepperPath, pepBytes[:], 0o600); err != nil {
		t.Fatal(err)
	}

	//lint:ignore SA1019 the age of the supported distributions has no post-quantum keys (PG-67)
	ageID, err := age.GenerateX25519Identity() //nolint:staticcheck // see above
	if err != nil {
		t.Fatal(err)
	}
	recipientsPath := filepath.Join(secDir, "backup-recipients.txt")
	identityPath := filepath.Join(secDir, "identity.txt")
	if err := os.WriteFile(recipientsPath, []byte(ageID.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(identityPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cert, roots := newLoopbackCert(t)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dbDir, "controller.db")
	env := &restoreEnv{
		t:              t,
		dbPath:         dbPath,
		pepperPath:     pepperPath,
		pepperBytes:    pepBytes,
		totpKeyBytes:   totpBytes,
		backupDir:      backupDir,
		recipientsPath: recipientsPath,
		identityPath:   identityPath,
		ageIdentity:    ageID.String(),
		listenAddr:     addr,
		ctrlURL:        "https://" + addr,
		cert:           cert,
		roots:          roots,
		relayKeys:      newMemKeyLoader(),
		now:            time.Now().UTC().Truncate(time.Second),
		httpClient: &http.Client{
			Timeout: testOpTimeout,
			Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					RootCAs:    roots,
					MinVersion: tls.VersionTLS13,
				},
			},
		},
	}
	env.adminOpts = admin.Options{
		HostGuard: admin.NewHostGuardForTesting(func() int { return 0 }),
		Now:       env.clock,
	}

	// Open once to initialize and migrate the schema cleanly.
	s, err := sqlite.Open(t.Context(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("initial sqlite.Close: %v", err)
	}
	env.adminOK("admin", "bootstrap", "--db", dbPath)
	return env
}

func (e *restoreEnv) clock() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *restoreEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *restoreEnv) adminOK(args ...string) string {
	e.t.Helper()
	var out bytes.Buffer
	code := admin.RunWithOptions(e.t.Context(), args, &out, &out, "test", e.adminOpts)
	if code != admin.ExitOK {
		e.t.Fatalf("admin %v: exit %d: %s", args[:min(len(args), 3)], code, out.String())
	}
	return out.String()
}

func (e *restoreEnv) startController() {
	e.t.Helper()
	repo, err := sqlite.OpenExisting(e.t.Context(), sqlite.Config{Path: e.dbPath})
	if err != nil {
		e.t.Fatalf("sqlite.OpenExisting: %v", err)
	}
	e.repo = repo

	ready := &readyWriter{ready: make(chan struct{})}
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan error, 1)
	e.ctrlCancel = cancel
	e.ctrlDone = done

	cfg := serve.Config{
		ControllerID: testControllerID,
		Repo:         repo,
		Pepper:       pepper.FromBytes(e.pepperBytes),
		Certificates: []tls.Certificate{e.cert},
		ListenAddr:   e.listenAddr,
		RelayKeys:    e.relayKeys,
		Accounts: &serve.AccountsConfig{
			TOTPKey:      pepper.FromBytes(e.totpKeyBytes),
			PublicOrigin: testOrigin,
		},
		Now:    e.clock,
		Stdout: ready,
		Stderr: &e.ctrlLogs,
	}
	go func() {
		done <- serve.Run(ctx, cfg)
	}()

	timer := time.NewTimer(testOpTimeout)
	defer timer.Stop()
	select {
	case <-ready.ready:
	case err := <-done:
		_ = repo.Close()
		e.repo = nil
		e.ctrlCancel = nil
		e.ctrlDone = nil
		e.t.Fatalf("controller stopped before ready: %v (logs: %s)", err, e.ctrlLogs.String())
	case <-timer.C:
		e.stopController()
		e.t.Fatalf("controller start timed out (logs: %s)", e.ctrlLogs.String())
	}
}

func (e *restoreEnv) stopController() {
	e.t.Helper()
	if e.ctrlCancel != nil {
		e.ctrlCancel()
		timer := time.NewTimer(testOpTimeout)
		defer timer.Stop()
		select {
		case err := <-e.ctrlDone:
			if err != nil {
				e.t.Errorf("controller shutdown error: %v", err)
			}
		case <-timer.C:
			e.t.Fatalf("controller shutdown timed out")
		}
		e.ctrlCancel = nil
		e.ctrlDone = nil
	}
	if e.repo != nil {
		if err := e.repo.Close(); err != nil {
			e.t.Errorf("repo close error: %v", err)
		}
		e.repo = nil
	}
}

func (e *restoreEnv) backup() string {
	e.t.Helper()
	e.adminOK("admin", "backup", "--db", e.dbPath, "--backup-dir", e.backupDir, "--recipients-file", e.recipientsPath)
	files, err := filepath.Glob(filepath.Join(e.backupDir, "zedhub-*.db.age"))
	if err != nil || len(files) == 0 {
		e.t.Fatalf("no backup file created: %v", err)
	}
	return files[len(files)-1]
}

func (e *restoreEnv) restore(from string) string {
	e.t.Helper()
	return e.adminOK("admin", "restore", "--db", e.dbPath, "--from", from, "--identity-file", e.identityPath, "--yes")
}

func (e *restoreEnv) createPreAuthKey(netID string) preauthkey.Key {
	e.t.Helper()
	out := e.adminOK("admin", "preauth-key", "create", "--db", e.dbPath, "--pepper-file", e.pepperPath, "--network", netID, "--reusable")
	raw := preAuthKeyPattern.FindString(out)
	if raw == "" {
		e.t.Fatalf("missing pre-auth key in output: %s", out)
	}
	key, err := preauthkey.Parse(raw)
	if err != nil {
		e.t.Fatalf("parse pre-auth key: %v", err)
	}
	return key
}

func (e *restoreEnv) enrollNode(netID string, key preauthkey.Key) (*keys.Identity, *controlv1.SelfNode) {
	e.t.Helper()
	id, err := keys.Generate()
	if err != nil {
		e.t.Fatalf("keys.Generate: %v", err)
	}
	opID := make([]byte, 16)
	if _, err := rand.Read(opID); err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(e.t.Context(), testOpTimeout)
	defer cancel()
	self, err := control.Enroll(ctx, control.EnrollmentConfig{
		ControllerURL: e.ctrlURL,
		RootCAs:       e.roots,
		Identity:      id,
		PreAuthKey:    key,
		ControllerID:  testControllerID,
		NetworkID:     netID,
		ClientOpID:    opID,
	})
	if err != nil {
		e.t.Fatalf("control.Enroll: %v", err)
	}
	return id, self
}

func (e *restoreEnv) apiDo(method, path, body string, cookies []*http.Cookie, csrf, bearer string) (*http.Response, map[string]any) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), testOpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, e.ctrlURL+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := e.httpClient.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		e.t.Fatalf("read body %s %s: %v", method, path, err)
	}
	var parsed map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			e.t.Fatalf("json %s %s (%d): %v", method, path, res.StatusCode, err)
		}
	}
	return res, parsed
}

func (e *restoreEnv) enrollOwnerSession() (userID store.ID, cookies []*http.Cookie, csrf string, totpSecret string) {
	e.t.Helper()
	hasher, err := password.New()
	if err != nil {
		e.t.Fatal(err)
	}
	hash, err := hasher.Hash(e.t.Context(), []byte(testPassword))
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		e.t.Fatal(err)
	}
	now := e.clock().Unix()
	if _, err := e.repo.CreateUser(e.t.Context(), store.CreateUserParams{
		UserID:       id,
		Username:     "restore-owner",
		PasswordHash: hash,
		Grants:       []store.RoleGrant{{Role: store.RoleOwner}},
		NowUnix:      now,
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionUserCreate,
			TargetType: "user",
			TargetID:   &id,
			Outcome:    "success",
			OccurredAt: now,
		},
	}); err != nil {
		e.t.Fatalf("CreateUser: %v", err)
	}

	res, body := e.apiDo(http.MethodPost, "/api/v1/auth/login",
		fmt.Sprintf(`{"username":"restore-owner","password":%q}`, testPassword), nil, "", "")
	if res.StatusCode != http.StatusOK || body["status"] != "totp_enrollment_required" {
		e.t.Fatalf("login = %d %v", res.StatusCode, body)
	}
	loginCookies := liveCookies(res.Cookies())

	res, body = e.apiDo(http.MethodPost, "/api/v1/auth/enroll", `{}`, loginCookies, "", "")
	if res.StatusCode != http.StatusOK {
		e.t.Fatalf("enroll start = %d %v", res.StatusCode, body)
	}
	secret, _ := body["secret"].(string)
	if secret == "" {
		e.t.Fatal("missing totp secret")
	}
	code := totpCodeAt(e.t, secret, e.clock())

	res, body = e.apiDo(http.MethodPost, "/api/v1/auth/enroll/confirm",
		fmt.Sprintf(`{"code":%q}`, code), loginCookies, "", "")
	if res.StatusCode != http.StatusOK || body["status"] != "authenticated" {
		e.t.Fatalf("enroll confirm = %d %v", res.StatusCode, body)
	}
	sessCookies := liveCookies(res.Cookies())
	csrf, _ = body["csrfToken"].(string)
	return id, sessCookies, csrf, secret
}

func (e *restoreEnv) createAPIToken(userID store.ID) string {
	e.t.Helper()
	tok, err := auth.NewAPIToken()
	if err != nil {
		e.t.Fatal(err)
	}
	tokID, err := store.NewID()
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := e.repo.GetLoginRecordByID(e.t.Context(), userID)
	if err != nil {
		e.t.Fatal(err)
	}
	e.advance(31 * time.Second)
	now := e.clock().Unix()
	if rec.TOTP == nil || !rec.TOTP.Enabled {
		e.t.Fatal("owner TOTP is not enabled")
	}
	if _, err := e.repo.CreateAPIToken(e.t.Context(), store.CreateAPITokenParams{
		TokenID:      tokID,
		UserID:       userID,
		TokenHash:    tok.APIHash(),
		Name:         "restore-test-token",
		Scopes:       []string{store.PermNetworkRead.Scope()},
		ExpiresAt:    now + store.DefaultAPITokenLifetime,
		PasswordHash: rec.PasswordHash,
		Factor: store.SecondFactor{
			Kind:  store.SecondFactorTOTP,
			Nonce: rec.TOTP.Sealed.Nonce,
			Step:  now / 30,
		},
		NowUnix: now,
		Audit: store.AuditInput{
			Actor:      auth.Actor(userID),
			Action:     store.AuditActionTokenCreate,
			TargetType: "api_token",
			TargetID:   &tokID,
			Outcome:    "success",
			OccurredAt: now,
		},
	}); err != nil {
		e.t.Fatalf("CreateAPIToken: %v", err)
	}
	return tok.EncodeAPI()
}

func newLoopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: testControllerID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{testControllerID},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func liveCookies(in []*http.Cookie) []*http.Cookie {
	var out []*http.Cookie
	for _, c := range in {
		if c.MaxAge >= 0 {
			out = append(out, c)
		}
	}
	return out
}

func totpCodeAt(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1_000_000
	return fmt.Sprintf("%06d", code)
}

func TestAB13_AB15_AB22_RestoredControllerOneProcess(t *testing.T) {
	env := newRestoreEnv(t)
	defer env.stopController()

	// Add initial relay signing key before starting the controller so Issuer checks pass.
	var keySeed1 [relaykey.SeedSize]byte
	if _, err := rand.Read(keySeed1[:]); err != nil {
		t.Fatal(err)
	}
	keyID1, keyPub1 := env.relayKeys.Add(keySeed1)

	var netAID, netBID store.ID
	var relayID store.ID
	relayPub, relayPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	{
		repo, err := sqlite.OpenExisting(t.Context(), sqlite.Config{Path: env.dbPath})
		if err != nil {
			t.Fatal(err)
		}
		now := env.clock().Unix()
		if _, err := repo.GenerateRelaySigningKey(t.Context(), store.CreateRelaySigningKeyParams{
			KeyID:      keyID1,
			PublicKey:  keyPub1,
			CreatedAt:  now,
			ActivateAt: now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionRelayKeyGenerate,
				TargetType: "relay_key",
				Outcome:    "success",
				OccurredAt: now,
			},
		}); err != nil {
			_ = repo.Close()
			t.Fatalf("GenerateRelaySigningKey: %v", err)
		}

		relayID, err = store.NewID()
		if err != nil {
			_ = repo.Close()
			t.Fatal(err)
		}
		rParams := store.CreateRelayParams{
			RelayID:       relayID,
			Name:          "relay-restore-1",
			Hostname:      "relay-restore-1.test",
			TLSServerName: "relay-restore-1.test",
			TCPPort:       443,
			UDPSTUNPort:   3478,
			NowUnix:       now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionRelayAdd,
				TargetType: "relay",
				TargetID:   &relayID,
				Outcome:    "success",
				OccurredAt: now,
			},
		}
		copy(rParams.IdentityPubKey[:], relayPub)
		if _, err := repo.AddRelay(t.Context(), rParams); err != nil {
			_ = repo.Close()
			t.Fatalf("AddRelay: %v", err)
		}

		netAID, err = store.NewID()
		if err != nil {
			_ = repo.Close()
			t.Fatal(err)
		}
		if _, err := repo.CreateNetwork(t.Context(), store.CreateNetworkParams{
			NetworkID:        netAID,
			Name:             "net-a",
			IPv4Prefix:       "100.64.10.0/24",
			IPv6ULAPrefix:    "fd00:1111:1111::/48",
			NodeKeyLifetimeS: store.DefaultNodeKeyLifetimeSeconds,
			NowUnix:          now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionNetworkCreate,
				TargetType: "network",
				TargetID:   &netAID,
				Outcome:    "success",
				OccurredAt: now,
			},
		}); err != nil {
			_ = repo.Close()
			t.Fatalf("CreateNetwork A: %v", err)
		}

		netBID, err = store.NewID()
		if err != nil {
			_ = repo.Close()
			t.Fatal(err)
		}
		if _, err := repo.CreateNetwork(t.Context(), store.CreateNetworkParams{
			NetworkID:        netBID,
			Name:             "net-b",
			IPv4Prefix:       "100.64.20.0/24",
			IPv6ULAPrefix:    "fd00:2222:2222::/48",
			NodeKeyLifetimeS: store.DefaultNodeKeyLifetimeSeconds,
			NowUnix:          now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionNetworkCreate,
				TargetType: "network",
				TargetID:   &netBID,
				Outcome:    "success",
				OccurredAt: now,
			},
		}); err != nil {
			_ = repo.Close()
			t.Fatalf("CreateNetwork B: %v", err)
		}
		if err := repo.Close(); err != nil {
			t.Fatal(err)
		}
	}

	env.startController()

	// Create owner session and API token before the backup so restore must revoke both.
	ownerID, sessCookies, _, totpSecret := env.enrollOwnerSession()
	apiToken := env.createAPIToken(ownerID)

	if res, _ := env.apiDo(http.MethodGet, "/api/v1/me", "", sessCookies, "", ""); res.StatusCode != http.StatusOK {
		t.Fatalf("pre-backup session /me = %d, want 200", res.StatusCode)
	}
	if res, _ := env.apiDo(http.MethodGet, "/api/v1/networks", "", nil, "", apiToken); res.StatusCode != http.StatusOK {
		t.Fatalf("pre-backup API token /networks = %d, want 200", res.StatusCode)
	}

	// Create a pre-auth key and enroll two nodes in net-a, with an echo grant between them.
	pak := env.createPreAuthKey(netAID.String())
	id1, self1 := env.enrollNode(netAID.String(), pak)
	id2, self2 := env.enrollNode(netAID.String(), pak)
	node1ID, err := store.ParseID(self1.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	node2ID, err := store.ParseID(self2.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	grantID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.repo.CreateEchoGrant(t.Context(), store.CreateEchoGrantParams{
		GrantID:      grantID,
		NetworkID:    netAID,
		SourceNodeID: node1ID,
		DestNodeID:   node2ID,
		CreatedAt:    env.clock().Unix(),
		CreatedBy:    "test",
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionGrantCreate,
			TargetType: "grant",
			TargetID:   &grantID,
			Outcome:    "success",
			OccurredAt: env.clock().Unix(),
		},
	}); err != nil {
		t.Fatalf("CreateEchoGrant: %v", err)
	}

	// Create the relay feed client and verifier and fetch initial state.
	verifier := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(env.clock))
	relayClient, err := feed.NewClient(feed.Config{
		RelayID:       relayID.String(),
		ControllerID:  testControllerID,
		ControllerURL: env.ctrlURL,
		RootCAs:       env.roots,
		Signer:        relaySigner{priv: relayPriv},
		Verifier:      verifier,
		Codec:         relayproto.Codec{},
		Now:           env.clock,
	})
	if err != nil {
		t.Fatalf("feed.NewClient: %v", err)
	}
	if err := relayClient.FetchOnce(t.Context()); err != nil {
		t.Fatalf("initial relay FetchOnce: %v", err)
	}

	// Connect agent2 and receive the baseline snapshot before the backup.
	applier2 := newChanApplier()
	rx2, err := netmap.NewReceiver(netmap.ReceiverConfig{
		NetworkID:      netAID.String(),
		NodeID:         node2ID.String(),
		SelfNodePubKey: id2.PublicKeys().Node,
		Applier:        applier2,
		WallNow:        env.clock,
	})
	if err != nil {
		t.Fatalf("netmap.NewReceiver: %v", err)
	}
	auth2, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
		Identity:     id2,
		ControllerID: testControllerID,
		NetworkID:    netAID.String(),
		NodeID:       node2ID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	client2, err := control.NewClient(control.ClientConfig{
		ControllerURL: env.ctrlURL,
		RootCAs:       env.roots,
		Authenticator: auth2,
		NetmapHandler: rx2,
	})
	if err != nil {
		t.Fatal(err)
	}
	agent2Ctx, cancelAgent2 := context.WithCancel(t.Context())
	agent2Done := make(chan error, 1)
	go func() { agent2Done <- client2.DialAndRunOnce(agent2Ctx) }()
	waitView := func(ch <-chan netmap.CandidateView, label string) netmap.CandidateView {
		t.Helper()
		timer := time.NewTimer(testOpTimeout)
		defer timer.Stop()
		select {
		case v := <-ch:
			return v
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", label)
			return netmap.CandidateView{}
		}
	}
	baseView := waitView(applier2.views, "baseline snapshot for agent2")
	if !baseView.IsSnapshot {
		t.Fatal("initial netmap was not a full snapshot")
	}

	// Take the encrypted backup while the controller is live.
	backupFile := env.backup()

	// Issue a relay token right after the backup so its issued_at precedes the restore cutoff.
	issuer, err := relayissue.New(relayissue.Config{
		Store:        env.repo,
		Keys:         env.relayKeys,
		ControllerID: testControllerID,
		Now:          env.clock,
	})
	if err != nil {
		t.Fatalf("relayissue.New: %v", err)
	}
	defer issuer.Close()
	tokResp, err := issuer.IssueRelayTokens(t.Context(), netAID, node1ID, env.clock().Add(time.Hour).Unix(), &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{node2ID.String()},
	})
	if err != nil || len(tokResp.GetResults()) != 1 || len(tokResp.GetResults()[0].GetToken()) == 0 {
		t.Fatalf("IssueRelayTokens: err=%v resp=%v", err, tokResp)
	}
	preRestoreToken := append([]byte(nil), tokResp.GetResults()[0].GetToken()...)

	// Advance the clock and mutate state that the backup does NOT know:
	// 1. Publish a policy in net-a (raises policy_revision above the backup).
	// 2. Disable node1.
	// 3. Revoke the pre-auth key.
	// 4. Retire relay signing key 1 as compromised and replace it with key 2 (raises feed_revision).
	env.advance(10 * time.Second)
	now := env.clock().Unix()

	curPolicy, err := env.repo.ReadPolicy(t.Context(), netAID, now)
	if err != nil {
		t.Fatalf("ReadPolicy: %v", err)
	}
	docID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.repo.PublishPolicy(t.Context(), store.PublishPolicyParams{
		NetworkID:  netAID,
		DocumentID: docID,
		Document:   curPolicy.Document,
		UserID:     ownerID,
		Actor:      auth.Actor(ownerID),
		NowUnix:    now,
	}); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}

	if _, err := env.repo.TransitionNodeState(t.Context(), store.TransitionNodeStateParams{
		NetworkID: netAID,
		NodeID:    node1ID,
		ToState:   store.NodeStateDisabled,
		NowUnix:   now,
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionNodeDisable,
			TargetType: "node",
			TargetID:   &node1ID,
			Outcome:    "success",
			OccurredAt: now,
		},
	}); err != nil {
		t.Fatalf("disable node1: %v", err)
	}

	pakPage, err := env.repo.ListPreAuthCredentials(t.Context(), netAID, store.PageRequest{Limit: 10})
	if err != nil || len(pakPage.Items) == 0 {
		t.Fatalf("ListPreAuthCredentials: err=%v len=%d", err, len(pakPage.Items))
	}
	credID := pakPage.Items[0].CredentialID
	if _, err := env.repo.RevokePreAuthCredential(t.Context(), store.RevokePreAuthCredentialParams{
		NetworkID:    netAID,
		CredentialID: credID,
		RevokedAt:    now,
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionPreAuthRevoke,
			TargetType: "preauth_key",
			TargetID:   &credID,
			Outcome:    "success",
			OccurredAt: now,
		},
	}); err != nil {
		t.Fatalf("RevokePreAuthCredential: %v", err)
	}

	var keySeed2 [relaykey.SeedSize]byte
	if _, err := rand.Read(keySeed2[:]); err != nil {
		t.Fatal(err)
	}
	keyID2, keyPub2 := env.relayKeys.Add(keySeed2)
	if _, err := env.repo.RetireAndReplaceRelaySigningKey(t.Context(), store.RetireAndReplaceRelaySigningKeyParams{
		KeyID:       keyID1,
		NowUnix:     now,
		Compromised: true,
		Replacement: &store.CreateRelaySigningKeyParams{
			KeyID:      keyID2,
			PublicKey:  keyPub2,
			CreatedAt:  now,
			ActivateAt: now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionRelayKeyGenerate,
				TargetType: "relay_key",
				Outcome:    "success",
				OccurredAt: now,
			},
		},
		Audit: store.AuditInput{
			Actor:      "test",
			Action:     store.AuditActionRelayKeyRetire,
			TargetType: "relay_key",
			Outcome:    "success",
			OccurredAt: now,
		},
	}); err != nil {
		t.Fatalf("RetireAndReplaceRelaySigningKey: %v", err)
	}

	// Let the relay feed client fetch the newer post-backup feed state.
	if err := relayClient.FetchOnce(t.Context()); err != nil {
		t.Fatalf("post-backup relay FetchOnce: %v", err)
	}

	// Wait for agent2 to observe the newer post-backup revision (from disable / policy publish).
	newerView := waitView(applier2.views, "post-backup update for agent2")
	for newerView.PolicyRevision <= baseView.PolicyRevision {
		newerView = waitView(applier2.views, "post-backup higher policy revision for agent2")
	}

	// Stop agent2 cleanly before stopping the controller.
	cancelAgent2()
	if err := <-agent2Done; err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("agent2 stopped with: %v", err)
	}

	// Stop controller, restore backup, and restart on the exact same DB path and address.
	env.stopController()
	env.advance(10 * time.Second)
	env.restore(backupFile)
	env.startController()

	// (a) The same relay client holding the newer feed state accepts the restored
	// controller without restarting the relay, and refuses the pre-restore token.
	if err := relayClient.FetchOnce(t.Context()); err != nil {
		t.Fatalf("(a) relay client rejected restored controller: %v", err)
	}
	if _, err := verifier.AdmitWithProof(preRestoreToken, env.clock(), func(relaytoken.Claims) error { return nil }); !errors.Is(err, relaytoken.ErrRefused) {
		t.Fatalf("(a) pre-restore relay token was accepted after restore: %v", err)
	}

	// (d) Old admin session and API token are refused after restore.
	if res, _ := env.apiDo(http.MethodGet, "/api/v1/me", "", sessCookies, "", ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("(d) old session /me = %d, want 401", res.StatusCode)
	}
	if res, _ := env.apiDo(http.MethodGet, "/api/v1/networks", "", nil, "", apiToken); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("(d) old API token /networks = %d, want 401", res.StatusCode)
	}

	// (e) The pre-auth key revoked after backup (and revoked by restore) cannot enroll a node.
	postID, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	postOpID := make([]byte, 16)
	if _, err := rand.Read(postOpID); err != nil {
		t.Fatal(err)
	}
	enrollCtx, cancelEnroll := context.WithTimeout(t.Context(), testOpTimeout)
	_, enrollErr := control.Enroll(enrollCtx, control.EnrollmentConfig{
		ControllerURL: env.ctrlURL,
		RootCAs:       env.roots,
		Identity:      postID,
		PreAuthKey:    pak,
		ControllerID:  testControllerID,
		NetworkID:     netAID.String(),
		ClientOpID:    postOpID,
	})
	cancelEnroll()
	if enrollErr == nil {
		t.Fatal("(e) pre-auth key enrolled a node after restore")
	}

	// (c) Every node is disabled until an administrator enables it, and an agent gets no peers before that.
	counts, err := env.repo.CountNetworkNodes(t.Context(), netAID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Active != 0 || counts.Disabled != 2 {
		t.Fatalf("(c) expected 0 active / 2 disabled nodes after restore, got active=%d disabled=%d", counts.Active, counts.Disabled)
	}
	disabledCtx, cancelDisabled := context.WithTimeout(t.Context(), testOpTimeout)
	err = client2.DialAndRunOnce(disabledCtx)
	cancelDisabled()
	if err == nil {
		t.Fatal("(c) disabled agent connected to restored controller")
	}
	if peers := rx2.AuthorizedPeers(); len(peers) != 0 {
		t.Fatalf("(c) agent kept %d authorized peers after rejected reconnect", len(peers))
	}

	// (b) An agent with a newer netmap never applies an older revision as a delta,
	// and accepts the restored controller only by a full snapshot.
	oldDelta := &controlv1.NetmapEnvelope{
		ProtocolMajor:   controlproto.SupportedProtocolMajor,
		ProtocolMinor:   newerView.ProtocolMinor,
		NetworkId:       netAID.String(),
		RecipientNodeId: node2ID.String(),
		HistoryEpoch:    newerView.HistoryEpoch,
		Seq:             newerView.Seq + 1,
		BaseSeq:         newerView.Seq,
		PolicyRevision:  baseView.PolicyRevision,
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: &controlv1.NetmapDelta{},
		},
	}
	if err := rx2.HandleNetmap(t.Context(), oldDelta); err == nil {
		t.Fatal("(b) receiver accepted an older policy revision as a delta")
	}

	// Enable both nodes as administrator.
	now = env.clock().Unix()
	for _, nid := range []store.ID{node1ID, node2ID} {
		idCopy := nid
		if _, err := env.repo.TransitionNodeState(t.Context(), store.TransitionNodeStateParams{
			NetworkID: netAID,
			NodeID:    idCopy,
			ToState:   store.NodeStateActive,
			NowUnix:   now,
			Audit: store.AuditInput{
				Actor:      "test",
				Action:     store.AuditActionNodeEnable,
				TargetType: "node",
				TargetID:   &idCopy,
				Outcome:    "success",
				OccurredAt: now,
			},
		}); err != nil {
			t.Fatalf("enable node %s: %v", nid, err)
		}
	}

	// Reconnect agent2 (holding its newer pre-restore floor) to the restored controller.
	agent2Ctx, cancelAgent2 = context.WithCancel(t.Context())
	agent2Done = make(chan error, 1)
	go func() { agent2Done <- client2.DialAndRunOnce(agent2Ctx) }()
	restoredView := waitView(applier2.views, "restored full snapshot for agent2")
	cancelAgent2()
	if err := <-agent2Done; err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("agent2 after restore stopped with: %v", err)
	}
	if !restoredView.IsSnapshot {
		t.Fatal("(b) restored controller did not start stream with a full snapshot")
	}
	if restoredView.HistoryEpoch <= newerView.HistoryEpoch {
		t.Fatalf("(b) restored history_epoch %d did not exceed pre-restore %d", restoredView.HistoryEpoch, newerView.HistoryEpoch)
	}
	if restoredView.PolicyRevision <= newerView.PolicyRevision {
		t.Fatalf("(b) restored policy_revision %d did not exceed pre-restore %d", restoredView.PolicyRevision, newerView.PolicyRevision)
	}

	// Ensure node1 can also reconnect after being enabled.
	applier1 := newChanApplier()
	rx1, err := netmap.NewReceiver(netmap.ReceiverConfig{
		NetworkID:      netAID.String(),
		NodeID:         node1ID.String(),
		SelfNodePubKey: id1.PublicKeys().Node,
		Applier:        applier1,
		WallNow:        env.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	auth1, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
		Identity:     id1,
		ControllerID: testControllerID,
		NetworkID:    netAID.String(),
		NodeID:       node1ID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	client1, err := control.NewClient(control.ClientConfig{
		ControllerURL: env.ctrlURL,
		RootCAs:       env.roots,
		Authenticator: auth1,
		NetmapHandler: rx1,
	})
	if err != nil {
		t.Fatal(err)
	}
	agent1Ctx, cancelAgent1 := context.WithCancel(t.Context())
	agent1Done := make(chan error, 1)
	go func() { agent1Done <- client1.DialAndRunOnce(agent1Ctx) }()
	v1 := waitView(applier1.views, "restored snapshot for agent1")
	cancelAgent1()
	if err := <-agent1Done; err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("agent1 after restore stopped with: %v", err)
	}
	if !v1.IsSnapshot {
		t.Fatal("agent1 did not receive a full snapshot after enable")
	}

	// (f) Audit log holds exactly one system.restore event and one network.restore event
	// for each network, without any secret canary.
	sysPage, err := env.repo.QueryAuditEvents(t.Context(), store.AuditQuery{
		Global: true,
		Action: store.AuditActionSystemRestore,
		Page:   store.PageRequest{Limit: 50},
	})
	if err != nil {
		t.Fatalf("QueryAuditEvents system.restore: %v", err)
	}
	if len(sysPage.Items) != 1 {
		t.Fatalf("(f) got %d system.restore events, want 1", len(sysPage.Items))
	}
	for _, tc := range []struct {
		name string
		id   store.ID
	}{
		{"net-a", netAID},
		{"net-b", netBID},
	} {
		netID := tc.id
		netPage, err := env.repo.QueryAuditEvents(t.Context(), store.AuditQuery{
			NetworkID: &netID,
			Action:    store.AuditActionNetworkRestore,
			Page:      store.PageRequest{Limit: 50},
		})
		if err != nil {
			t.Fatalf("QueryAuditEvents network.restore %s: %v", tc.name, err)
		}
		if len(netPage.Items) != 1 {
			t.Fatalf("(f) %s: got %d network.restore events, want 1", tc.name, len(netPage.Items))
		}
	}

	// Scan all audit events and controller logs for secrets.
	allAudits, err := env.repo.QueryAuditEvents(t.Context(), store.AuditQuery{
		Page: store.PageRequest{Limit: 200},
	})
	if err != nil {
		t.Fatalf("QueryAuditEvents all: %v", err)
	}
	var corpus strings.Builder
	for _, ev := range allAudits.Items {
		corpus.WriteString(ev.Actor)
		corpus.WriteByte(' ')
		corpus.WriteString(ev.MetadataJSON)
		corpus.WriteByte('\n')
	}
	corpus.WriteString(env.ctrlLogs.String())
	haystack := corpus.String()

	canaries := []struct {
		name  string
		value string
	}{
		{"age identity", env.ageIdentity},
		{"pepper hex", hex.EncodeToString(env.pepperBytes[:])},
		{"totp key hex", hex.EncodeToString(env.totpKeyBytes[:])},
		{"preauth key", pak.WireValue()},
		{"admin password", testPassword},
		{"totp secret", totpSecret},
		{"api token", apiToken},
		{"relay key seed 1 hex", hex.EncodeToString(keySeed1[:])},
		{"relay key seed 2 hex", hex.EncodeToString(keySeed2[:])},
	}
	for _, c := range sessCookies {
		canaries = append(canaries, struct{ name, value string }{"session cookie", c.Value})
	}
	for _, canary := range canaries {
		if canary.value != "" && strings.Contains(haystack, canary.value) {
			t.Fatalf("(f) secret canary %q leaked into audit log or controller logs", canary.name)
		}
	}
}
