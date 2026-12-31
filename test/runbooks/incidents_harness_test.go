package runbooks_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/preauthkey"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	incidentControllerID = "controller.runbooks.test"
	incidentOpTimeout    = 20 * time.Second
)

// memRelayKeyDir implements both admin.RelayKeyDir and relayissue.KeyLoader in
// memory so Windows hosts can run admin relay-key commands without Linux file
// ownership checks.
type memRelayKeyDir struct {
	mu   sync.RWMutex
	keys map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte
}

func newMemRelayKeyDir() *memRelayKeyDir {
	return &memRelayKeyDir{keys: make(map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte)}
}

func (m *memRelayKeyDir) Generate() (relaykey.Key, [relaykey.KeyIDSize]byte, error) {
	var seed [relaykey.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, err
	}
	k := relaykey.FromSeed(seed)
	id, ok := k.KeyID()
	if !ok {
		k.Zero()
		return relaykey.Key{}, [relaykey.KeyIDSize]byte{}, relaykey.ErrInvalidKey
	}
	m.mu.Lock()
	m.keys[id] = seed
	m.mu.Unlock()
	return k, id, nil
}

func (m *memRelayKeyDir) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	m.mu.RLock()
	seed, ok := m.keys[id]
	m.mu.RUnlock()
	if !ok {
		return relaykey.Key{}, relaykey.ErrNotFound
	}
	return relaykey.FromSeed(seed), nil
}

func (m *memRelayKeyDir) Remove(id [relaykey.KeyIDSize]byte) error {
	m.mu.Lock()
	delete(m.keys, id)
	m.mu.Unlock()
	return nil
}

func (m *memRelayKeyDir) List() ([][relaykey.KeyIDSize]byte, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([][relaykey.KeyIDSize]byte, 0, len(m.keys))
	for id := range m.keys {
		out = append(out, id)
	}
	return out, 0, nil
}

type incidentRelaySigner struct{ priv ed25519.PrivateKey }

func (s incidentRelaySigner) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignChallenge(s.priv, p)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

type startSignalWriter struct {
	ready chan struct{}
	once  sync.Once
}

func (w *startSignalWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.ready) })
	return len(p), nil
}

type viewChanApplier struct {
	views chan netmap.CandidateView
	errs  chan error
}

func newViewChanApplier() *viewChanApplier {
	return &viewChanApplier{
		views: make(chan netmap.CandidateView, 32),
		errs:  make(chan error, 16),
	}
}

func (a *viewChanApplier) ApplyView(_ context.Context, view netmap.CandidateView) error {
	select {
	case a.views <- view:
	default:
	}
	return nil
}

func (a *viewChanApplier) OnIntegrityError(_ context.Context, err error) {
	select {
	case a.errs <- err:
	default:
	}
}

type incidentAgent struct {
	identity *keys.Identity
	nodeID   store.ID
	applier  *viewChanApplier
	rx       *netmap.Receiver
	client   *control.Client
	cancel   context.CancelFunc
	done     chan error
}

func (a *incidentAgent) start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	a.cancel = cancel
	a.done = done
	go func() { done <- a.client.DialAndRunOnce(runCtx) }()
}

func (a *incidentAgent) stop() error {
	if a.cancel == nil {
		return nil
	}
	a.cancel()
	err := <-a.done
	a.cancel = nil
	a.done = nil
	return err
}

func (a *incidentAgent) waitView(t *testing.T, label string) netmap.CandidateView {
	t.Helper()
	timer := time.NewTimer(incidentOpTimeout)
	defer timer.Stop()
	select {
	case v := <-a.applier.views:
		return v
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", label)
		return netmap.CandidateView{}
	}
}

func (a *incidentAgent) waitUntil(t *testing.T, label string, match func(netmap.CandidateView) bool) netmap.CandidateView {
	t.Helper()
	deadline := time.NewTimer(incidentOpTimeout)
	defer deadline.Stop()
	for {
		select {
		case v := <-a.applier.views:
			if match(v) {
				return v
			}
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", label)
			return netmap.CandidateView{}
		}
	}
}

func viewHasPeer(v netmap.CandidateView, peerID store.ID) bool {
	want := peerID.String()
	for _, p := range v.EffectiveView.GetPeers() {
		if p.GetNodeId() == want {
			return true
		}
	}
	return false
}

func viewHasRelay(v netmap.CandidateView, relayID store.ID) bool {
	want := relayID.String()
	for _, r := range v.EffectiveView.GetRelayMap().GetRelays() {
		if r.GetRelayId() == want {
			return true
		}
	}
	return false
}

type incidentEnv struct {
	t *testing.T

	base       string
	dbPath     string
	pepperPath string
	pepBytes   [pepper.Size]byte
	keyDirPath string
	relayKeys  *memRelayKeyDir
	listenAddr string
	ctrlURL    string
	cert       tls.Certificate
	roots      *x509.CertPool
	adminOpts  admin.Options

	nowMu sync.Mutex
	now   time.Time

	repo       *sqlite.Store
	ctrlCancel context.CancelFunc
	ctrlDone   chan error
	ctrlLogs   syncBuffer
	issuer     *relayissue.Issuer
}

func newIncidentEnv(t *testing.T) *incidentEnv {
	t.Helper()
	base := t.TempDir()
	dbDir := filepath.Join(base, "db")
	secDir := filepath.Join(base, "secrets")
	keyDirPath := filepath.Join(base, "relay-keys")
	for _, d := range []string{dbDir, secDir, keyDirPath} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	var pepBytes [pepper.Size]byte
	if _, err := rand.Read(pepBytes[:]); err != nil {
		t.Fatal(err)
	}
	pepperPath := filepath.Join(secDir, "controller.pepper")
	if err := os.WriteFile(pepperPath, pepBytes[:], 0o600); err != nil {
		t.Fatal(err)
	}

	cert, roots := newIncidentLoopbackCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dbDir, "controller.db")
	keysDir := newMemRelayKeyDir()
	env := &incidentEnv{
		t:          t,
		base:       base,
		dbPath:     dbPath,
		pepperPath: pepperPath,
		pepBytes:   pepBytes,
		keyDirPath: keyDirPath,
		relayKeys:  keysDir,
		listenAddr: addr,
		ctrlURL:    "https://" + addr,
		cert:       cert,
		roots:      roots,
		now:        time.Now().UTC().Truncate(time.Second),
	}
	env.adminOpts = admin.Options{
		HostGuard: admin.NewHostGuardForTesting(func() int { return 0 }),
		OpenRelayKeyDir: func(_, _ string) (admin.RelayKeyDir, error) {
			return keysDir, nil
		},
		Now: env.clock,
	}

	s, err := sqlite.Open(t.Context(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("sqlite.Close: %v", err)
	}
	env.adminOK("admin", "bootstrap", "--db", dbPath)
	return env
}

func (e *incidentEnv) clock() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *incidentEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *incidentEnv) adminOK(args ...string) string {
	e.t.Helper()
	var stdout, stderr bytes.Buffer
	code := admin.RunWithOptions(e.t.Context(), args, &stdout, &stderr, "test", e.adminOpts)
	if code != admin.ExitOK {
		e.t.Fatalf("admin %v exit=%d stderr=%q stdout=%q", args, code, stderr.String(), stdout.String())
	}
	return stdout.String()
}

func (e *incidentEnv) startController() {
	e.t.Helper()
	repo, err := sqlite.OpenExisting(e.t.Context(), sqlite.Config{Path: e.dbPath})
	if err != nil {
		e.t.Fatalf("sqlite.OpenExisting: %v", err)
	}
	e.repo = repo

	issuer, err := relayissue.New(relayissue.Config{
		Store:        repo,
		Keys:         e.relayKeys,
		ControllerID: incidentControllerID,
		Now:          e.clock,
	})
	if err != nil {
		_ = repo.Close()
		e.t.Fatalf("relayissue.New: %v", err)
	}
	e.issuer = issuer

	ready := &startSignalWriter{ready: make(chan struct{})}
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan error, 1)
	e.ctrlCancel = cancel
	e.ctrlDone = done

	cfg := serve.Config{
		ControllerID: incidentControllerID,
		Repo:         repo,
		Pepper:       pepper.FromBytes(e.pepBytes),
		Certificates: []tls.Certificate{e.cert},
		ListenAddr:   e.listenAddr,
		RelayKeys:    e.relayKeys,
		Now:          e.clock,
		Stdout:       ready,
		Stderr:       &e.ctrlLogs,
	}
	go func() { done <- serve.Run(ctx, cfg) }()

	timer := time.NewTimer(incidentOpTimeout)
	defer timer.Stop()
	select {
	case <-ready.ready:
	case err := <-done:
		e.stopController()
		e.t.Fatalf("controller stopped before ready: %v", err)
	case <-timer.C:
		e.stopController()
		e.t.Fatal("controller start timed out")
	}
}

func (e *incidentEnv) stopController() {
	e.t.Helper()
	if e.ctrlCancel != nil {
		e.ctrlCancel()
		timer := time.NewTimer(incidentOpTimeout)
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
	if e.issuer != nil {
		e.issuer.Close()
		e.issuer = nil
	}
	if e.repo != nil {
		if err := e.repo.Close(); err != nil {
			e.t.Errorf("repo close error: %v", err)
		}
		e.repo = nil
	}
}

func (e *incidentEnv) createNetwork(name, ipv4Prefix string) store.ID {
	e.t.Helper()
	out := e.adminOK("admin", "network", "create", "--db", e.dbPath, "--name", name, "--ipv4-prefix", ipv4Prefix)
	raw := fieldValue(out, "id")
	id, err := store.ParseID(raw)
	if err != nil {
		e.t.Fatalf("parse network id from %q: %v", out, err)
	}
	return id
}

func (e *incidentEnv) createReusablePreAuthKey(networkName string) (credID store.ID, key preauthkey.Key) {
	e.t.Helper()
	out := e.adminOK("admin", "preauth-key", "create",
		"--db", e.dbPath,
		"--network", networkName,
		"--pepper-file", e.pepperPath,
		"--reusable",
	)
	rawID := fieldValue(out, "credential_id")
	rawKey := fieldValue(out, "key")
	if rawID == "" || rawKey == "" {
		e.t.Fatalf("missing pre-auth key fields in %q", out)
	}
	credID, err := store.ParseID(rawID)
	if err != nil {
		e.t.Fatalf("parse credential_id: %v", err)
	}
	key, err = preauthkey.Parse(rawKey)
	if err != nil {
		e.t.Fatalf("parse pre-auth key: %v", err)
	}
	return credID, key
}

func (e *incidentEnv) enrollAgent(netID store.ID, key preauthkey.Key) *incidentAgent {
	e.t.Helper()
	id, err := keys.Generate()
	if err != nil {
		e.t.Fatalf("keys.Generate: %v", err)
	}
	opID := make([]byte, 16)
	if _, err := rand.Read(opID); err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(e.t.Context(), incidentOpTimeout)
	defer cancel()
	self, err := control.Enroll(ctx, control.EnrollmentConfig{
		ControllerURL: e.ctrlURL,
		RootCAs:       e.roots,
		Identity:      id,
		PreAuthKey:    key,
		ControllerID:  incidentControllerID,
		NetworkID:     netID.String(),
		ClientOpID:    opID,
	})
	if err != nil {
		e.t.Fatalf("control.Enroll: %v", err)
	}
	nodeID, err := store.ParseID(self.GetNodeId())
	if err != nil {
		e.t.Fatalf("parse node_id: %v", err)
	}
	return e.buildAgent(netID, id, nodeID)
}

func (e *incidentEnv) buildAgent(netID store.ID, id *keys.Identity, nodeID store.ID) *incidentAgent {
	e.t.Helper()
	applier := newViewChanApplier()
	rx, err := netmap.NewReceiver(netmap.ReceiverConfig{
		NetworkID:      netID.String(),
		NodeID:         nodeID.String(),
		SelfNodePubKey: id.PublicKeys().Node,
		Applier:        applier,
		WallNow:        e.clock,
	})
	if err != nil {
		e.t.Fatalf("netmap.NewReceiver: %v", err)
	}
	auth, err := control.NewMachineAuthenticator(control.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: incidentControllerID,
		NetworkID:    netID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		e.t.Fatalf("NewMachineAuthenticator: %v", err)
	}
	client, err := control.NewClient(control.ClientConfig{
		ControllerURL: e.ctrlURL,
		RootCAs:       e.roots,
		Authenticator: auth,
		NetmapHandler: rx,
	})
	if err != nil {
		e.t.Fatalf("control.NewClient: %v", err)
	}
	return &incidentAgent{
		identity: id,
		nodeID:   nodeID,
		applier:  applier,
		rx:       rx,
		client:   client,
	}
}

func (e *incidentEnv) addEchoGrant(netID, srcID, dstID store.ID) {
	e.t.Helper()
	grantID, err := store.NewID()
	if err != nil {
		e.t.Fatal(err)
	}
	now := e.clock().Unix()
	if _, err := e.repo.CreateEchoGrant(e.t.Context(), store.CreateEchoGrantParams{
		GrantID:      grantID,
		NetworkID:    netID,
		SourceNodeID: srcID,
		DestNodeID:   dstID,
		CreatedAt:    now,
		CreatedBy:    "test",
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       store.AuditActionGrantCreate,
			TargetType:   "grant",
			TargetID:     &grantID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   now,
		},
	}); err != nil {
		e.t.Fatalf("CreateEchoGrant: %v", err)
	}
}

func (e *incidentEnv) generateRelaySigningKey() string {
	e.t.Helper()
	out := e.adminOK("admin", "relay-key", "generate",
		"--db", e.dbPath,
		"--relay-key-dir", e.keyDirPath,
	)
	keyID := fieldValue(out, "key_id")
	if keyID == "" {
		e.t.Fatalf("missing key_id in %q", out)
	}
	return keyID
}

func (e *incidentEnv) addRelay(name, hostname string) (store.ID, ed25519.PrivateKey) {
	e.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	out := e.adminOK("admin", "relay", "add",
		"--db", e.dbPath,
		"--name", name,
		"--hostname", hostname,
		"--tls-name", hostname,
		"--identity-key", base64.RawURLEncoding.EncodeToString(pub),
	)
	id, err := store.ParseID(fieldValue(out, "relay_id"))
	if err != nil {
		e.t.Fatalf("parse relay_id from %q: %v", out, err)
	}
	return id, priv
}

func (e *incidentEnv) newRelayFeedClient(relayID store.ID, priv ed25519.PrivateKey) (*feed.Client, *relaytoken.Verifier) {
	e.t.Helper()
	verifier := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(e.clock))
	client, err := feed.NewClient(feed.Config{
		RelayID:       relayID.String(),
		ControllerID:  incidentControllerID,
		ControllerURL: e.ctrlURL,
		RootCAs:       e.roots,
		Signer:        incidentRelaySigner{priv: priv},
		Verifier:      verifier,
		Codec:         relayproto.Codec{},
		Now:           e.clock,
	})
	if err != nil {
		e.t.Fatalf("feed.NewClient: %v", err)
	}
	return client, verifier
}

func (e *incidentEnv) issueRelayToken(netID, srcID, dstID, relayID store.ID) []byte {
	e.t.Helper()
	resp, err := e.issuer.IssueRelayTokens(e.t.Context(), netID, srcID, e.clock().Add(time.Hour).Unix(), &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	})
	if err != nil {
		e.t.Fatalf("IssueRelayTokens: %v", err)
	}
	if len(resp.GetResults()) != 1 {
		e.t.Fatalf("IssueRelayTokens got %d results, want 1", len(resp.GetResults()))
	}
	return append([]byte(nil), resp.GetResults()[0].GetToken()...)
}

func newIncidentLoopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: incidentControllerID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{incidentControllerID},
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
