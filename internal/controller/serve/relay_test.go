package serve

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/relayfeed"
	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const relayTestControllerID = "controller.test"

type memoryKeys map[[relaykey.KeyIDSize]byte][relaykey.SeedSize]byte

func (m memoryKeys) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	seed, ok := m[id]
	if !ok {
		return relaykey.Key{}, relaykey.ErrNotFound
	}
	return relaykey.FromSeed(seed), nil
}

type relaySigner struct{ priv ed25519.PrivateKey }

func (s relaySigner) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignChallenge(s.priv, p)
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func openRelayTestRepo(t *testing.T) *sqlite.Store {
	t.Helper()
	repo, err := sqlite.Open(t.Context(), sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := repo.Close(); err != nil {
			t.Errorf("close test repository: %v", err)
		}
	})
	return repo
}

func relayTestAudit(action string, now int64) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: action, TargetType: "relay", Outcome: "success", OccurredAt: now}
}

func addSigningKey(t *testing.T, repo *sqlite.Store) (memoryKeys, [relaykey.KeyIDSize]byte) {
	t.Helper()
	var seed [relaykey.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	key := relaykey.FromSeed(seed)
	id, _ := key.KeyID()
	pub, _ := key.PublicKey()
	key.Zero()
	now := time.Now().Unix()
	if _, err := repo.GenerateRelaySigningKey(t.Context(), store.CreateRelaySigningKeyParams{
		KeyID: id, PublicKey: pub, CreatedAt: now, ActivateAt: now,
		Audit: relayTestAudit(store.AuditActionRelayKeyGenerate, now),
	}); err != nil {
		t.Fatal(err)
	}
	return memoryKeys{id: seed}, id
}

func relayTestConfig(repo store.Repository, cert tls.Certificate) Config {
	var pep [pepper.Size]byte
	copy(pep[:], "0123456789abcdef0123456789abcdef")
	return Config{
		ControllerID: relayTestControllerID,
		Repo:         repo,
		Pepper:       pepper.FromBytes(pep),
		Certificates: []tls.Certificate{cert},
		ListenAddr:   "127.0.0.1:0",
	}
}

func TestRun_RelayFetchesStateThroughTheControllerListener(t *testing.T) {
	repo := openRelayTestRepo(t)
	keys, _ := addSigningKey(t, repo)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	relayID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	params := store.CreateRelayParams{
		RelayID: relayID, Name: "relay-1", Hostname: "relay-1.zhlab.test", TLSServerName: "relay-1.zhlab.test",
		TCPPort: 443, UDPSTUNPort: 3478, NowUnix: now,
		Audit: relayTestAudit(store.AuditActionRelayAdd, now),
	}
	copy(params.IdentityPubKey[:], pub)
	if _, err := repo.AddRelay(t.Context(), params); err != nil {
		t.Fatal(err)
	}

	cert := testServeCertificate(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready := make(chan struct{})
	var logs lockedBuffer
	cfg := relayTestConfig(repo, cert)
	cfg.ListenAddr = addr
	cfg.RelayKeys = keys
	cfg.Stdout = readyWriter{ready}
	cfg.Stderr = &logs
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run ended early: %v", err)
	}

	fetch := func(signer relaySigner) error {
		client, err := feed.NewClient(feed.Config{
			RelayID: relayID.String(), ControllerID: relayTestControllerID, ControllerURL: "https://" + addr,
			RootCAs: pool, Signer: signer, Verifier: relaytoken.NewVerifier(), Codec: relayproto.Codec{},
		})
		if err != nil {
			t.Fatal(err)
		}
		return client.FetchOnce(t.Context())
	}
	if err := fetch(relaySigner{priv}); err != nil {
		t.Fatalf("registered relay could not fetch state: %v", err)
	}
	if strings.Contains(logs.String(), "event=relay_feed") {
		t.Fatalf("successful fetch was logged: %q", logs.String())
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := fetch(relaySigner{other}); !errors.Is(err, feed.ErrUnauthenticated) {
		t.Fatalf("fetch with another key = %v, want ErrUnauthenticated", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if !strings.Contains(logs.String(), "event=relay_feed outcome=failure reason=unauthenticated") {
		t.Fatalf("missing refusal event in %q", logs.String())
	}
	if strings.Contains(logs.String(), relayID.String()) {
		t.Fatal("AB-21: relay ID reached the log")
	}
}

type readyWriter struct{ ready chan struct{} }

func (w readyWriter) Write(p []byte) (int, error) {
	close(w.ready)
	return len(p), nil
}

func TestRun_RefusesToStartWithoutItsRelaySigningKey(t *testing.T) {
	repo := openRelayTestRepo(t)
	addSigningKey(t, repo)
	var logs bytes.Buffer
	cfg := relayTestConfig(repo, testServeCertificate(t))
	cfg.RelayKeys = memoryKeys{}
	cfg.Stderr = &logs
	if err := Run(t.Context(), cfg); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("Run() = %v, want ErrInvalidInput", err)
	}
	if !strings.Contains(logs.String(), "event=start outcome=failure") || strings.Contains(logs.String(), "event=listen") {
		t.Fatalf("unexpected events: %q", logs.String())
	}
}

func TestRelayFeedObserver_BoundsLimitedEvents(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(1770000000, 0)
	o := &relayFeedObserver{events: NewEventLogger(&logs), now: func() time.Time { return now }}
	for range 100 {
		o.ObserveFetchState(relayfeed.OutcomeLimited)
	}
	now = now.Add(relayFeedLimitedInterval)
	o.ObserveFetchState(relayfeed.OutcomeLimited)
	o.ObserveFetchState(relayfeed.OutcomeSuccess)
	if got := strings.Count(logs.String(), "event=relay_feed"); got != 2 {
		t.Fatalf("logged %d events, want 2: %q", got, logs.String())
	}
}

func TestMaintenancePass_PrunesRelayRevocations(t *testing.T) {
	failure := errors.New("prune failed")
	var seen int64
	p := &maintainedPublisher{
		now: func() time.Time { return time.Unix(1770000000, 0) },
		repo: retentionRepo{
			prune:            func(context.Context, int64) error { return nil },
			pruneRevocations: func(_ context.Context, now int64) error { seen = now; return failure },
		},
	}
	if err := p.pass(t.Context()); !errors.Is(err, failure) || seen != 1770000000 {
		t.Fatalf("pass() = %v at %d", err, seen)
	}
}

var _ relayissue.KeyLoader = memoryKeys(nil)
