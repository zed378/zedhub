package abuse

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/serve"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/preauthkey"
)

const (
	joinE2EControllerID = "controller.join.test"
	joinE2EPassword     = "synthetic member pass phrase"
	joinE2ESessionName  = "__Host-zedhub_session"
)

type joinE2EClock struct {
	mu  sync.Mutex
	now time.Time
}

func newJoinE2EClock() *joinE2EClock {
	return &joinE2EClock{now: time.Now().UTC()}
}

func (c *joinE2EClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

type joinReadyWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func newJoinReadyWriter() *joinReadyWriter {
	return &joinReadyWriter{ready: make(chan struct{})}
}

func (w *joinReadyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	if strings.Contains(w.buf.String(), "zedhub-controller listening on") {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

type joinStubProtectedRecord struct {
	mu      sync.Mutex
	calls   int
	binding state.ExpectedBinding
}

func (r *joinStubProtectedRecord) Initialize(binding state.ExpectedBinding, enrolled bool) error {
	if enrolled {
		return errors.New("unexpected enrolled initialization")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.binding = binding
	return nil
}

type joinE2EHarness struct {
	t        *testing.T
	repo     *sqlite.Store
	pepRaw   [pepper.Size]byte
	clock    *joinE2EClock
	pki      abPKI
	origin   string
	dbPath   string
	cancel   context.CancelFunc
	done     chan error
	stopOnce sync.Once
	logs     bytes.Buffer
	client   *http.Client
}

func newJoinE2EHarness(t *testing.T) *joinE2EHarness {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("real identity.FileStore requires root on Linux (ADR-101)")
	}

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	var pepRaw, totpRaw [pepper.Size]byte
	if _, err := rand.Read(pepRaw[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(totpRaw[:]); err != nil {
		t.Fatal(err)
	}
	if totpRaw == pepRaw {
		totpRaw[0] ^= 0xff
	}

	// Reserve a loopback port for serve.Run so PublicOrigin matches the TLS listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatalf("release loopback probe: %v", err)
	}

	origin := "https://" + addr
	pki := newSyntheticPKI(t, "127.0.0.1")
	clock := newJoinE2EClock()
	stdout := newJoinReadyWriter()
	h := &joinE2EHarness{
		t:      t,
		repo:   repo,
		pepRaw: pepRaw,
		clock:  clock,
		pki:    pki,
		origin: origin,
		dbPath: dbPath,
		done:   make(chan error, 1),
	}

	srvCtx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() {
		h.done <- serve.Run(srvCtx, serve.Config{
			ControllerID:      joinE2EControllerID,
			Repo:              repo,
			Pepper:            pepper.FromBytes(pepRaw),
			Certificates:      []tls.Certificate{pki.serverCert},
			ListenAddr:        addr,
			SourceAttribution: transport.SourceAttributionDirectTCP,
			Now:               clock.Now,
			MonoNow:           clock.Now,
			AllocateIPs:       ipam.AllocateLowestFree,
			Accounts: &serve.AccountsConfig{
				TOTPKey:      pepper.FromBytes(totpRaw),
				PublicOrigin: origin,
			},
			Stdout: stdout,
			Stderr: &h.logs,
		})
	}()
	t.Cleanup(func() { h.stop() })

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	select {
	case <-stdout.ready:
	case err := <-h.done:
		t.Fatalf("controller exited before ready: %v", err)
	case <-waitCtx.Done():
		t.Fatal("controller readiness timed out")
	}

	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    pki.caPool,
			NextProtos: []string{"h2"},
		},
	}
	h.client = &http.Client{Transport: tr, Timeout: 10 * time.Second}
	t.Cleanup(func() { h.client.CloseIdleConnections() })
	return h
}

func (h *joinE2EHarness) stop() {
	h.stopOnce.Do(func() {
		h.cancel()
		err := <-h.done
		if err != nil {
			h.t.Errorf("controller shutdown: %v", err)
		}
	})
}

func (h *joinE2EHarness) createNetwork(name, ipv4Prefix string, requireApproval bool) store.ID {
	h.t.Helper()
	netID, err := store.NewID()
	if err != nil {
		h.t.Fatal(err)
	}
	nowUnix := h.clock.Now().Unix()
	if _, err := h.repo.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             name,
		IPv4Prefix:       ipv4Prefix,
		IPv6ULAPrefix:    "fd11:2233:4488::/48",
		RequireApproval:  requireApproval,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       store.AuditActionNetworkCreate,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		h.t.Fatalf("CreateNetwork: %v", err)
	}
	return netID
}

func (h *joinE2EHarness) createMember(username string, netID store.ID) store.ID {
	h.t.Helper()
	hasher, err := password.New()
	if err != nil {
		h.t.Fatalf("password.New: %v", err)
	}
	pw := []byte(joinE2EPassword)
	defer clear(pw)
	hash, err := hasher.Hash(context.Background(), pw)
	if err != nil {
		h.t.Fatalf("password.Hash: %v", err)
	}
	userID, err := store.NewID()
	if err != nil {
		h.t.Fatal(err)
	}
	nowUnix := h.clock.Now().Unix()
	if _, err := h.repo.CreateUser(context.Background(), store.CreateUserParams{
		UserID:       userID,
		Username:     username,
		DisplayName:  username,
		PasswordHash: hash,
		Grants:       []store.RoleGrant{{Role: store.RoleMember, NetworkID: &netID}},
		NowUnix:      nowUnix,
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       store.AuditActionUserCreate,
			TargetType:   "user",
			TargetID:     &userID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		h.t.Fatalf("CreateUser: %v", err)
	}
	return userID
}

func (h *joinE2EHarness) issuePreAuthKey(netID store.ID) (store.ID, preauthkey.Key) {
	h.t.Helper()
	k, err := preauthkey.Generate()
	if err != nil {
		h.t.Fatal(err)
	}
	tok := []byte(k.WireValue())
	defer clear(tok)
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(h.pepRaw, tok)
	if err != nil {
		h.t.Fatal(err)
	}
	credID, err := store.NewID()
	if err != nil {
		h.t.Fatal(err)
	}
	nowUnix := h.clock.Now().Unix()
	if _, err := h.repo.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        false,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "test",
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       "preauth_key.create",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		h.t.Fatalf("CreatePreAuthCredential: %v", err)
	}
	return credID, k
}

type joinAgent struct {
	dir  string
	id   *keys.Identity
	ids  *identity.FileStore
	prot *joinStubProtectedRecord
	prep *enrollflow.Preparer
}

func (h *joinE2EHarness) newAgent(name string) *joinAgent {
	h.t.Helper()
	dir := filepath.Join(h.t.TempDir(), name)
	idStore, err := identity.OpenFileStore(dir)
	if err != nil {
		h.t.Fatalf("identity.OpenFileStore: %v", err)
	}
	id, err := keys.Generate()
	if err != nil {
		h.t.Fatalf("keys.Generate: %v", err)
	}
	prot := &joinStubProtectedRecord{}
	// Leave Enroll nil so Preparer executes the real control.Enroll over TLS 1.3.
	prep, err := enrollflow.New(enrollflow.Config{
		ControllerURL:   h.origin,
		ControllerID:    joinE2EControllerID,
		RootCAs:         h.pki.caPool,
		Identity:        id,
		IdentityStore:   idStore,
		ProtectedRecord: prot,
	})
	if err != nil {
		h.t.Fatalf("enrollflow.New: %v", err)
	}
	return &joinAgent{dir: dir, id: id, ids: idStore, prot: prot, prep: prep}
}

func (h *joinE2EHarness) postJSON(path, body string, cookie *http.Cookie, csrf string) (int, []byte, []*http.Cookie) {
	h.t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, h.origin+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Origin", h.origin)
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatalf("read POST %s body: %v", path, err)
	}
	return res.StatusCode, raw, res.Cookies()
}

func assertNoJoinSecrets(t *testing.T, label string, data []byte, secrets ...string) {
	t.Helper()
	lower := bytes.ToLower(data)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if bytes.Contains(lower, []byte(strings.ToLower(s))) {
			t.Fatalf("AB-21: secret leaked in %s", label)
		}
	}
}

func assertNoJoinSecretsInDir(t *testing.T, dir string, secrets ...string) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		assertNoJoinSecrets(t, "agent file "+filepath.Base(path), data, secrets...)
		return nil
	}); err != nil {
		t.Fatalf("scan agent dir %s: %v", dir, err)
	}
}

func assertNoJoinSecretsInAudit(t *testing.T, repo *sqlite.Store, secrets ...string) {
	t.Helper()
	page, err := repo.ListAuditEvents(context.Background(), nil, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	raw, err := json.Marshal(page.Items)
	if err != nil {
		t.Fatal(err)
	}
	assertNoJoinSecrets(t, "audit log", raw, secrets...)
}

func assertFileExists(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Stat(path)
	if want && err != nil {
		t.Fatalf("expected file %s to exist: %v", filepath.Base(path), err)
	}
	if !want && !os.IsNotExist(err) {
		t.Fatalf("expected file %s to be absent, err=%v", filepath.Base(path), err)
	}
}

// TestAB01_LoginEndToEnd runs interactive login end to end against serve.Run
// over TLS 1.3 HTTP/2 with real SQLite, real control.Enroll, and a real
// identity.FileStore. Role member requires no TOTP (ADR-195), so password login
// returns an authenticated session directly.
func TestAB01_LoginEndToEnd(t *testing.T) {
	h := newJoinE2EHarness(t)
	ctx := context.Background()
	netID := h.createNetwork("join-login-net", "10.130.0.0/16", false)
	aliceID := h.createMember("alice", netID)
	agent := h.newAgent("agent-login")

	err := agent.prep.PrepareLogin(ctx, h.origin, netID.String(), true)
	var pending *localapi.PendingError
	if !errors.As(err, &pending) || pending.Reason != "login" {
		t.Fatalf("first PrepareLogin = %v, want pending login", err)
	}
	code := pending.UserCode
	wantFP := joincode.Fingerprint(agent.id.PublicKeys().Machine)
	if !joincode.IsCanonical(code) || pending.LoginOrigin != h.origin || pending.MachineFingerprint != wantFP {
		t.Fatalf("unexpected pending login fields: origin=%q fp_match=%t", pending.LoginOrigin, pending.MachineFingerprint == wantFP)
	}
	codeNoDash := strings.ReplaceAll(code, "-", "")
	secrets := []string{code, codeNoDash}

	assertNoJoinSecrets(t, "first login error", []byte(err.Error()), secrets...)
	assertFileExists(t, filepath.Join(agent.dir, identity.PendingFileName), true)
	assertFileExists(t, filepath.Join(agent.dir, identity.FileName), false)
	assertNoJoinSecretsInDir(t, agent.dir, secrets...)

	if _, err := h.repo.GetNodeByMachinePubKey(ctx, agent.id.PublicKeys().Machine); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("device became a node before confirmation: %v", err)
	}

	// Authenticate member alice over TLS 1.3 HTTP/2 to get a real session cookie and CSRF token.
	loginBody := fmt.Sprintf(`{"username":"alice","password":%q}`, joinE2EPassword)
	status, rawLogin, cookies := h.postJSON("/api/v1/auth/login", loginBody, nil, "")
	if status != http.StatusOK {
		t.Fatalf("member login status = %d", status)
	}
	var loginResp struct {
		Status    string `json:"status"`
		CSRFToken string `json:"csrfToken"`
	}
	if err := json.Unmarshal(rawLogin, &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if loginResp.Status != "authenticated" || loginResp.CSRFToken == "" {
		t.Fatalf("member login response status=%q has_csrf=%t", loginResp.Status, loginResp.CSRFToken != "")
	}
	var sessCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == joinE2ESessionName {
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatal("session cookie has unsafe attributes")
			}
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("member login did not set session cookie")
	}

	lookupBody := fmt.Sprintf(`{"userCode":%q}`, code)
	status, rawLookup, _ := h.postJSON("/api/v1/enrollments/lookup", lookupBody, sessCookie, loginResp.CSRFToken)
	if status != http.StatusOK {
		t.Fatalf("lookup status = %d", status)
	}
	assertNoJoinSecrets(t, "lookup response", rawLookup, secrets...)
	var lookupResp struct {
		RequestID          string `json:"requestId"`
		NetworkID          string `json:"networkId"`
		Purpose            string `json:"purpose"`
		MachineFingerprint string `json:"machineFingerprint"`
	}
	if err := json.Unmarshal(rawLookup, &lookupResp); err != nil {
		t.Fatalf("decode lookup response: %v", err)
	}
	if lookupResp.NetworkID != netID.String() || lookupResp.Purpose != "enroll" || lookupResp.MachineFingerprint != wantFP {
		t.Fatalf("unexpected lookup payload: %+v", lookupResp)
	}

	confirmBody := fmt.Sprintf(`{"userCode":%q,"machineFingerprint":%q}`, code, wantFP)
	status, rawConfirm, _ := h.postJSON("/api/v1/enrollments/confirm", confirmBody, sessCookie, loginResp.CSRFToken)
	if status != http.StatusOK {
		t.Fatalf("confirm status = %d", status)
	}
	assertNoJoinSecrets(t, "confirm response", rawConfirm, secrets...)
	var confirmResp struct {
		State     string `json:"state"`
		NodeID    string `json:"nodeId"`
		NetworkID string `json:"networkId"`
	}
	if err := json.Unmarshal(rawConfirm, &confirmResp); err != nil {
		t.Fatalf("decode confirm response: %v", err)
	}
	if confirmResp.State != string(store.NodeStateActive) || confirmResp.NodeID != lookupResp.RequestID || confirmResp.NetworkID != netID.String() {
		t.Fatalf("unexpected confirm payload: %+v", confirmResp)
	}

	if err := agent.prep.PrepareLogin(ctx, h.origin, netID.String(), false); err != nil {
		t.Fatalf("second PrepareLogin failed: %v", err)
	}
	assertFileExists(t, filepath.Join(agent.dir, identity.FileName), true)
	assertFileExists(t, filepath.Join(agent.dir, identity.PendingFileName), false)

	rec, err := agent.ids.Load(ctx, joinE2EControllerID)
	if err != nil {
		t.Fatalf("load committed identity: %v", err)
	}
	if rec.NodeID != confirmResp.NodeID || rec.NetworkID != netID.String() {
		t.Fatalf("identity mismatch: got node=%s net=%s, want node=%s net=%s", rec.NodeID, rec.NetworkID, confirmResp.NodeID, netID)
	}
	nodeID, err := store.ParseID(rec.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	node, err := h.repo.GetNode(ctx, netID, nodeID)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if node.Node.OwnerUserID == nil || *node.Node.OwnerUserID != aliceID {
		t.Fatalf("node owner = %v, want %s", node.Node.OwnerUserID, aliceID)
	}

	assertNoJoinSecretsInDir(t, agent.dir, secrets...)
	assertNoJoinSecretsInAudit(t, h.repo, secrets...)
	h.stop()
	assertNoJoinSecrets(t, "controller logs", h.logs.Bytes(), secrets...)
}

// TestAB01_ApprovalEndToEnd verifies pre-auth enrollment on a require-approval
// network: repeated polls keep the same request with no node row or address,
// approval promotes the request ID to node ID, and rejection removes the pending
// file of the rejected device without leaking pre-auth keys (AB-21).
func TestAB01_ApprovalEndToEnd(t *testing.T) {
	h := newJoinE2EHarness(t)
	ctx := context.Background()
	netID := h.createNetwork("join-approval-net", "10.131.0.0/16", true)

	credAID, keyA := h.issuePreAuthKey(netID)
	credBID, keyB := h.issuePreAuthKey(netID)
	rawKeyA := keyA.WireValue()
	rawKeyB := keyB.WireValue()
	secrets := []string{rawKeyA, rawKeyB, "zhpa_"}

	agentA := h.newAgent("agent-approve")
	var pending *localapi.PendingError
	err := agentA.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyA))
	if !errors.As(err, &pending) || pending.Reason != "approval" {
		t.Fatalf("agent A first PrepareUp = %v, want approval", err)
	}
	assertNoJoinSecrets(t, "agent A first error", []byte(err.Error()), secrets...)
	assertFileExists(t, filepath.Join(agentA.dir, identity.PendingFileName), true)
	assertFileExists(t, filepath.Join(agentA.dir, identity.FileName), false)

	reqs, err := h.repo.ListJoinRequests(ctx, netID, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListJoinRequests: %v", err)
	}
	if len(reqs.Items) != 1 || reqs.Items[0].State != store.JoinStateAwaitingApproval || reqs.Items[0].CredentialID == nil || *reqs.Items[0].CredentialID != credAID {
		t.Fatalf("unexpected pending requests after first poll: %+v", reqs.Items)
	}
	reqAID := reqs.Items[0].RequestID

	nodes, err := h.repo.ListNodes(ctx, netID, store.PageRequest{Limit: 10})
	if err != nil || len(nodes.Items) != 0 {
		t.Fatalf("expected 0 nodes before approval, got %d err=%v", len(nodes.Items), err)
	}
	if _, err := h.repo.GetNodeByMachinePubKey(ctx, agentA.id.PublicKeys().Machine); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("agent A became a node before approval: %v", err)
	}

	// Second exchange with the same pending binding must keep the same request ID.
	err = agentA.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyA))
	if !errors.As(err, &pending) || pending.Reason != "approval" {
		t.Fatalf("agent A second PrepareUp = %v, want approval", err)
	}
	assertNoJoinSecrets(t, "agent A second error", []byte(err.Error()), secrets...)
	reqs, err = h.repo.ListJoinRequests(ctx, netID, store.PageRequest{Limit: 10})
	if err != nil || len(reqs.Items) != 1 || reqs.Items[0].RequestID != reqAID {
		t.Fatalf("second poll changed pending request: got %+v err=%v", reqs.Items, err)
	}
	nodes, err = h.repo.ListNodes(ctx, netID, store.PageRequest{Limit: 10})
	if err != nil || len(nodes.Items) != 0 {
		t.Fatalf("expected 0 nodes after second poll, got %d err=%v", len(nodes.Items), err)
	}

	nowUnix := h.clock.Now().Unix()
	if _, err := h.repo.ApproveJoinRequest(ctx, store.ApproveJoinRequestParams{
		NetworkID:   netID,
		RequestID:   reqAID,
		AllocateIPs: ipam.AllocateLowestFree,
		NowUnix:     nowUnix,
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       store.AuditActionJoinApprove,
			TargetType:   "join_request",
			TargetID:     &reqAID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatalf("ApproveJoinRequest: %v", err)
	}

	if err := agentA.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyA)); err != nil {
		t.Fatalf("agent A post-approval PrepareUp failed: %v", err)
	}
	assertFileExists(t, filepath.Join(agentA.dir, identity.FileName), true)
	assertFileExists(t, filepath.Join(agentA.dir, identity.PendingFileName), false)
	recA, err := agentA.ids.Load(ctx, joinE2EControllerID)
	if err != nil {
		t.Fatalf("load agent A identity: %v", err)
	}
	if recA.NodeID != reqAID.String() || recA.NetworkID != netID.String() {
		t.Fatalf("agent A identity node=%s net=%s, want req=%s net=%s", recA.NodeID, recA.NetworkID, reqAID, netID)
	}
	nodeA, err := h.repo.GetNode(ctx, netID, reqAID)
	if err != nil {
		t.Fatalf("GetNode(reqAID): %v", err)
	}
	if nodeA.Node.State != store.NodeStateActive || nodeA.Allocation.IPv4 == ([4]byte{}) {
		t.Fatalf("approved node A not active with address: %+v", nodeA.Node)
	}

	// Second device waits, is rejected, sees rejected once, and loses its pending file.
	agentB := h.newAgent("agent-reject")
	err = agentB.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyB))
	if !errors.As(err, &pending) || pending.Reason != "approval" {
		t.Fatalf("agent B first PrepareUp = %v, want approval", err)
	}
	assertNoJoinSecrets(t, "agent B first error", []byte(err.Error()), secrets...)
	reqs, err = h.repo.ListJoinRequests(ctx, netID, store.PageRequest{Limit: 10})
	if err != nil || len(reqs.Items) != 1 || reqs.Items[0].CredentialID == nil || *reqs.Items[0].CredentialID != credBID {
		t.Fatalf("unexpected pending request for agent B: %+v err=%v", reqs.Items, err)
	}
	reqBID := reqs.Items[0].RequestID

	nowUnix = h.clock.Now().Unix()
	rej, err := h.repo.RejectJoinRequest(ctx, store.RejectJoinRequestParams{
		NetworkID: netID,
		RequestID: reqBID,
		NowUnix:   nowUnix,
		Audit: store.AuditInput{
			Actor:        "test",
			Action:       store.AuditActionJoinReject,
			TargetType:   "join_request",
			TargetID:     &reqBID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	})
	if err != nil {
		t.Fatalf("RejectJoinRequest: %v", err)
	}
	if rej.State != store.JoinStateClosed || rej.Outcome == nil || *rej.Outcome != store.JoinOutcomeRejected {
		t.Fatalf("unexpected rejected join request: %+v", rej)
	}

	err = agentB.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyB))
	if !errors.As(err, &pending) || pending.Reason != "rejected" {
		t.Fatalf("agent B post-rejection PrepareUp = %v, want rejected", err)
	}
	assertNoJoinSecrets(t, "agent B rejected error", []byte(err.Error()), secrets...)
	assertFileExists(t, filepath.Join(agentB.dir, identity.PendingFileName), false)
	assertFileExists(t, filepath.Join(agentB.dir, identity.FileName), false)
	if _, err := h.repo.GetNodeByMachinePubKey(ctx, agentB.id.PublicKeys().Machine); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rejected agent B unexpectedly has a node row: %v", err)
	}

	// Because the pending file is gone and the single-use key is consumed, retrying fails closed.
	err = agentB.prep.PrepareUp(ctx, h.origin, netID.String(), []byte(rawKeyB))
	if !errors.Is(err, enrollflow.ErrEnrollment) {
		t.Fatalf("agent B retry after rejection = %v, want ErrEnrollment", err)
	}
	assertNoJoinSecrets(t, "agent B retry error", []byte(err.Error()), secrets...)

	assertNoJoinSecretsInDir(t, agentA.dir, secrets...)
	assertNoJoinSecretsInDir(t, agentB.dir, secrets...)
	assertNoJoinSecretsInAudit(t, h.repo, secrets...)
	h.stop()
	assertNoJoinSecrets(t, "controller logs", h.logs.Bytes(), secrets...)
}
