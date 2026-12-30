package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/auth/password"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

// TestAB21_MetricsOfARunningController sends marked values through a controller
// and looks for them, and for anything that looks like an identity, in the answer.
func TestAB21_MetricsOfARunningController(t *testing.T) {
	cert := testServeCertificate(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cfg := relayTestConfig(openRelayTestRepo(t), cert)
	public, private := freeAddr(t), freeAddr(t)
	var log bytes.Buffer
	cfg.ListenAddr, cfg.Stderr, cfg.MetricsListen = public, &log, netip.MustParseAddrPort(private)
	cfg.Accounts = &AccountsConfig{TOTPKey: pepper.FromBytes([pepper.Size]byte{9}), PublicOrigin: testOrigin}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}
	do := func(method, url, body string) (int, string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", testOrigin)
			res, err := client.Do(req)
			if err != nil {
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				continue
			}
			out, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			return res.StatusCode, string(out)
		}
	}
	const marker = "synthetic-marker"
	if status, _ := do(http.MethodPost, "https://"+public+"/api/v1/auth/login", `{"username":"`+marker+`","password":"`+marker+`-password"}`); status != http.StatusUnauthorized {
		t.Fatalf("login = %d", status)
	}
	do(http.MethodGet, "https://"+public+"/api/v1/"+marker, "")
	// The console answers unknown paths with its page.
	if _, body := do(http.MethodGet, "https://"+public+"/metrics", ""); strings.Contains(body, "zedhub_") {
		t.Fatal("the public listener serves the metrics")
	}

	status, text := do(http.MethodGet, "http://"+private+"/metrics", "")
	if status != http.StatusOK {
		t.Fatalf("metrics = %d", status)
	}
	for _, want := range []string{
		`zedhub_controller_login_total{outcome="failure"} 1`, `zedhub_controller_api_requests_total{reason="unauthorized"} 1`,
		`zedhub_controller_api_requests_total{reason="client_error"} 1`, "zedhub_controller_api_request_duration_seconds_count 2",
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("missing %s in\n%s", want, text)
		}
	}
	for _, bad := range []string{marker, "vpn.", public, `[0-9a-f]{8}-[0-9a-f]{4}`, `\d+\.\d+\.\d+\.\d+`, `[A-Za-z0-9+/]{43}`} {
		if regexp.MustCompile(bad).MatchString(text) {
			t.Errorf("the metrics match %q", bad)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if _, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "tcp", private); err == nil {
		t.Fatal("the metrics outlived the controller")
	}
}

func TestMetricsPortInUse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	cfg := relayTestConfig(openRelayTestRepo(t), testServeCertificate(t))
	var log bytes.Buffer
	cfg.ListenAddr, cfg.Stderr, cfg.MetricsListen = freeAddr(t), &log, netip.MustParseAddrPort(ln.Addr().String())
	if err := Run(t.Context(), cfg); err == nil || strings.Contains(err.Error()+log.String(), "127.0.0.1") {
		t.Fatalf("run: %v\n%s", err, log.String())
	}
}

// TestAB21_NoLiveCredentialInLogOrMetrics signs a real account in and uses its
// session and an API token. No credential, name or address of the requests may
// reach the operational log or the metrics.
func TestAB21_NoLiveCredentialInLogOrMetrics(t *testing.T) {
	repo := openRelayTestRepo(t)
	hasher, err := password.New()
	if err != nil {
		t.Fatal(err)
	}
	const name, phrase, marker = "synthetic-auditor", "synthetic pass phrase", "synthetic-marker"
	hash, err := hasher.Hash(t.Context(), []byte(phrase))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	network, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := repo.CreateNetwork(t.Context(), store.CreateNetworkParams{
		NetworkID: network, Name: "net-a", IPv4Prefix: "100.64.0.0/16", IPv6ULAPrefix: "fd00:a::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
		Audit: relayTestAudit("network.create", now),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateUser(t.Context(), store.CreateUserParams{
		UserID: id, Username: name, PasswordHash: hash, NowUnix: now, Grants: []store.RoleGrant{{Role: store.RoleNetworkAuditor, NetworkID: &network}}, Audit: relayTestAudit(store.AuditActionUserCreate, now),
	}); err != nil {
		t.Fatal(err)
	}
	cert := testServeCertificate(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cfg := relayTestConfig(repo, cert)
	public, private := freeAddr(t), freeAddr(t)
	var log bytes.Buffer
	cfg.ListenAddr, cfg.Stderr, cfg.MetricsListen = public, &log, netip.MustParseAddrPort(private)
	cfg.Accounts = &AccountsConfig{TOTPKey: pepper.FromBytes([pepper.Size]byte{9}), PublicOrigin: testOrigin}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	}}
	cookies, header := map[string]string{}, http.Header{}
	do := func(want int, method, url, body string) map[string]any {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			req, err := http.NewRequestWithContext(t.Context(), method, url, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header = header.Clone()
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", testOrigin)
			for k, v := range cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}
			res, err := client.Do(req)
			if err != nil {
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				continue
			}
			raw, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || res.StatusCode != want {
				t.Fatalf("%s = %d, want %d: %v", method, res.StatusCode, want, err)
			}
			for _, c := range res.Cookies() {
				if c.MaxAge > 0 {
					cookies[c.Name] = c.Value
				}
			}
			out := map[string]any{}
			if json.Unmarshal(raw, &out) != nil {
				out["text"] = string(raw)
			}
			return out
		}
	}
	api := "https://" + public + "/api/v1"
	do(http.StatusUnauthorized, http.MethodPost, api+"/auth/login", `{"username":"`+name+`","password":"`+marker+`"}`)
	csrf, _ := do(http.StatusOK, http.MethodPost, api+"/auth/login", `{"username":"`+name+`","password":"`+phrase+`"}`)["csrfToken"].(string)
	header.Set("X-CSRF-Token", csrf)
	do(http.StatusOK, http.MethodGet, api+"/me", "")
	token, _ := do(http.StatusCreated, http.MethodPost, api+"/api-tokens", `{"name":"`+marker+`","scopes":["audit:read"],"password":"`+phrase+`"}`)["secret"].(string)
	do(http.StatusOK, http.MethodGet, api+"/audit-events?actor="+marker, "")
	do(http.StatusOK, http.MethodGet, api+"/audit-events?format=ndjson&actor="+marker, "")
	do(http.StatusBadRequest, http.MethodGet, api+"/audit-events?"+marker+"=1", "")
	session := cookies
	cookies, header = map[string]string{}, http.Header{"Authorization": {"Bearer " + token}}
	do(http.StatusOK, http.MethodGet, api+"/audit-events?actor="+marker, "")
	do(http.StatusForbidden, http.MethodGet, api+"/audit-events?scope=global", "")
	do(http.StatusUnauthorized, http.MethodGet, api+"/api-tokens", "")
	header = http.Header{}
	metrics, _ := do(http.StatusOK, http.MethodGet, "http://"+private+"/metrics", "")["text"].(string)
	cookies = session
	header.Set("X-CSRF-Token", csrf)
	do(http.StatusNoContent, http.MethodPost, api+"/auth/logout", `{}`)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	out := log.String()
	if !strings.Contains(out, "event=api_auth_login") || !strings.Contains(metrics, `zedhub_controller_login_total{outcome="success"} 1`) {
		t.Fatalf("the run left no trace:\n%s\n%s", out, metrics)
	}
	bad := map[string]string{"name": name, "password": phrase, "marker": marker, "user ID": id.String(), "CSRF token": csrf, "API token": token, "password hash": hash}
	if len(session) == 0 {
		t.Fatal("no session cookie")
	}
	for k, v := range session {
		bad["cookie "+k], bad["cookie name "+k] = v, k
	}
	for what, value := range bad {
		if value == "" {
			t.Fatalf("no %s to look for", what)
		}
		if strings.Contains(out, value) || strings.Contains(metrics, value) {
			t.Errorf("%s reached the log or the metrics", what)
		}
	}
}
