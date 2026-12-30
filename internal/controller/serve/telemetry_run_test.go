package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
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
