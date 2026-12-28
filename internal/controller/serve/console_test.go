package serve

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
)

// The result is the same with the placeholder and with a real build.
func TestConsole_SharesTheListenerWithoutHidingOtherServices(t *testing.T) {
	type want struct {
		path, media string
		status      int
		contentType string
	}
	for name, tc := range map[string]struct {
		accounts bool
		want     []want
	}{
		"accounts on": {true, []want{
			{"/", "", http.StatusOK, "text/html; charset=utf-8"},
			{"/device", "", http.StatusOK, "text/html; charset=utf-8"},
			{"/", "application/grpc", http.StatusUnsupportedMediaType, "text/plain; charset=utf-8"},
			{"/api/v1/none", "", http.StatusNotFound, "application/problem+json"},
			{"/api", "", http.StatusNotFound, "text/plain; charset=utf-8"},
			{"/_app/none.js", "", http.StatusNotFound, "text/plain; charset=utf-8"},
			{"/zedhub.control.v1.ControlService/Connect", "", http.StatusMethodNotAllowed, "text/plain; charset=utf-8"},
		}},
		"accounts off": {false, []want{
			{"/", "", http.StatusNotFound, "text/plain; charset=utf-8"},
			{"/device", "", http.StatusNotFound, "text/plain; charset=utf-8"},
			{"/login", "", http.StatusNotFound, "text/plain; charset=utf-8"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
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
			_ = probe.Close()

			cfg := relayTestConfig(openRelayTestRepo(t), cert)
			var log bytes.Buffer
			cfg.ListenAddr, cfg.Stderr = addr, &log
			if tc.accounts {
				cfg.Accounts = &AccountsConfig{TOTPKey: pepper.FromBytes([pepper.Size]byte{9}), PublicOrigin: testOrigin}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg) }()
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			}}
			get := func(path, media string) *http.Response {
				t.Helper()
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					if media != "" {
						req.Header.Set("Content-Type", media)
					}
					res, err := client.Do(req)
					if err == nil {
						_ = res.Body.Close()
						return res
					}
					if time.Now().After(deadline) {
						t.Fatal(err)
					}
				}
			}
			if res := get("/healthz", ""); res.StatusCode != http.StatusOK || strings.Contains(res.Header.Get("Content-Type"), "html") {
				t.Errorf("health = %d %q", res.StatusCode, res.Header.Get("Content-Type"))
			}
			for _, w := range tc.want {
				res := get(w.path, w.media)
				if res.StatusCode != w.status || res.Header.Get("Content-Type") != w.contentType {
					t.Errorf("%s (%s) = %d %q, want %d %q", w.path, w.media, res.StatusCode, res.Header.Get("Content-Type"), w.status, w.contentType)
				}
				if w.status == http.StatusOK && !strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") {
					t.Errorf("%s has no strict content security policy", w.path)
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("serve ended with %v", err)
			}
			if got := strings.Contains(log.String(), "event=console"); got != tc.accounts {
				t.Errorf("console event = %v, want %v:\n%s", got, tc.accounts, log.String())
			}
		})
	}
}
