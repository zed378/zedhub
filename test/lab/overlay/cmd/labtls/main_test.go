package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPepperAndTLSGeneration(t *testing.T) {
	dir := t.TempDir()
	pepperPath := filepath.Join(dir, "pepper.key")
	if err := run(context.Background(), []string{"-mode=pepper", "-out=" + pepperPath}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("pepper generation failed: %v", err)
	}
	b, err := os.ReadFile(pepperPath)
	if err != nil {
		t.Fatalf("read pepper: %v", err)
	}
	if len(b) != pepperBytes {
		t.Fatalf("pepper length = %d, want %d", len(b), pepperBytes)
	}

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := run(context.Background(), []string{"-mode=tls", "-cert=" + certPath, "-key=" + keyPath, "-ip=127.0.0.1", "-dns=controller.zhlab.test"}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("tls generation failed: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(certPath, keyPath); err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
}

func TestProbeTLS13AndRejectTLS12(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := writeTLS(certPath, keyPath, "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatalf("writeTLS: %v", err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2"},
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()

	var out bytes.Buffer
	if err := probeHTTPS(context.Background(), certPath, srv.URL+"/healthz", "controller.zhlab.test", 200, 3*time.Second, &out); err != nil {
		t.Fatalf("probe /healthz: %v", err)
	}
	if !strings.Contains(out.String(), "status=200") {
		t.Fatalf("unexpected probe output: %q", out.String())
	}

	out.Reset()
	if err := probeHTTPS(context.Background(), certPath, srv.URL+"/api/v1/networks", "controller.zhlab.test", 0, 3*time.Second, &out); err != nil {
		t.Fatalf("probe /api/v1/networks: %v", err)
	}
	if !strings.Contains(out.String(), "status=403") {
		t.Fatalf("unexpected fail-closed output: %q", out.String())
	}

	out.Reset()
	if err := probeTLS12Rejected(context.Background(), certPath, srv.URL+"/healthz", "controller.zhlab.test", 3*time.Second, &out); err != nil {
		t.Fatalf("probeTLS12Rejected: %v", err)
	}
}

func TestProbesRequireHTTPSBeforeSending(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "test ca.pem")
	if err := writeTLS(ca, filepath.Join(dir, "test key.pem"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer srv.Close()
	for _, mode := range []string{"probe", "probe-tls12-fail"} {
		var out bytes.Buffer
		if run(t.Context(), []string{"-mode=" + mode, "-ca=" + ca, "-url=" + srv.URL}, &out, &bytes.Buffer{}) == nil || out.Len() != 0 {
			t.Errorf("%s accepted plaintext", mode)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("sent %d plaintext requests", n)
	}
}

func TestProbeRequiresDirectCompleteResponse(t *testing.T) {
	dir := t.TempDir()
	ca, key := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "key.pem")
	if err := writeTLS(ca, key, "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/healthz", http.StatusFound)
		case "/truncated":
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
		}
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	for _, path := range []string{"/redirect", "/truncated"} {
		var out bytes.Buffer
		if probeHTTPS(t.Context(), ca, srv.URL+path, "controller.zhlab.test", 200, 3*time.Second, &out) == nil || out.Len() != 0 {
			t.Errorf("%s produced success evidence", path)
		}
	}
	t.Run("TLS12Redirect", func(t *testing.T) {
		origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, srv.URL, http.StatusFound)
		}))
		origin.TLS = &tls.Config{
			// #nosec G402 -- AB-10 requires a TLS 1.2 origin that redirects to a TLS 1.3 server.
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
		origin.StartTLS()
		defer origin.Close()
		var out bytes.Buffer
		if probeTLS12Rejected(t.Context(), ca, origin.URL, "controller.zhlab.test", 3*time.Second, &out) == nil || out.Len() != 0 {
			t.Fatal("redirect destination supplied rejection evidence for a TLS 1.2 origin")
		}
	})
}

func TestCLIInvalidArgs(t *testing.T) {
	for _, args := range [][]string{
		{"-mode=unknown"},
		{"-mode=tls", "-ip=not-an-ip", "-dns=controller.zhlab.test"},
		{"-mode=probe", "-timeout=0s"},
		{"extra"},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("expected error for args %v", args)
		}
	}
}

// AB-10: an interrupted probe is not evidence that a server refused TLS 1.2.
func TestAB10_TLS12ProbeCancellationIsNotRejection(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	if err := writeTLS(certPath, filepath.Join(dir, "key.pem"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if err := probeTLS12Rejected(ctx, certPath, "https://127.0.0.1:1/healthz", "controller.zhlab.test", time.Second, &out); err == nil {
		t.Fatal("canceled probe incorrectly reported TLS 1.2 rejection")
	}
	if out.Len() != 0 {
		t.Fatal("canceled probe emitted success evidence")
	}
}

// AB-10: a server that accepts TLS 1.2 must fail the downgrade check.
func TestAB10_TLS12ProbeAcceptedVersionFails(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := writeTLS(certPath, keyPath, "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		// #nosec G402 -- intentional insecure server fixture (AB-10).
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	srv.StartTLS()
	defer srv.Close()
	var out bytes.Buffer
	if err := probeTLS12Rejected(context.Background(), certPath, srv.URL, "controller.zhlab.test", 3*time.Second, &out); err == nil {
		t.Fatal("TLS 1.2 acceptance incorrectly reported as rejection")
	}
	if out.Len() != 0 {
		t.Fatal("TLS 1.2 acceptance emitted rejection evidence")
	}

	// AB-10: certificate rejection against a TLS-1.2-capable server proves no version refusal.
	untrustedPath := filepath.Join(dir, "untrusted.pem")
	if err := writeTLS(untrustedPath, filepath.Join(dir, "untrusted.key"), "127.0.0.1", "controller.zhlab.test"); err != nil {
		t.Fatal(err)
	}
	if err := probeTLS12Rejected(context.Background(), untrustedPath, srv.URL, "controller.zhlab.test", 3*time.Second, &out); err == nil {
		t.Fatal("certificate failure incorrectly reported TLS 1.2 rejection")
	}
	if out.Len() != 0 {
		t.Fatal("certificate failure emitted rejection evidence")
	}
}
