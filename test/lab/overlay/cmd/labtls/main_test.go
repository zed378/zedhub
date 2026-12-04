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
