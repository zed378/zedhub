package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// AB-10: ADR-121 authorizes the private CA, not arbitrary client certificates.
func TestAB10_OriginRejectsForeignCA(t *testing.T) {
	roots, cert, client := generateTestPKI(t, "controller.test")
	_, _, foreign := generateTestPKI(t, "controller.test")
	srv, err := NewServer(ServerConfig{Certificates: []tls.Certificate{cert}, OriginMTLS: true, OriginClientCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cert tls.Certificate
		want bool
	}{{"private_ca", client, true}, {"foreign_ca", foreign, false}, {"missing", tls.Certificate{}, false}} {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer func() { _ = serverConn.Close(); _ = clientConn.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tls.Server(serverConn, srv.tlsConfig).HandshakeContext(ctx) }()
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "controller.test",
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tc.cert, nil }}
			_ = tls.Client(clientConn, cfg).HandshakeContext(ctx)
			if err := <-done; (err == nil) != tc.want {
				t.Fatalf("server accepted=%v, want %v", err == nil, tc.want)
			}
		})
	}
}

// AB-05: an uncooperative request cannot extend the transport shutdown budget.
func TestAB05_ShutdownCutsOffStuckRequest(t *testing.T) {
	roots, cert, _ := generateTestPKI(t, "controller.test")
	entered, release := make(chan struct{}), make(chan struct{})
	srv, err := NewServer(ServerConfig{Certificates: []tls.Certificate{cert}, HealthCheck: func(context.Context) error {
		close(entered)
		<-release
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	serveDone, requestDone := make(chan error, 1), make(chan error, 1)
	go func() { serveDone <- srv.Serve(ctx, ln) }()
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	go func() {
		resp, err := client.Get("https://" + ln.Addr().String() + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		requestDone <- err
	}()
	defer func() {
		close(release)
		cancel()
		_ = srv.httpServer.Close()
		tr.CloseIdleConnections()
		if err := <-requestDone; err != nil {
			t.Logf("request ended: %v", err)
		}
		if err := <-serveDone; err != nil {
			t.Logf("serve ended: %v", err)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not enter handler")
	}
	shutdownCtx, stop := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer stop()
	started := time.Now()
	if err := srv.Shutdown(shutdownCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown error=%v, want deadline", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("shutdown exceeded supplied budget")
	}
}
