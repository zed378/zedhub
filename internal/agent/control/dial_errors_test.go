package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// dialErrorPKI returns a certificate for 127.0.0.1 and a pool that trusts it.
func dialErrorPKI(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, pool
}

// serveConns runs handle for each accepted connection until the test ends.
func serveConns(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			handle(raw)
			_ = raw.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })
	return ln.Addr().String()
}

func dialOnceError(t *testing.T, ctx context.Context, cfg ClientConfig) error {
	t.Helper()
	cfg.DialTimeout = 2 * time.Second
	cfg.Authenticator = noopAuthenticator{}
	cfg.NetmapHandler = noopNetmapHandler{}
	cli, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = cli.DialAndRunOnce(ctx)
	if err == nil {
		t.Fatal("dial unexpectedly succeeded")
	}
	return err
}

// AB-10: a server that passes certificate checks but breaks the TLS policy is a
// TLS refusal, not an unreachable controller.
func TestAB10_DialTLSPolicyRefusalIsTLSError(t *testing.T) {
	cert, pool := dialErrorPKI(t)
	for _, tc := range []struct {
		name       string
		maxVersion uint16
		protos     []string
	}{
		{"no ALPN", tls.VersionTLS13, nil},
		{"other ALPN", tls.VersionTLS13, []string{"http/1.1"}},
		{"TLS 1.2", tls.VersionTLS12, []string{"h2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := serveConns(t, func(raw net.Conn) {
				conn := tls.Server(raw, &tls.Config{ // #nosec G402 -- the TLS 1.2 case is the refused input
					MinVersion: tls.VersionTLS12, MaxVersion: tc.maxVersion,
					Certificates: []tls.Certificate{cert}, NextProtos: tc.protos,
				})
				if conn.Handshake() == nil {
					_, _ = io.Copy(io.Discard, conn)
				}
			})
			err := dialOnceError(t, t.Context(), ClientConfig{ControllerURL: "https://" + addr, RootCAs: pool})
			if got := AttemptCategory(err); got != "tls_error" {
				t.Fatalf("AttemptCategory = %q (%v), want tls_error", got, err)
			}
		})
	}
}

// ADR-050: callers identify a proxy refusal with errors.Is.
func TestADR050_DialKeepsProxyRefusal(t *testing.T) {
	addr := serveConns(t, func(raw net.Conn) {
		buf := make([]byte, 1024)
		_, _ = raw.Read(buf)
		_, _ = io.WriteString(raw, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
	})
	err := dialOnceError(t, t.Context(), ClientConfig{
		ControllerURL: "https://controller.test",
		Proxy:         &ProxyConfig{ProxyAddr: addr, ProxyScheme: "http", ProxyHost: "127.0.0.1"},
	})
	if !errors.Is(err, ErrProxyConnectFailed) || AttemptCategory(err) != "dial_failed" {
		t.Fatalf("proxy refusal = %v (%s)", err, AttemptCategory(err))
	}
}

// A stop during a failing handshake is a stop, whichever the state watcher sees first.
func TestDialCancellationIsNotATLSError(t *testing.T) {
	for range 20 {
		ctx, cancel := context.WithCancel(t.Context())
		addr := serveConns(t, func(raw net.Conn) {
			buf := make([]byte, 1024)
			_, _ = raw.Read(buf)
			cancel()
			_, _ = io.WriteString(raw, "HTTP/1.1 400 Bad Request\r\n\r\n")
		})
		err := dialOnceError(t, ctx, ClientConfig{ControllerURL: "https://" + addr})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled dial = %v", err)
		}
	}
}

// ADR-157: the state names a TLS refusal only when TLS refused the controller.
func TestADR157_DialFailureState(t *testing.T) {
	cert, _ := dialErrorPKI(t)
	untrusted := serveConns(t, func(raw net.Conn) {
		_ = tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}).Handshake()
	})
	proxy := serveConns(t, func(raw net.Conn) {
		buf := make([]byte, 1024)
		_, _ = raw.Read(buf)
		_, _ = io.WriteString(raw, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().String()
	_ = ln.Close()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name string
		ctx  context.Context
		cfg  ClientConfig
		want ClientState
	}{
		{"untrusted certificate", t.Context(), ClientConfig{ControllerURL: "https://" + untrusted}, StateTLSError},
		{"connection refused", t.Context(), ClientConfig{ControllerURL: "https://" + refused}, StateDialFailed},
		{"proxy refusal", t.Context(), ClientConfig{
			ControllerURL: "https://controller.test",
			Proxy:         &ProxyConfig{ProxyAddr: proxy, ProxyScheme: "http", ProxyHost: "127.0.0.1"},
		}, StateDialFailed},
		{"stop request", canceled, ClientConfig{ControllerURL: "https://" + refused}, StateDisconnected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var last ClientState
			tc.cfg.StateObserver = func(s ClientStatus) { last = s.State }
			err := dialOnceError(t, tc.ctx, tc.cfg)
			if last != tc.want {
				t.Fatalf("state = %q after %v, want %q", last, err, tc.want)
			}
		})
	}
}
