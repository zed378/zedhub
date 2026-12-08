package serve

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func originAttackCertificates(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic CA key")
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal("create synthetic CA")
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("parse synthetic CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	issue := func(usage x509.ExtKeyUsage, expired bool) tls.Certificate {
		t.Helper()
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("generate synthetic client key")
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		if expired {
			leaf.NotAfter = now.Add(-time.Minute)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
		if err != nil {
			t.Fatal("create synthetic client certificate")
		}
		return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: leafKey}
	}
	return roots, issue(x509.ExtKeyUsageClientAuth, false), issue(x509.ExtKeyUsageServerAuth, false), issue(x509.ExtKeyUsageClientAuth, true)
}

// P1-06, ADR-049/121, AB-10: the composed process must preserve origin
// restrictions before any HTTP handler, including for a trusted-CA certificate
// with the wrong purpose. This does not establish the deferred SAN identity check.
func TestAB10_RunOriginRejectsNetworkAttackers(t *testing.T) {
	clientRoots, valid, wrongPurpose, expired := originAttackCertificates(t)
	_, untrusted, _, _ := originAttackCertificates(t)
	serverCert := testServeCertificate(t)
	serverLeaf, err := x509.ParseCertificate(serverCert.Certificate[0])
	if err != nil {
		t.Fatal("parse synthetic server certificate")
	}
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(serverLeaf)
	for _, tt := range []struct {
		name    string
		cert    tls.Certificate
		prefix  string
		allowed bool
	}{
		{"valid client", valid, "127.0.0.1/32", true},
		{"no client certificate", tls.Certificate{}, "127.0.0.1/32", false},
		{"untrusted client CA", untrusted, "127.0.0.1/32", false},
		{"server purpose only", wrongPurpose, "127.0.0.1/32", false},
		{"expired client", expired, "127.0.0.1/32", false},
		{"outside tunnel source", valid, "192.0.2.0/24", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			repo, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
			if err != nil {
				t.Fatal("open test repository")
			}
			defer func() { _ = repo.Close() }()
			reservation, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal("reserve test address")
			}
			addr := reservation.Addr().String()
			if err := reservation.Close(); err != nil {
				t.Fatal("release test address")
			}
			ready := &loggingReadyWriter{ready: make(chan struct{})}
			var handled atomic.Int32
			cfg := Config{
				ControllerID: "controller.test", Repo: repo, Pepper: pepper.FromBytes([pepper.Size]byte{1}),
				Certificates: []tls.Certificate{serverCert}, ListenAddr: addr, Stdout: ready,
				OriginMTLS: true, OriginClientCAs: clientRoots, MandatoryTunnelPath: true,
				AllowedTunnelCIDRs: []netip.Prefix{netip.MustParsePrefix(tt.prefix)},
				RESTHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					handled.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}),
			}
			done := make(chan error, 1)
			go func() { done <- Run(ctx, cfg) }()
			joined := false
			defer func() {
				cancel()
				if joined {
					return
				}
				select {
				case err := <-done:
					if err != nil {
						t.Error("controller teardown failed")
					}
				case <-time.After(7 * time.Second):
					t.Error("controller worker did not join after cancellation")
				}
			}()
			select {
			case <-ready.ready:
			case err := <-done:
				_ = err
				joined = true
				t.Fatal("controller exited before readiness")
			case <-ctx.Done():
				t.Fatal("controller readiness timed out")
			}
			transport := &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS13, RootCAs: serverRoots,
					// AB-10: force presentation even when the server's CA hint
					// would otherwise suppress the untrusted certificate.
					GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tt.cert, nil },
				},
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/api/v1/origin-test", nil)
			if err != nil {
				t.Fatal("create test request")
			}
			// ADR-121: forged address headers cannot replace origin authentication.
			req.Header.Set("CF-Connecting-IP", "127.0.0.1")
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			response, requestErr := client.Do(req)
			if response != nil {
				defer func() { _ = response.Body.Close() }()
			}
			if tt.allowed {
				if requestErr != nil || response == nil || response.StatusCode != http.StatusNoContent || response.ProtoMajor != 2 || handled.Load() != 1 {
					t.Fatal("valid origin client failed to reach HTTP/2 handler")
				}
				return
			}
			if requestErr == nil || response != nil || handled.Load() != 0 {
				t.Fatal("unauthorized origin client reached HTTP handler")
			}
			if timeout, ok := requestErr.(net.Error); ok && timeout.Timeout() {
				t.Fatal("origin refusal depended on client timeout")
			}
		})
	}
}
