// Command labtls provisions synthetic lab TLS/pepper fixtures and probes
// controller TLS 1.3 endpoints for the P1 overlay harness (P1-13).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	pepperBytes      = 32
	maxProbeBodyRead = 4096
	// P1-13, AB-04: 1 MiB is an initial value for synthetic lab CA bundles.
	maxCAPEMBytes = 1 << 20
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "labtls:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, diag io.Writer) (err error) {
	// AB-21: flags, paths and TLS errors may reveal secrets or route hostnames.
	defer func() {
		if err != nil {
			err = errors.New("TLS lab operation failed")
		}
	}()
	fs := flag.NewFlagSet("labtls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "", "pepper, tls, probe, or probe-tls12-fail")
	outPath := fs.String("out", "", "output file path for pepper")
	certPath := fs.String("cert", "", "output TLS certificate PEM path")
	keyPath := fs.String("key", "", "output TLS private key PEM path")
	ipStr := fs.String("ip", "", "SAN IP address for generated cert")
	dnsName := fs.String("dns", "", "SAN DNS name for generated cert")
	caPath := fs.String("ca", "", "trusted CA certificate PEM path")
	targetURL := fs.String("url", "", "HTTPS URL to probe")
	serverName := fs.String("server-name", "", "TLS SNI server name")
	expectStatus := fs.Int("expect-status", 200, "expected HTTP status (0 requires >= 400)")
	timeout := fs.Duration("timeout", 5*time.Second, "probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	switch *mode {
	case "pepper":
		return writePepper(*outPath)
	case "tls":
		return writeTLS(*certPath, *keyPath, *ipStr, *dnsName)
	case "probe":
		return probeHTTPS(ctx, *caPath, *targetURL, *serverName, *expectStatus, *timeout, out)
	case "probe-tls12-fail":
		return probeTLS12Rejected(ctx, *caPath, *targetURL, *serverName, *timeout, out)
	default:
		return errors.New("invalid -mode")
	}
}

func writeExclusive0600(path string, data []byte) error {
	clean := filepath.Clean(path)
	if strings.TrimSpace(clean) == "" || clean == "." {
		return errors.New("empty output path")
	}
	// #nosec G304 -- lab harness writes run-scoped temporary fixture paths.
	f, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

func writePepper(outPath string) error {
	buf := make([]byte, pepperBytes)
	defer clear(buf)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Errorf("read random pepper: %w", err)
	}
	return writeExclusive0600(outPath, buf)
}

func writeTLS(certPath, keyPath, ipStr, dnsName string) error {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return errors.New("valid -ip is required")
	}
	if strings.TrimSpace(dnsName) == "" {
		return errors.New("-dns is required")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{ip},
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
	}
	defer clear(keyDER)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)

	if err := writeExclusive0600(certPath, certPEM); err != nil {
		return err
	}
	return writeExclusive0600(keyPath, keyPEM)
}

func loadPool(caPath string) (*x509.CertPool, error) {
	// #nosec G304 -- lab harness reads run-scoped temporary CA path.
	f, err := os.Open(filepath.Clean(caPath))
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	defer func() { _ = f.Close() }()
	return loadPoolReader(f)
}

func loadPoolReader(r io.Reader) (*x509.CertPool, error) {
	pemBytes, err := io.ReadAll(io.LimitReader(r, maxCAPEMBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	if len(pemBytes) > maxCAPEMBytes {
		return nil, errors.New("CA PEM byte limit exceeded")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("invalid CA PEM")
	}
	return pool, nil
}

func probeRequest(ctx context.Context, targetURL string, tr *http.Transport) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("probe requires HTTPS")
	}
	// AB-10: a redirect destination cannot establish the original endpoint's TLS policy.
	return tr.RoundTrip(req)
}

func probeHTTPS(ctx context.Context, caPath, targetURL, serverName string, expectStatus int, timeout time.Duration, out io.Writer) error {
	if timeout <= 0 || timeout > time.Minute {
		return errors.New("timeout must be in (0, 1m]")
	}
	pool, err := loadPool(caPath)
	if err != nil {
		return err
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: serverName,
		NextProtos: []string{"h2"},
	}
	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
	}
	defer tr.CloseIdleConnections()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := probeRequest(reqCtx, targetURL, tr)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyRead)); err != nil {
		return err
	}

	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		return errors.New("server did not negotiate TLS 1.3")
	}
	if expectStatus == 0 {
		if resp.StatusCode < 400 {
			return fmt.Errorf("expected fail-closed status >= 400, got %d", resp.StatusCode)
		}
	} else if resp.StatusCode != expectStatus {
		return fmt.Errorf("expected status %d, got %d", expectStatus, resp.StatusCode)
	}
	_, err = fmt.Fprintf(out, "probe_ok status=%d proto=%s\n", resp.StatusCode, resp.Proto)
	return err
}

func probeTLS12Rejected(ctx context.Context, caPath, targetURL, serverName string, timeout time.Duration, out io.Writer) error {
	if timeout <= 0 || timeout > time.Minute {
		return errors.New("timeout must be in (0, 1m]")
	}
	pool, err := loadPool(caPath)
	if err != nil {
		return err
	}
	// #nosec G402 -- intentional negative TLS 1.2 downgrade probe (AB-10).
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: serverName,
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	defer tr.CloseIdleConnections()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := probeRequest(reqCtx, targetURL, tr)
	if err == nil {
		_ = resp.Body.Close()
		return fmt.Errorf("TLS 1.2 downgrade unexpectedly succeeded with status %d", resp.StatusCode)
	}
	// AB-10: only the peer's protocol-version alert proves downgrade rejection;
	// cancellation, bad trust and transport failures must not create passing evidence.
	var remoteErr *net.OpError
	if !errors.As(err, &remoteErr) || remoteErr.Op != "remote error" ||
		remoteErr.Err == nil || remoteErr.Err.Error() != "tls: protocol version not supported" {
		return fmt.Errorf("TLS 1.2 probe did not receive a protocol-version alert: %w", err)
	}
	_, err = fmt.Fprintln(out, "tls12_rejected=true")
	return err
}
