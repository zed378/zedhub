// Package certfile loads and validates the operator-provisioned PEM TLS
// certificate chain and private key for zedhub-relay (P2-05 section 13.1,
// ADR-121, ADR-141, ADR-177, AB-10, AB-21).
package certfile

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"path"
	"slices"
	"sync"
	"time"
)

const (
	// MaxFileBytes bounds each PEM certificate or private key file to 64 KiB
	// (ADR-121, OD-P205-01, P2-05 section 13.1, initial value).
	MaxFileBytes = 64 << 10
	// ReadTimeout bounds each certificate or key file read (ADR-141, initial value).
	ReadTimeout = 10 * time.Second
	// MaxChainCerts caps the number of certificates accepted in a PEM chain
	// (AB-04, Hard rule 9, initial value).
	MaxChainCerts = 16
	// MinRSABits is the minimum RSA modulus length accepted for TLS 1.3.
	MinRSABits = 2048
)

var (
	// ErrUnsupported is returned on non-Linux operating systems where custody checks are unavailable.
	ErrUnsupported = errors.New("relay TLS certificate loading is supported only on Linux")
	// ErrInvalidPath reports an empty, relative, control-character, or traversal path (AB-21).
	ErrInvalidPath = errors.New("invalid relay TLS file path")
	// ErrInvalidCustody reports unsafe ownership, permissions, link count, or file type (AB-21).
	ErrInvalidCustody = errors.New("relay TLS file has unsafe custody or type")
	// ErrReadFailed reports a read error, timeout, or oversized file (AB-05, AB-21).
	ErrReadFailed = errors.New("failed to read relay TLS file")
	// ErrInvalidPEM reports malformed, empty, unexpected, or encrypted PEM input (AB-04, AB-21).
	ErrInvalidPEM = errors.New("invalid relay TLS PEM data")
	// ErrInvalidCert reports a leaf certificate that is expired, not yet valid, a CA, or unusable for server auth (AB-10, AB-21).
	ErrInvalidCert = errors.New("invalid relay TLS server certificate")
	// ErrInvalidKey reports a disallowed key type or invalid key encoding (AB-10, AB-21).
	ErrInvalidKey = errors.New("invalid relay TLS private key")
	// ErrKeyMismatch reports that the private key does not match the leaf certificate public key (AB-10, AB-21).
	ErrKeyMismatch = errors.New("relay TLS private key does not match certificate")
)

// FileRole identifies whether an opened file holds a public certificate chain
// or a private key so custody checks apply the appropriate permission rules.
type FileRole uint8

const (
	RoleCert FileRole = 1
	RoleKey  FileRole = 2
)

// Opener opens a file path for bounded reading after platform custody checks.
// LoadFrom always closes the returned ReadCloser.
type Opener func(path string, role FileRole) (io.ReadCloser, error)

// Options overrides clock or read deadline defaults for portable testing via LoadFrom.
type Options struct {
	Now     func() time.Time
	Timeout time.Duration
}

// Load loads and validates a relay TLS certificate chain and private key on
// Linux using non-symlink, regular-file, ownership, and permission checks.
// On non-Linux operating systems it returns ErrUnsupported.
func Load(certPath, keyPath string) (tls.Certificate, error) {
	return loadFiles(certPath, keyPath, Options{})
}

// LoadAt is Load with an explicit timestamp for certificate validity checks.
func LoadAt(certPath, keyPath string, now time.Time) (tls.Certificate, error) {
	return loadFiles(certPath, keyPath, Options{Now: func() time.Time { return now }})
}

// LoadFrom reads, bounds, parses, and validates a certificate chain and private
// key through opener. It is portable across operating systems and clears owned
// private key buffers before returning (AB-21).
func LoadFrom(certPath, keyPath string, opener Opener, opts Options) (tls.Certificate, error) {
	if certPath == "" || keyPath == "" || path.Clean(certPath) == path.Clean(keyPath) {
		return tls.Certificate{}, ErrInvalidPath
	}
	if opener == nil {
		return tls.Certificate{}, ErrReadFailed
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = ReadTimeout
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	certFile, err := opener(certPath, RoleCert)
	if err != nil {
		return tls.Certificate{}, classifyOpenError(err)
	}
	certPEM, err := readFileWithin(certFile, MaxFileBytes, timeout)
	if err != nil {
		return tls.Certificate{}, err
	}

	keyFile, err := opener(keyPath, RoleKey)
	if err != nil {
		return tls.Certificate{}, classifyOpenError(err)
	}
	keyPEM, err := readFileWithin(keyFile, MaxFileBytes, timeout)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(keyPEM)

	return Parse(certPEM, keyPEM, nowFn())
}

func classifyOpenError(err error) error {
	switch {
	case errors.Is(err, ErrInvalidPath):
		return ErrInvalidPath
	case errors.Is(err, ErrInvalidCustody):
		return ErrInvalidCustody
	case errors.Is(err, ErrReadFailed):
		return ErrReadFailed
	default:
		return ErrReadFailed
	}
}

// Parse validates PEM-encoded certificate chain and private key bytes and
// returns a tls.Certificate with Leaf populated. It clears keyPEM and its own
// decoded DER buffer before returning on both success and failure (AB-21).
func Parse(certPEM, keyPEM []byte, now time.Time) (tls.Certificate, error) {
	defer clear(keyPEM)

	chain, leaf, err := parseCertChain(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	priv, err := parsePrivateKey(keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := validateLeaf(leaf, now); err != nil {
		clearPrivateKey(priv)
		return tls.Certificate{}, err
	}
	if !keyMatchesLeaf(priv, leaf.PublicKey) {
		clearPrivateKey(priv)
		return tls.Certificate{}, ErrKeyMismatch
	}
	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

func parseCertChain(certPEM []byte) ([][]byte, *x509.Certificate, error) {
	rest := bytes.TrimSpace(certPEM)
	if len(rest) == 0 {
		return nil, nil, ErrInvalidPEM
	}
	var (
		chain [][]byte
		leaf  *x509.Certificate
	)
	for len(rest) > 0 {
		// Reject preamble or inter-block garbage that pem.Decode would skip.
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, nil, ErrInvalidPEM
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(block.Bytes) == 0 {
			return nil, nil, ErrInvalidPEM
		}
		if len(chain) >= MaxChainCerts {
			return nil, nil, ErrInvalidCert
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, ErrInvalidCert
		}
		if leaf == nil {
			leaf = cert
		}
		chain = append(chain, cert.Raw)
		rest = bytes.TrimSpace(next)
	}
	if leaf == nil {
		return nil, nil, ErrInvalidPEM
	}
	return chain, leaf, nil
}

func parsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	rest := bytes.TrimSpace(keyPEM)
	if len(rest) == 0 || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
		return nil, ErrInvalidPEM
	}
	block, next := pem.Decode(rest)
	if block == nil {
		return nil, ErrInvalidPEM
	}
	// AB-21: pem.Decode allocates a fresh slice for the decoded DER key.
	defer clear(block.Bytes)

	if len(bytes.TrimSpace(next)) != 0 || len(block.Headers) != 0 || len(block.Bytes) == 0 {
		return nil, ErrInvalidPEM
	}

	var (
		raw any
		err error
	)
	switch block.Type {
	case "PRIVATE KEY":
		raw, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		raw, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		raw, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, ErrInvalidPEM
	}
	if err != nil {
		return nil, ErrInvalidKey
	}

	signer, ok := allowedPrivateKey(raw)
	if !ok {
		clearPrivateKey(raw)
		return nil, ErrInvalidKey
	}
	return signer, nil
}

func allowedPrivateKey(raw any) (crypto.Signer, bool) {
	switch k := raw.(type) {
	case *ecdsa.PrivateKey:
		if k == nil || !allowedCurve(k.Curve) {
			return nil, false
		}
		return k, true
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, false
		}
		return k, true
	case *rsa.PrivateKey:
		if k == nil || k.N == nil || k.N.BitLen() < MinRSABits {
			return nil, false
		}
		return k, true
	default:
		return nil, false
	}
}

func allowedPublicKey(pub crypto.PublicKey) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k != nil && allowedCurve(k.Curve)
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize
	case *rsa.PublicKey:
		return k != nil && k.N != nil && k.N.BitLen() >= MinRSABits
	default:
		return false
	}
}

func allowedCurve(c elliptic.Curve) bool {
	return c == elliptic.P256() || c == elliptic.P384() || c == elliptic.P521()
}

func validateLeaf(leaf *x509.Certificate, now time.Time) error {
	if leaf == nil {
		return ErrInvalidCert
	}
	if !allowedPublicKey(leaf.PublicKey) {
		return ErrInvalidKey
	}
	if leaf.NotBefore.IsZero() || leaf.NotAfter.IsZero() || !leaf.NotAfter.After(leaf.NotBefore) {
		return ErrInvalidCert
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return ErrInvalidCert
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		return ErrInvalidCert
	}
	// TLS 1.3 requires signatures for CertificateVerify; reject key-only certs.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return ErrInvalidCert
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return ErrInvalidCert
	}
	return nil
}

func keyMatchesLeaf(priv crypto.Signer, leafPub crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := priv.Public().(equaler)
	return ok && eq.Equal(leafPub)
}

func clearPrivateKey(raw any) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ecdsa.PrivateKey:
		if k != nil && k.D != nil {
			k.D.SetInt64(0)
		}
	case *rsa.PrivateKey:
		if k == nil {
			return
		}
		if k.D != nil {
			k.D.SetInt64(0)
		}
		for _, p := range k.Primes {
			if p != nil {
				p.SetInt64(0)
			}
		}
		if k.Precomputed.Dp != nil {
			k.Precomputed.Dp.SetInt64(0)
		}
		if k.Precomputed.Dq != nil {
			k.Precomputed.Dq.SetInt64(0)
		}
		if k.Precomputed.Qinv != nil {
			k.Precomputed.Qinv.SetInt64(0)
		}
		for _, c := range k.Precomputed.CRTValues {
			if c.Exp != nil {
				c.Exp.SetInt64(0)
			}
			if c.Coeff != nil {
				c.Coeff.SetInt64(0)
			}
			if c.R != nil {
				c.R.SetInt64(0)
			}
		}
	}
}

// readFileWithin mirrors internal/controller/serve.readTLSFileWithin (ADR-121,
// ADR-141): it takes ownership of f, reads into one fixed allocation so no
// growing buffer copies key bytes, and fails closed at timeout.
func readFileWithin(f io.ReadCloser, maxBytes int, timeout time.Duration) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result)
	abandoned := make(chan struct{})
	closeFile := sync.OnceFunc(func() { _ = f.Close() })
	go func() {
		b := make([]byte, maxBytes+1)
		n, err := io.ReadFull(f, b)
		b = b[:n]
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			err = nil
		}
		closeFile()
		select {
		case done <- result{b, err}:
		case <-abandoned:
			clear(b)
		}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return finishRead(r.b, maxBytes, r.err)
	case <-timer.C:
		close(abandoned)
		go closeFile()
		return nil, ErrReadFailed
	}
}

func finishRead(b []byte, maxBytes int, err error) ([]byte, error) {
	if err != nil || len(b) > maxBytes {
		clear(b)
		return nil, ErrReadFailed
	}
	return b, nil
}
