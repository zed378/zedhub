package admin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
)

const (
	// Mirrors serve.maxTLSFileBytes (64 KiB, ADR-121); seeds exceed it to cover
	// very large inputs both directly and through runServe.
	oversizedTLSInputBytes = (64 << 10) + 1024

	wantCAError      = "invalid input: invalid --origin-client-ca PEM"
	wantKeyPairError = "load TLS keypair: invalid input"
)

func generateTestCertAndKeyPEM(tb testing.TB, cn string, isCA bool) (certPEM, keyPEM []byte) {
	tb.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	if isCA {
		tmpl.BasicConstraintsValid = true
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		tb.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		tb.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// FuzzParseTLSKeyPairPEM exercises the exact byte-parsing path used by serve
// for --tls-cert and --tls-key (AB-05, AB-21).
func FuzzParseTLSKeyPairPEM(f *testing.F) {
	certA, keyA := generateTestCertAndKeyPEM(f, "fuzz-a.test", false)
	certB, keyB := generateTestCertAndKeyPEM(f, "fuzz-b.test", false)
	extraBlock := pem.EncodeToMemory(&pem.Block{Type: "EXTRA BLOCK", Bytes: []byte("synthetic-extra")})
	trailingGarbage := []byte("\ntrailing-garbage-bytes\x00\xff\n")
	largeGarbage := bytes.Repeat([]byte("A"), oversizedTLSInputBytes)

	// Valid pair generated at test time.
	f.Add(certA, keyA)
	// Mismatched pair.
	f.Add(certA, keyB)
	// Truncated PEM.
	f.Add(certA[:len(certA)/2], keyA)
	f.Add(certA, keyA[:len(keyA)/2])
	// Extra PEM blocks (unknown block and second valid cert/key).
	f.Add(append(append([]byte(nil), certA...), extraBlock...), append(append([]byte(nil), keyA...), extraBlock...))
	f.Add(append(append([]byte(nil), certA...), certB...), append(append([]byte(nil), keyA...), keyB...))
	// Trailing garbage.
	f.Add(append(append([]byte(nil), certA...), trailingGarbage...), append(append([]byte(nil), keyA...), trailingGarbage...))
	// Empty files.
	f.Add([]byte{}, []byte{})
	f.Add(certA, []byte{})
	f.Add([]byte{}, keyA)
	// Very large input (raw garbage and valid PEM + oversized trailer).
	f.Add(largeGarbage, largeGarbage)
	f.Add(append(append([]byte(nil), certA...), largeGarbage...), keyA)
	// CA/cert file with no certificate (swapped key and cert).
	f.Add(keyA, certA)

	f.Fuzz(func(t *testing.T, certPEM, keyPEM []byte) {
		keyCopy := append([]byte(nil), keyPEM...)
		cert, err := parseTLSKeyPairPEM(certPEM, keyCopy)

		// AB-21: keyPEM buffer must always be cleared after parsing.
		for i, b := range keyCopy {
			if b != 0 {
				t.Fatalf("keyPEM byte %d was not cleared", i)
			}
		}

		if err != nil {
			if !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("unexpected error category: %v", err)
			}
			if code := exitCodeForError(err); code != ExitUsage {
				t.Fatalf("exit code = %d, want %d", code, ExitUsage)
			}
			if got := safeExitMessage(err); got != store.ErrInvalidInput.Error() {
				t.Fatalf("safeExitMessage = %q, want %q", got, store.ErrInvalidInput.Error())
			}
			// AB-21: exact fixed error text proves no input bytes or key material leaked.
			if err.Error() != wantKeyPairError {
				t.Fatalf("error text = %q, want fixed %q", err.Error(), wantKeyPairError)
			}
			return
		}

		if len(cert.Certificate) == 0 {
			t.Fatal("accepted keypair with empty certificate chain")
		}
		leaf, parseErr := x509.ParseCertificate(cert.Certificate[0])
		if parseErr != nil {
			t.Fatalf("accepted unparseable leaf certificate: %v", parseErr)
		}
		signer, ok := cert.PrivateKey.(crypto.Signer)
		if !ok {
			t.Fatalf("accepted private key without crypto.Signer: %T", cert.PrivateKey)
		}
		eqPub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !eqPub.Equal(leaf.PublicKey) {
			t.Fatal("accepted mismatched TLS certificate and private key")
		}
	})
}

// FuzzParseOriginClientCAPEM exercises the exact byte-parsing path used by
// serve for --origin-client-ca (AB-05, AB-21).
func FuzzParseOriginClientCAPEM(f *testing.F) {
	caCert, caKey := generateTestCertAndKeyPEM(f, "fuzz-ca.test", true)
	caCert2, _ := generateTestCertAndKeyPEM(f, "fuzz-ca-2.test", true)
	extraBlock := pem.EncodeToMemory(&pem.Block{Type: "EXTRA BLOCK", Bytes: []byte("synthetic-extra")})
	trailingGarbage := []byte("\ntrailing-garbage-bytes\x00\xff\n")
	largeGarbage := bytes.Repeat([]byte("C"), oversizedTLSInputBytes)

	// Valid CA certificate generated at test time.
	f.Add(caCert)
	// Truncated PEM.
	f.Add(caCert[:len(caCert)/2])
	// Extra PEM blocks (unknown block and multiple CA certs).
	f.Add(append(append([]byte(nil), caCert...), extraBlock...))
	f.Add(append(append([]byte(nil), caCert...), caCert2...))
	// Trailing garbage.
	f.Add(append(append([]byte(nil), caCert...), trailingGarbage...))
	// Empty file.
	f.Add([]byte{})
	// Very large input (raw garbage and valid CA + oversized trailer).
	f.Add(largeGarbage)
	f.Add(append(append([]byte(nil), caCert...), largeGarbage...))
	// CA file with no certificate (private key only, unknown block, raw bytes).
	f.Add(caKey)
	f.Add(extraBlock)
	f.Add(trailingGarbage)

	f.Fuzz(func(t *testing.T, caPEM []byte) {
		pool, err := parseOriginClientCAPEM(caPEM)
		if err != nil {
			if pool != nil {
				t.Fatal("returned non-nil CertPool on error")
			}
			if !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("unexpected error category: %v", err)
			}
			if code := exitCodeForError(err); code != ExitUsage {
				t.Fatalf("exit code = %d, want %d", code, ExitUsage)
			}
			if got := safeExitMessage(err); got != store.ErrInvalidInput.Error() {
				t.Fatalf("safeExitMessage = %q, want %q", got, store.ErrInvalidInput.Error())
			}
			// AB-21: exact fixed error text proves no input bytes or key material leaked.
			if err.Error() != wantCAError {
				t.Fatalf("error text = %q, want fixed %q", err.Error(), wantCAError)
			}
			return
		}
		if pool == nil {
			t.Fatal("returned nil CertPool without error")
		}
		if !bytes.Contains(caPEM, []byte("CERTIFICATE")) {
			t.Fatal("accepted CA input without a CERTIFICATE PEM block")
		}
	})
}

// TestServe_RefusesInvalidTLSFiles verifies runServe rejects malformed,
// mismatched, cert-less CA, and oversized (>64 KiB, ADR-121) TLS inputs with
// fixed error output and no echoed input bytes (AB-21).
func TestServe_RefusesInvalidTLSFiles(t *testing.T) {
	base := t.TempDir()
	dbPath := filepath.Join(base, "db", "controller.db")
	pepperPath := filepath.Join(base, "secrets", "pepper.key")
	if err := os.MkdirAll(filepath.Dir(pepperPath), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	syntheticPepper := []byte("01234567" + "89abcdef" + "01234567" + "89abcdef")
	if err := os.WriteFile(pepperPath, syntheticPepper, 0o600); err != nil {
		t.Fatalf("WriteFile pepper: %v", err)
	}

	certA, keyA := generateTestCertAndKeyPEM(t, "serve-a.test", false)
	_, keyB := generateTestCertAndKeyPEM(t, "serve-b.test", false)
	_, caKey := generateTestCertAndKeyPEM(t, "ca-only-key.test", true)
	marker := "SYNTHETIC_" + "TLS_LEAK_" + "MARKER_99"
	oversized := append([]byte(marker), bytes.Repeat([]byte("X"), oversizedTLSInputBytes)...)

	write := func(name string, data []byte) string {
		p := filepath.Join(base, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("WriteFile %s: %v", name, err)
		}
		return p
	}

	validCert := write("valid-cert.pem", certA)
	validKey := write("valid-key.pem", keyA)
	otherKey := write("other-key.pem", keyB)
	truncatedCert := write("trunc-cert.pem", certA[:len(certA)/2])
	emptyFile := write("empty.pem", nil)
	oversizedFile := write("oversized.pem", oversized)
	keyAsCA := write("key-as-ca.pem", append(caKey, []byte(marker)...))

	opts := Options{
		HostGuard:     NewHostGuardForTesting(func() int { return 0 }),
		Now:           func() time.Time { return time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC) },
		LocalPrefixes: func() ([]netip.Prefix, error) { return nil, nil },
	}

	cases := []struct {
		name string
		args []string
	}{
		{
			name: "mismatched_keypair",
			args: []string{"--tls-cert", validCert, "--tls-key", otherKey},
		},
		{
			name: "truncated_cert",
			args: []string{"--tls-cert", truncatedCert, "--tls-key", validKey},
		},
		{
			name: "empty_cert",
			args: []string{"--tls-cert", emptyFile, "--tls-key", validKey},
		},
		{
			name: "oversized_cert",
			args: []string{"--tls-cert", oversizedFile, "--tls-key", validKey},
		},
		{
			name: "oversized_key",
			args: []string{"--tls-cert", validCert, "--tls-key", oversizedFile},
		},
		{
			name: "ca_without_certificate",
			args: []string{
				"--tls-cert", validCert, "--tls-key", validKey,
				"--origin-mtls", "--mandatory-tunnel",
				"--allowed-tunnel-cidr", "127.0.0.1/32",
				"--origin-client-ca", keyAsCA,
			},
		},
		{
			name: "oversized_ca",
			args: []string{
				"--tls-cert", validCert, "--tls-key", validKey,
				"--origin-mtls", "--mandatory-tunnel",
				"--allowed-tunnel-cidr", "127.0.0.1/32",
				"--origin-client-ca", oversizedFile,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{
				"serve",
				"--controller-id=controller.test",
				"--db", dbPath,
				"--pepper-file", pepperPath,
				"--listen", "127.0.0.1:0",
			}, tc.args...)
			var stdout, stderr bytes.Buffer
			code := RunWithOptions(context.Background(), args, &stdout, &stderr, "dev", opts)
			if code != ExitUsage {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, ExitUsage, stderr.String())
			}
			if strings.Contains(stderr.String(), marker) || strings.Contains(stderr.String(), "PRIVATE KEY") {
				t.Fatalf("AB-21 violation: stderr leaked input material: %q", stderr.String())
			}
			if !strings.Contains(stderr.String(), "error: "+store.ErrInvalidInput.Error()) {
				t.Fatalf("unexpected stderr: %q", stderr.String())
			}
		})
	}
}

// A damaged block after a valid certificate must not be dropped silently.
func TestParseOriginClientCAPEMRefusesPartialBundle(t *testing.T) {
	ca, key := generateTestCertAndKeyPEM(t, "ca-one.test", true)
	ca2, _ := generateTestCertAndKeyPEM(t, "ca-two.test", true)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	if _, err := parseOriginClientCAPEM(join([]byte("# comment\n"), ca, ca2)); err != nil {
		t.Fatalf("valid bundle refused: %v", err)
	}
	for name, input := range map[string][]byte{
		"bad base64":    join(ca, []byte("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n")),
		"bad DER":       join(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})),
		"truncated":     join(ca, ca2[:len(ca2)/2]),
		"private block": join(ca, key),
	} {
		if pool, err := parseOriginClientCAPEM(input); pool != nil || !errors.Is(err, store.ErrInvalidInput) {
			t.Errorf("%s: pool=%t err=%v", name, pool != nil, err)
		}
	}
}
