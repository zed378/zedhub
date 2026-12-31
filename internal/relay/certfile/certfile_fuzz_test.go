package certfile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func fuzzSeedLeafPair(t *testing.T, useEd25519 bool, isCA bool) ([]byte, []byte, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay.example"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"relay.example"},
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}

	var (
		pub      any
		privDER  []byte
		err      error
		privSign any
	)
	if useEd25519 {
		edPub, edPriv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			t.Fatalf("generate ed25519: %v", genErr)
		}
		pub = edPub
		privSign = edPriv
		privDER, err = x509.MarshalPKCS8PrivateKey(edPriv)
	} else {
		ecPriv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			t.Fatalf("generate ecdsa: %v", genErr)
		}
		pub = &ecPriv.PublicKey
		privSign = ecPriv
		privDER, err = x509.MarshalPKCS8PrivateKey(ecPriv)
	}
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, privSign)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	return certPEM, keyPEM, now
}

func FuzzParse(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add([]byte("garbage"), []byte("garbage"))
	f.Add([]byte("preamble\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), []byte("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"))
	f.Add(bytes.Repeat([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"), MaxChainCerts+1), []byte{})

	// Static malformed headers and encrypted PEM markers.
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\nAA==\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAA==\n-----END PRIVATE KEY-----\n"))

	f.Fuzz(func(t *testing.T, certPEM, keyPEM []byte) {
		if len(certPEM) > MaxFileBytes*2 || len(keyPEM) > MaxFileBytes*2 {
			t.Skip()
		}
		keyCopy := append([]byte(nil), keyPEM...)
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

		cert, err := Parse(certPEM, keyCopy, now)

		// AB-21: Parse must wipe the caller-supplied key buffer on every return path.
		for i, b := range keyCopy {
			if b != 0 {
				t.Fatalf("keyPEM byte %d not cleared after Parse (err=%v)", i, err)
			}
		}

		if err == nil {
			if cert.Leaf == nil || cert.PrivateKey == nil || len(cert.Certificate) == 0 {
				t.Fatalf("Parse succeeded with incomplete tls.Certificate")
			}
			if len(cert.Certificate) > MaxChainCerts {
				t.Fatalf("chain length %d exceeds MaxChainCerts %d", len(cert.Certificate), MaxChainCerts)
			}
			if cert.Leaf.IsCA || cert.Leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
				t.Fatalf("Parse accepted a CA certificate as leaf")
			}
			if now.Before(cert.Leaf.NotBefore) || now.After(cert.Leaf.NotAfter) {
				t.Fatalf("Parse accepted an expired or not-yet-valid leaf")
			}
		}
	})
}

func TestParseValidSeeds(t *testing.T) {
	for _, useEd := range []bool{false, true} {
		certPEM, keyPEM, now := fuzzSeedLeafPair(t, useEd, false)
		keyCopy := append([]byte(nil), keyPEM...)
		cert, err := Parse(certPEM, keyCopy, now)
		if err != nil {
			t.Fatalf("Parse valid pair (ed25519=%v): %v", useEd, err)
		}
		if cert.Leaf == nil || cert.PrivateKey == nil {
			t.Fatalf("missing leaf or key")
		}
		for i, b := range keyCopy {
			if b != 0 {
				t.Fatalf("keyCopy byte %d not cleared", i)
			}
		}
	}
	caCert, caKey, now := fuzzSeedLeafPair(t, false, true)
	if _, err := Parse(caCert, caKey, now); err == nil {
		t.Fatal("expected CA leaf certificate to be rejected")
	}
}
