package cafile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func certificate(t testing.TB, ca bool, serial int64) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic test key")
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic.invalid"}, NotBefore: time.Unix(100, 0), NotAfter: time.Unix(200, 0), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal("create synthetic test certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestAB10_BundleRotation(t *testing.T) {
	first, second := certificate(t, true, 1), certificate(t, true, 2)
	for _, data := range [][]byte{first, append(append([]byte{}, first...), second...), bytes.ReplaceAll(first, []byte("\n"), []byte("\r\n"))} {
		pool, err := parse(data)
		if err != nil || pool == nil {
			t.Fatalf("valid CA bundle rejected: %v", err)
		}
		want := x509.NewCertPool()
		if !want.AppendCertsFromPEM(data) || !pool.Equal(want) {
			t.Fatal("pool differs from explicit CA bundle")
		}
	}
	// ADR-102 applies the bound to the entire file, including PEM whitespace.
	exact := append(append([]byte{}, first...), bytes.Repeat([]byte("\n"), MaxBytes-len(first))...)
	if _, err := parse(exact); err != nil {
		t.Fatalf("64 KiB boundary rejected: %v", err)
	}
}

func TestAB10_BundleRejectsOtherContent(t *testing.T) {
	ca, leaf := certificate(t, true, 1), certificate(t, false, 2)
	header, _ := pem.Decode(ca)
	header.Headers = map[string]string{"Comment": "synthetic"}
	badDER := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	badFirst := []byte("-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n")
	cases := map[string][]byte{
		"empty": nil, "whitespace": []byte(" \n\t"), "leaf": leaf,
		"prefix": append([]byte("untrusted\n"), ca...), "suffix": append(append([]byte{}, ca...), []byte("trailing")...),
		"private-key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic-canary-not-a-key")}),
		"headers":     pem.EncodeToMemory(header), "invalid-der": badDER,
		"oversized":              bytes.Repeat([]byte("x"), MaxBytes+1),
		"malformed-before-valid": append(badFirst, ca...),
		"nested-begin":           append([]byte("-----BEGIN CERTIFICATE-----\n"), ca...),
		"valid-then-leaf":        append(append([]byte{}, ca...), leaf...),
		"valid-then-invalid":     append(append([]byte{}, ca...), badDER...),
		"truncated":              ca[:len(ca)/2],
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			pool, err := parse(data)
			if pool != nil || !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("invalid bundle accepted: %v", err)
			}
		})
	}
}

func TestAB21_BundleErrorsAreSafe(t *testing.T) {
	canary := "synthetic-credential-canary\nlog-injection"
	for _, data := range [][]byte{[]byte(canary), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(canary)})} {
		_, err := parse(data)
		if err == nil || strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "PRIVATE KEY") {
			t.Fatal("unsafe parser diagnostic")
		}
	}
	_, err := Load("/" + canary)
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatal("unsafe loader diagnostic")
	}
}

func FuzzBundle(f *testing.F) {
	f.Add(certificate(f, true, 1))
	f.Add(certificate(f, false, 2))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		pool, err := parse(data)
		if err != nil && pool != nil {
			t.Fatal("partial trust pool on error")
		}
		if len(data) > MaxBytes && err == nil {
			t.Fatal("oversized bundle accepted")
		}
		if err == nil && pool == nil {
			t.Fatal("nil pool on success")
		}
	})
}
