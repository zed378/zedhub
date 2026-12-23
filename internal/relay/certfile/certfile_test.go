package certfile

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type issuedPair struct {
	certPEM []byte
	keyPEM  []byte
	leafDER []byte
	signer  crypto.Signer
}

func makeCA(t *testing.T, now time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

func issueLeaf(t *testing.T, now time.Time, signer crypto.Signer, mutate func(*x509.Certificate), keyFormat string, ca *x509.Certificate, caSigner crypto.Signer) issuedPair {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "relay-1.zhlab.test"},
		DNSNames:              []string{"relay-1.zhlab.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if mutate != nil {
		mutate(tmpl)
	}
	parent := tmpl
	parentKey := signer
	if ca != nil && caSigner != nil {
		parent = ca
		parentKey = caSigner
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, signer.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	var certBuf bytes.Buffer
	if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		t.Fatal(err)
	}
	if ca != nil {
		if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}); err != nil {
			t.Fatal(err)
		}
	}
	keyPEM := encodeKeyPEM(t, signer, keyFormat)
	return issuedPair{certPEM: certBuf.Bytes(), keyPEM: keyPEM, leafDER: der, signer: signer}
}

func encodeKeyPEM(t *testing.T, signer crypto.Signer, format string) []byte {
	t.Helper()
	var (
		typ string
		der []byte
		err error
	)
	switch format {
	case "", "pkcs8":
		typ = "PRIVATE KEY"
		der, err = x509.MarshalPKCS8PrivateKey(signer)
	case "sec1":
		typ = "EC PRIVATE KEY"
		der, err = x509.MarshalECPrivateKey(signer.(*ecdsa.PrivateKey))
	case "pkcs1":
		typ = "RSA PRIVATE KEY"
		der = x509.MarshalPKCS1PrivateKey(signer.(*rsa.PrivateKey))
	default:
		t.Fatalf("unknown key format %q", format)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func memOpener(files map[string][]byte, closed map[string]*int) Opener {
	return func(path string, _ FileRole) (io.ReadCloser, error) {
		data, ok := files[path]
		if !ok {
			return nil, ErrInvalidCustody
		}
		return &trackingReader{r: bytes.NewReader(data), onClose: func() {
			if closed != nil {
				*closed[path]++
			}
		}}, nil
	}
}

type trackingReader struct {
	r       io.Reader
	onClose func()
}

func (tr *trackingReader) Read(p []byte) (int, error) { return tr.r.Read(p) }
func (tr *trackingReader) Close() error {
	if tr.onClose != nil {
		tr.onClose()
	}
	return nil
}

func TestLoadFrom_ValidKeyTypesAndFormats(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	caCert, caKey := makeCA(t, now)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		signer    crypto.Signer
		format    string
		withChain bool
	}{
		{"ecdsa p256 pkcs8 chain", ec256, "pkcs8", true},
		{"ecdsa p256 sec1", ec256, "sec1", false},
		{"ecdsa p384 pkcs8", ec384, "pkcs8", false},
		{"ecdsa p521 pkcs8", ec521, "pkcs8", false},
		{"ed25519 pkcs8", edPriv, "pkcs8", false},
		{"rsa 2048 pkcs8", rsa2048, "pkcs8", false},
		{"rsa 2048 pkcs1", rsa2048, "pkcs1", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var parent *x509.Certificate
			var parentKey crypto.Signer
			if tc.withChain {
				parent, parentKey = caCert, caKey
			}
			pair := issueLeaf(t, now, tc.signer, nil, tc.format, parent, parentKey)
			closedCert, closedKey := 0, 0
			opener := memOpener(
				map[string][]byte{"cert.pem": pair.certPEM, "key.pem": pair.keyPEM},
				map[string]*int{"cert.pem": &closedCert, "key.pem": &closedKey},
			)
			cert, err := LoadFrom("cert.pem", "key.pem", opener, Options{Now: func() time.Time { return now }})
			if err != nil {
				t.Fatalf("LoadFrom() error = %v", err)
			}
			if cert.Leaf == nil {
				t.Fatal("returned tls.Certificate.Leaf is nil")
			}
			if !bytes.Equal(cert.Leaf.Raw, pair.leafDER) {
				t.Fatal("Leaf.Raw does not match issued leaf DER")
			}
			wantLen := 1
			if tc.withChain {
				wantLen = 2
			}
			if len(cert.Certificate) != wantLen {
				t.Fatalf("len(Certificate) = %d, want %d", len(cert.Certificate), wantLen)
			}
			if closedCert != 1 || closedKey != 1 {
				t.Fatalf("readers closed cert=%d key=%d, want 1, 1", closedCert, closedKey)
			}
		})
	}
}

func TestParse_RejectsInvalidCertAndKey(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherEC256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	x25519Key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519DER, err := x509.MarshalPKCS8PrivateKey(x25519Key)
	if err != nil {
		t.Fatal(err)
	}
	x25519PEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x25519DER})
	clear(x25519DER)

	valid := issueLeaf(t, now, ec256, nil, "pkcs8", nil, nil)
	otherKeyPEM := encodeKeyPEM(t, otherEC256, "pkcs8")

	expired := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.NotBefore = now.Add(-2 * time.Hour)
		c.NotAfter = now.Add(-time.Second)
	}, "pkcs8", nil, nil)
	notYetValid := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.NotBefore = now.Add(time.Second)
		c.NotAfter = now.Add(2 * time.Hour)
	}, "pkcs8", nil, nil)
	isCA := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.IsCA = true
		c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
	}, "pkcs8", nil, nil)
	certSignOnly := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.IsCA = false
		c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
	}, "pkcs8", nil, nil)
	clientAuthOnly := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}, "pkcs8", nil, nil)
	noEKU := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
	}, "pkcs8", nil, nil)
	unknownEKU := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.ExtKeyUsage = nil
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}
	}, "pkcs8", nil, nil)
	noDigitalSig := issueLeaf(t, now, ec256, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageKeyEncipherment
	}, "pkcs8", nil, nil)
	p224Pair := issueLeaf(t, now, ec224, nil, "pkcs8", nil, nil)
	weakRSA := issueLeaf(t, now, rsa1024, nil, "pkcs8", nil, nil)

	encryptedKey := pem.EncodeToMemory(&pem.Block{
		Type:    "EC PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"},
		Bytes:   []byte("synthetic-encrypted"),
	})

	tooManyChain := bytes.Repeat(valid.certPEM, MaxChainCerts+1)

	cases := []struct {
		name    string
		certPEM []byte
		keyPEM  []byte
		wantErr error
	}{
		{"empty cert", nil, valid.keyPEM, ErrInvalidPEM},
		{"empty key", valid.certPEM, nil, ErrInvalidPEM},
		{"garbage cert", []byte("not pem"), valid.keyPEM, ErrInvalidPEM},
		{"garbage key", valid.certPEM, []byte("not pem"), ErrInvalidPEM},
		{"preamble before cert", append([]byte("junk\n"), valid.certPEM...), valid.keyPEM, ErrInvalidPEM},
		{"trailing after cert", append(bytes.Clone(valid.certPEM), []byte("junk")...), valid.keyPEM, ErrInvalidPEM},
		{"preamble before key", valid.certPEM, append([]byte("junk\n"), valid.keyPEM...), ErrInvalidPEM},
		{"trailing after key", valid.certPEM, append(bytes.Clone(valid.keyPEM), []byte("junk")...), ErrInvalidPEM},
		{"key in cert file", append(bytes.Clone(valid.certPEM), valid.keyPEM...), valid.keyPEM, ErrInvalidPEM},
		{"cert in key file", valid.certPEM, valid.certPEM, ErrInvalidPEM},
		{"two keys in key file", valid.certPEM, append(bytes.Clone(valid.keyPEM), otherKeyPEM...), ErrInvalidPEM},
		{"encrypted key", valid.certPEM, encryptedKey, ErrInvalidPEM},
		{"chain exceeds limit", tooManyChain, valid.keyPEM, ErrInvalidCert},
		{"key mismatch", valid.certPEM, otherKeyPEM, ErrKeyMismatch},
		{"expired leaf", expired.certPEM, expired.keyPEM, ErrInvalidCert},
		{"not yet valid leaf", notYetValid.certPEM, notYetValid.keyPEM, ErrInvalidCert},
		{"leaf is CA", isCA.certPEM, isCA.keyPEM, ErrInvalidCert},
		{"leaf has certSign", certSignOnly.certPEM, certSignOnly.keyPEM, ErrInvalidCert},
		{"clientAuth EKU only", clientAuthOnly.certPEM, clientAuthOnly.keyPEM, ErrInvalidCert},
		{"missing EKU", noEKU.certPEM, noEKU.keyPEM, ErrInvalidCert},
		{"unknown EKU only", unknownEKU.certPEM, unknownEKU.keyPEM, ErrInvalidCert},
		{"missing digitalSignature", noDigitalSig.certPEM, noDigitalSig.keyPEM, ErrInvalidCert},
		{"ecdsa p224 disallowed", p224Pair.certPEM, p224Pair.keyPEM, ErrInvalidKey},
		{"rsa 1024 disallowed", weakRSA.certPEM, weakRSA.keyPEM, ErrInvalidKey},
		{"x25519 key disallowed", valid.certPEM, x25519PEM, ErrInvalidKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyCopy := bytes.Clone(tc.keyPEM)
			_, err := Parse(tc.certPEM, keyCopy, now)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Parse(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
			// AB-21: Parse must clear owned keyPEM bytes on failure too.
			for i, b := range keyCopy {
				if b != 0 {
					t.Fatalf("keyPEM byte %d not cleared on failure", i)
				}
			}
		})
	}
}

type sliceRecorder struct {
	r    io.Reader
	seen [][]byte
}

func (s *sliceRecorder) Read(p []byte) (int, error) {
	n, err := s.r.Read(p[:min(len(p), 128)])
	s.seen = append(s.seen, p[:n])
	return n, err
}

func (*sliceRecorder) Close() error { return nil }

func TestAB21_KeyBufferClearedAndSingleAlloc(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pair := issueLeaf(t, now, ec256, nil, "pkcs8", nil, nil)
	rec := &sliceRecorder{r: bytes.NewReader(pair.keyPEM)}
	opener := func(path string, role FileRole) (io.ReadCloser, error) {
		if role == RoleCert {
			return io.NopCloser(bytes.NewReader(pair.certPEM)), nil
		}
		return rec, nil
	}
	if _, err := LoadFrom("cert.pem", "key.pem", opener, Options{Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("LoadFrom() error = %v", err)
	}
	for i, chunk := range rec.seen {
		for j, b := range chunk {
			if b != 0 {
				t.Fatalf("key read buffer chunk %d byte %d was not cleared", i, j)
			}
		}
	}

	keyCopy := bytes.Clone(pair.keyPEM)
	if _, err := Parse(pair.certPEM, keyCopy, now); err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	for i, b := range keyCopy {
		if b != 0 {
			t.Fatalf("Parse() did not clear keyPEM byte %d on success", i)
		}
	}
}

func TestReadBoundsAndTimeout(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pair := issueLeaf(t, now, ec256, nil, "pkcs8", nil, nil)

	// Exact 64 KiB boundary succeeds.
	paddedCert := append(bytes.Clone(pair.certPEM), bytes.Repeat([]byte{'\n'}, MaxFileBytes-len(pair.certPEM))...)
	if len(paddedCert) != MaxFileBytes {
		t.Fatal("padding math failed")
	}
	openerExact := memOpener(map[string][]byte{"cert.pem": paddedCert, "key.pem": pair.keyPEM}, nil)
	if _, err := LoadFrom("cert.pem", "key.pem", openerExact, Options{Now: func() time.Time { return now }}); err != nil {
		t.Fatalf("exact MaxFileBytes rejected: %v", err)
	}

	// One byte over limit fails with ErrReadFailed.
	oversized := append(bytes.Clone(paddedCert), '\n')
	openerOver := memOpener(map[string][]byte{"cert.pem": oversized, "key.pem": pair.keyPEM}, nil)
	if _, err := LoadFrom("cert.pem", "key.pem", openerOver, Options{Now: func() time.Time { return now }}); !errors.Is(err, ErrReadFailed) {
		t.Fatalf("oversized cert err = %v, want ErrReadFailed", err)
	}

	// Oversized key fails with ErrReadFailed and clears buffer.
	oversizedKey := bytes.Repeat([]byte("k"), MaxFileBytes+1)
	rec := &sliceRecorder{r: bytes.NewReader(oversizedKey)}
	_, err = readFileWithin(rec, MaxFileBytes, time.Second)
	if !errors.Is(err, ErrReadFailed) {
		t.Fatalf("oversized key err = %v, want ErrReadFailed", err)
	}
	for i, chunk := range rec.seen {
		for j, b := range chunk {
			if b != 0 {
				t.Fatalf("oversized buffer chunk %d byte %d not cleared", i, j)
			}
		}
	}

	// Same path or empty path fails with ErrInvalidPath.
	if _, err := LoadFrom("same.pem", "same.pem", openerExact, Options{}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("same path err = %v, want ErrInvalidPath", err)
	}
	if _, err := LoadFrom("", "key.pem", openerExact, Options{}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("empty path err = %v, want ErrInvalidPath", err)
	}

	// Read error text never leaks (AB-21).
	canary := "synth" + "-" + "path" + "-" + "secret"
	errOpener := func(string, FileRole) (io.ReadCloser, error) {
		return nil, errors.New(canary)
	}
	_, err = LoadFrom("/etc/"+canary+".crt", "/etc/"+canary+".key", errOpener, Options{})
	if err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("AB-21 error leaked canary: %v", err)
	}
}

type blockingReadCloser struct{ release chan struct{} }

func (b blockingReadCloser) Read([]byte) (int, error) { <-b.release; return 0, io.EOF }
func (blockingReadCloser) Close() error               { return nil }

func TestReadTimeoutFailsClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := blockingReadCloser{release: make(chan struct{})}
		time.AfterFunc(2*ReadTimeout, func() { close(r.release) })
		defer func() { <-r.release }()
		start := time.Now()
		data, err := readFileWithin(r, MaxFileBytes, ReadTimeout)
		if data != nil || !errors.Is(err, ErrReadFailed) {
			t.Fatalf("timeout data=%v err=%v, want nil, ErrReadFailed", data, err)
		}
		if elapsed := time.Since(start); elapsed != ReadTimeout {
			t.Fatalf("timeout returned after %v, want %v", elapsed, ReadTimeout)
		}
	})
}

func TestLoad_UnsupportedOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("non-Linux test")
	}
	if _, err := Load("cert.pem", "key.pem"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Load() on %s err = %v, want ErrUnsupported", runtime.GOOS, err)
	}
}
