package relayproto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

const (
	proofTestRelayID   = "55555555-5555-4555-8555-555555555555"
	proofTestNetworkID = "66666666-6666-4666-8666-666666666666"
	proofTestNodeID    = "77777777-7777-4777-8777-777777777777"
)

func syntheticProofParams() ProofTranscriptParams {
	var p ProofTranscriptParams
	p.SelectedMajor = RelaySupportedMajor
	p.SelectedMinor = RelaySupportedMinor
	copy(p.EKM[:], fillPattern(0x11, RelayEKMSize))
	copy(p.ServerNonce[:], fillPattern(0x41, RelayServerNonceSize))
	p.RelayID = proofTestRelayID
	p.NetworkID = proofTestNetworkID
	p.SourceNodeID = proofTestNodeID
	copy(p.TokenSHA256[:], fillPattern(0x81, TokenSHA256Size))
	return p
}

func syntheticEd25519FromSeedByte(b byte) ([PublicKeySize]byte, ed25519.PrivateKey) {
	seed := fillPattern(b, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return pub, priv
}

func TestRelayProof_ByteCountsAndGoldenVector(t *testing.T) {
	// Confirm section 13.4 stated byte counts against actual domain string and layout.
	if len(ProofTranscriptDomain) != 29 {
		t.Fatalf("len(ProofTranscriptDomain)=%d, want 29", len(ProofTranscriptDomain))
	}
	if ProofTranscriptBytes != 241 {
		t.Fatalf("ProofTranscriptBytes=%d, want 241", ProofTranscriptBytes)
	}

	p := syntheticProofParams()
	expectedHex := strings.Join([]string{
		// domain: "zedhub.relay.v1/node-proof/v1" (29 bytes)
		"7a65646875622e72656c61792e76312f6e6f64652d70726f6f662f7631",
		// selected_major: 1 (u8), selected_minor: 0 (u8)
		"0100",
		// ekm: 0x11..0x30 (32 bytes)
		"1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30",
		// server_nonce: 0x41..0x60 (32 bytes)
		"4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
		// relay_id: u16be(36) || "55555555-5555-4555-8555-555555555555"
		"002435353535353535352d353535352d343535352d383535352d353535353535353535353535",
		// network_id: u16be(36) || "66666666-6666-4666-8666-666666666666"
		"002436363636363636362d363636362d343636362d383636362d363636363636363636363636",
		// source_node_id: u16be(36) || "77777777-7777-4777-8777-777777777777"
		"002437373737373737372d373737372d343737372d383737372d373737373737373737373737",
		// token_sha256: 0x81..0xa0 (32 bytes)
		"8182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0",
	}, "")
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) != ProofTranscriptBytes {
		t.Fatalf("expected len=%d, want %d", len(expected), ProofTranscriptBytes)
	}

	got, err := BuildProofTranscript(p)
	if err != nil {
		t.Fatalf("BuildProofTranscript: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("transcript golden mismatch:\ngot:  %x\nwant: %x", got, expected)
	}

	decoded, err := DecodeProofTranscript(got)
	if err != nil {
		t.Fatalf("DecodeProofTranscript: %v", err)
	}
	if decoded != p {
		t.Fatalf("DecodeProofTranscript mismatch: got %+v want %+v", decoded, p)
	}

	// Verify golden signature matches raw RFC 8032 Ed25519 over the exact transcript.
	pub, priv := syntheticEd25519FromSeedByte(0x21)
	sig, err := SignProof(priv, p)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}
	wantSig := ed25519.Sign(priv, expected)
	if !bytes.Equal(sig[:], wantSig) {
		t.Fatalf("signature golden mismatch:\ngot:  %x\nwant: %x", sig, wantSig)
	}
	if err := VerifyProof(pub, p, sig); err != nil {
		t.Fatalf("VerifyProof valid failed: %v", err)
	}

	// Reject wrong key, flipped signature bit, zero key, bad priv length.
	otherPub, _ := syntheticEd25519FromSeedByte(0x42)
	if err := VerifyProof(otherPub, p, sig); err != ErrInvalidProofSignature {
		t.Fatalf("wrong pubkey err=%v, want ErrInvalidProofSignature", err)
	}
	badSig := sig
	badSig[0] ^= 0x01
	if err := VerifyProof(pub, p, badSig); err != ErrInvalidProofSignature {
		t.Fatalf("flipped sig bit err=%v, want ErrInvalidProofSignature", err)
	}
	if err := VerifyProof([PublicKeySize]byte{}, p, sig); err != ErrInvalidProofSignature {
		t.Fatalf("zero pubkey err=%v, want ErrInvalidProofSignature", err)
	}
	if _, err := SignProof(ed25519.PrivateKey{1, 2, 3}, p); err != ErrInvalidProofSignature {
		t.Fatalf("short privkey err=%v, want ErrInvalidProofSignature", err)
	}
}

func TestRelayProof_TamperEveryFieldFails(t *testing.T) {
	base := syntheticProofParams()
	pub, priv := syntheticEd25519FromSeedByte(0x31)
	sig, err := SignProof(priv, base)
	if err != nil {
		t.Fatal(err)
	}

	// Changing every transcript field must fail VerifyProof.
	mutators := []struct {
		name string
		fn   func(*ProofTranscriptParams)
	}{
		{"selected_major", func(p *ProofTranscriptParams) { p.SelectedMajor = 2 }},
		{"selected_minor", func(p *ProofTranscriptParams) { p.SelectedMinor = 1 }},
		{"ekm", func(p *ProofTranscriptParams) { p.EKM[0] ^= 0x01 }},
		{"server_nonce", func(p *ProofTranscriptParams) { p.ServerNonce[0] ^= 0x01 }},
		{"relay_id", func(p *ProofTranscriptParams) { p.RelayID = "88888888-8888-4888-8888-888888888888" }},
		{"network_id", func(p *ProofTranscriptParams) { p.NetworkID = "88888888-8888-4888-8888-888888888888" }},
		{"source_node_id", func(p *ProofTranscriptParams) { p.SourceNodeID = "88888888-8888-4888-8888-888888888888" }},
		{"token_sha256", func(p *ProofTranscriptParams) { p.TokenSHA256[0] ^= 0x01 }},
	}
	for _, tc := range mutators {
		p := base
		tc.fn(&p)
		if err := VerifyProof(pub, p, sig); err == nil {
			t.Fatalf("mutated %s: VerifyProof unexpectedly succeeded", tc.name)
		}
	}

	// Structural transcript tampering fails DecodeProofTranscript.
	raw, err := BuildProofTranscript(base)
	if err != nil {
		t.Fatal(err)
	}
	for cut := 0; cut < len(raw); cut++ {
		if _, err := DecodeProofTranscript(raw[:cut]); err != ErrInvalidProofTranscript {
			t.Fatalf("truncated at %d: err=%v, want ErrInvalidProofTranscript", cut, err)
		}
	}
	if _, err := DecodeProofTranscript(append(bytes.Clone(raw), 0)); err != ErrInvalidProofTranscript {
		t.Fatalf("trailing byte: err=%v, want ErrInvalidProofTranscript", err)
	}
	badDomain := bytes.Clone(raw)
	badDomain[0] = 'X'
	if _, err := DecodeProofTranscript(badDomain); err != ErrInvalidProofTranscript {
		t.Fatalf("bad domain: err=%v, want ErrInvalidProofTranscript", err)
	}
	for _, offset := range []int{95, 133, 171} {
		badLen := bytes.Clone(raw)
		binary.LittleEndian.PutUint16(badLen[offset:offset+2], CanonicalUUIDLength)
		if _, err := DecodeProofTranscript(badLen); err != ErrInvalidProofTranscript {
			t.Fatalf("little-endian uuid len at %d: err=%v, want ErrInvalidProofTranscript", offset, err)
		}
	}
}

func makeSyntheticTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "relay-1.zhlab.test"},
		DNSNames:              []string{"relay-1.zhlab.test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}, pool
}

func handshakePipe(t *testing.T, serverCfg, clientCfg *tls.Config) (tls.ConnectionState, tls.ConnectionState) {
	t.Helper()
	cConn, sConn := net.Pipe()
	t.Cleanup(func() {
		_ = cConn.Close()
		_ = sConn.Close()
	})

	sTLS := tls.Server(sConn, serverCfg)
	cTLS := tls.Client(cConn, clientCfg)
	errCh := make(chan error, 1)
	go func() {
		errCh <- sTLS.Handshake()
	}()
	cErr := cTLS.Handshake()
	sErr := <-errCh
	if cErr != nil {
		t.Fatalf("client handshake: %v", cErr)
	}
	if sErr != nil {
		t.Fatalf("server handshake: %v", sErr)
	}
	return cTLS.ConnectionState(), sTLS.ConnectionState()
}

func TestRelayProof_TLS13BindingAndTLS12Refused(t *testing.T) {
	cert, pool := makeSyntheticTLSCert(t)
	newServerCfg := func(ver uint16, alpn string) *tls.Config {
		var protos []string
		if alpn != "" {
			protos = []string{alpn}
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   ver,
			MaxVersion:   ver,
			NextProtos:   protos,
		}
	}
	newClientCfg := func(ver uint16, alpn string) *tls.Config {
		var protos []string
		if alpn != "" {
			protos = []string{alpn}
		}
		return &tls.Config{
			RootCAs:            pool,
			ServerName:         "relay-1.zhlab.test",
			MinVersion:         ver,
			MaxVersion:         ver,
			NextProtos:         protos,
			InsecureSkipVerify: false,
		}
	}

	// Two independent real TLS 1.3 connections over net.Pipe.
	c1, s1 := handshakePipe(t, newServerCfg(tls.VersionTLS13, RelayALPN), newClientCfg(tls.VersionTLS13, RelayALPN))
	c2, s2 := handshakePipe(t, newServerCfg(tls.VersionTLS13, RelayALPN), newClientCfg(tls.VersionTLS13, RelayALPN))

	c1EKM, err := ExportRelayEKM(c1)
	if err != nil {
		t.Fatalf("ExportRelayEKM(c1): %v", err)
	}
	s1EKM, err := ExportRelayEKM(s1)
	if err != nil {
		t.Fatalf("ExportRelayEKM(s1): %v", err)
	}
	c2EKM, err := ExportRelayEKM(c2)
	if err != nil {
		t.Fatalf("ExportRelayEKM(c2): %v", err)
	}
	s2EKM, err := ExportRelayEKM(s2)
	if err != nil {
		t.Fatalf("ExportRelayEKM(s2): %v", err)
	}

	if c1EKM != s1EKM {
		t.Fatal("connection 1 client/server EKM mismatch")
	}
	if c2EKM != s2EKM {
		t.Fatal("connection 2 client/server EKM mismatch")
	}
	if c1EKM == c2EKM {
		t.Fatal("two distinct TLS 1.3 connections produced the same EKM")
	}

	// Proof signed on conn 1 succeeds on conn 1 and fails on conn 2.
	pub, priv := syntheticEd25519FromSeedByte(0x55)
	tokHash := sha256.Sum256([]byte("synthetic-token-bytes"))
	var nonce [RelayServerNonceSize]byte
	copy(nonce[:], fillPattern(0x90, RelayServerNonceSize))

	p1 := ProofTranscriptParams{
		SelectedMajor: RelaySupportedMajor,
		SelectedMinor: RelaySupportedMinor,
		EKM:           c1EKM,
		ServerNonce:   nonce,
		RelayID:       proofTestRelayID,
		NetworkID:     proofTestNetworkID,
		SourceNodeID:  proofTestNodeID,
		TokenSHA256:   tokHash,
	}
	sig1, err := SignProof(priv, p1)
	if err != nil {
		t.Fatal(err)
	}
	verify1 := p1
	verify1.EKM = s1EKM
	if err := VerifyProof(pub, verify1, sig1); err != nil {
		t.Fatalf("proof failed on originating TLS 1.3 connection: %v", err)
	}
	verify2 := p1
	verify2.EKM = s2EKM
	if err := VerifyProof(pub, verify2, sig1); err != ErrInvalidProofSignature {
		t.Fatalf("proof from conn 1 accepted on conn 2: err=%v", err)
	}

	// Real TLS 1.2 connection must be refused.
	c12, s12 := handshakePipe(t, newServerCfg(tls.VersionTLS12, RelayALPN), newClientCfg(tls.VersionTLS12, RelayALPN))
	if _, err := ExportRelayEKM(c12); err != ErrProofEKMFailed {
		t.Fatalf("TLS 1.2 client EKM err=%v, want ErrProofEKMFailed", err)
	}
	if _, err := ExportRelayEKM(s12); err != ErrProofEKMFailed {
		t.Fatalf("TLS 1.2 server EKM err=%v, want ErrProofEKMFailed", err)
	}

	// TLS 1.3 with wrong or missing ALPN must be refused.
	cWrongALPN, _ := handshakePipe(t, newServerCfg(tls.VersionTLS13, "h2"), newClientCfg(tls.VersionTLS13, "h2"))
	if _, err := ExportRelayEKM(cWrongALPN); err != ErrProofEKMFailed {
		t.Fatalf("wrong ALPN err=%v, want ErrProofEKMFailed", err)
	}
	cNoALPN, _ := handshakePipe(t, newServerCfg(tls.VersionTLS13, ""), newClientCfg(tls.VersionTLS13, ""))
	if _, err := ExportRelayEKM(cNoALPN); err != ErrProofEKMFailed {
		t.Fatalf("missing ALPN err=%v, want ErrProofEKMFailed", err)
	}

	// Incomplete handshake must be refused.
	if _, err := ExportRelayEKM(tls.ConnectionState{
		Version:            tls.VersionTLS13,
		NegotiatedProtocol: RelayALPN,
		HandshakeComplete:  false,
	}); err != ErrProofEKMFailed {
		t.Fatalf("incomplete handshake err=%v, want ErrProofEKMFailed", err)
	}
}
