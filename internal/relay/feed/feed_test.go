package feed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	testControllerID = "controller.test"
	testRelayID      = "55555555-5555-4555-8555-555555555555"
	testNetworkID    = "11111111-1111-4111-8111-111111111111"
	testSourceNodeID = "22222222-2222-4222-8222-222222222222"
	testDestNodeID   = "33333333-3333-4333-8333-333333333333"
)

// testCodec is a minimal encoding.CodecV2 for tests in this package.
type testCodec struct{}

func (testCodec) Name() string { return "proto" }

func (testCodec) Marshal(v any) (mem.BufferSlice, error) {
	msg, ok := v.(proto.Message)
	if !ok {
		return nil, errors.New("not a proto message")
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

func (testCodec) Unmarshal(data mem.BufferSlice, v any) error {
	msg, ok := v.(proto.Message)
	if !ok {
		return errors.New("not a proto message")
	}
	return proto.Unmarshal(data.Materialize(), msg)
}

var _ encoding.CodecV2 = testCodec{}

type testSigner struct {
	priv ed25519.PrivateKey
	pub  [relayproto.PublicKeySize]byte
}

func newTestSigner(seedByte byte) *testSigner {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relayproto.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return &testSigner{priv: priv, pub: pub}
}

func (s *testSigner) Sign(p relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return relayproto.SignChallenge(s.priv, p)
}

func syntheticSigningKey(seedByte byte) (ed25519.PrivateKey, [relaytoken.PublicKeySize]byte, [relaytoken.KeyIDSize]byte) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var pub [relaytoken.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return priv, pub, relaytoken.KeyID(pub)
}

func testServerCert(t *testing.T, dnsName string, ip net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay-feed-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if dnsName != "" {
		tmpl.DNSNames = []string{dnsName}
	}
	if ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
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
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        parsed,
	}, pool
}

type mockFeedServer struct {
	relayv1.UnimplementedRelayControlServiceServer
	handler func(grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error
}

func (s *mockFeedServer) FetchState(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
	return s.handler(stream)
}

func startTLSFeedServer(
	t *testing.T,
	tlsCfg *tls.Config,
	handler func(grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error,
	serverOpts ...grpc.ServerOption,
) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := []grpc.ServerOption{
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.ForceServerCodecV2(testCodec{}),
	}
	opts = append(opts, serverOpts...)
	gs := grpc.NewServer(opts...)
	relayv1.RegisterRelayControlServiceServer(gs, &mockFeedServer{handler: handler})
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func standardHandler(signerPub [relayproto.PublicKeySize]byte, controllerID string, stateFn func() *relayv1.RelayState) func(grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
	return func(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
		req1, err := stream.Recv()
		if err != nil {
			return err
		}
		hello := req1.GetHello()
		if hello == nil {
			return status.Error(codes.InvalidArgument, "expected hello")
		}
		var nonce [relayproto.NonceSize]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		if err := stream.Send(&relayv1.FetchStateResponse{
			Payload: &relayv1.FetchStateResponse_Challenge{
				Challenge: &relayv1.RelayChallenge{
					Nonce:         nonce[:],
					ControllerId:  controllerID,
					SelectedMajor: 1,
					SelectedMinor: 0,
				},
			},
		}); err != nil {
			return err
		}
		req2, err := stream.Recv()
		if err != nil {
			return err
		}
		proof := req2.GetProof()
		if proof == nil || len(proof.Signature) != relayproto.SignatureSize {
			return status.Error(codes.Unauthenticated, "bad proof")
		}
		var sig [relayproto.SignatureSize]byte
		copy(sig[:], proof.Signature)
		if err := relayproto.VerifyChallenge(signerPub, relayproto.ChallengeTranscriptParams{
			ControllerID:  controllerID,
			RelayID:       hello.RelayId,
			Nonce:         nonce,
			SelectedMajor: 1,
			SelectedMinor: 0,
		}, sig); err != nil {
			return status.Error(codes.Unauthenticated, "invalid signature")
		}
		st := stateFn()
		return stream.Send(&relayv1.FetchStateResponse{
			Payload: &relayv1.FetchStateResponse_State{State: st},
		})
	}
}

func proofOK(relaytoken.Claims) error { return nil }

func signedTestToken(t *testing.T, priv ed25519.PrivateKey, kid [relaytoken.KeyIDSize]byte, now int64) []byte {
	t.Helper()
	var tokenID [relaytoken.TokenIDSize]byte
	if _, err := rand.Read(tokenID[:]); err != nil {
		t.Fatal(err)
	}
	var srcKey, dstKey [32]byte
	srcKey[0] = 1
	dstKey[0] = 2
	tok, err := (relaytoken.Claims{
		Version:             relaytoken.Version,
		KeyID:               kid,
		TokenID:             tokenID,
		ControllerID:        testControllerID,
		RelayID:             testRelayID,
		NetworkID:           testNetworkID,
		SourceNodeID:        testSourceNodeID,
		SourceMachinePubKey: [32]byte{3},
		SourceNodePubKey:    srcKey,
		DestNodeID:          testDestNodeID,
		DestNodePubKey:      dstKey,
		TransportScope:      relaytoken.TransportScopeTCPTLS,
		IssuedAt:            now,
		NotBefore:           now,
		ExpiresAt:           now + 300,
		SessionMax:          now + 3600,
	}).Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	wire, ok := tok.Bytes()
	if !ok {
		t.Fatal("signed token empty")
	}
	return wire
}

func TestFetchOnce_ValidExchangeUpdatesVerifier(t *testing.T) {
	signer := newTestSigner(0x11)
	tokPriv, tokPub, tokKID := syntheticSigningKey(0x31)
	fixedNow := time.Unix(1770000000, 0).UTC()

	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{
			Revision: 7,
			Keys: []*relayv1.RelayVerificationKey{
				{KeyId: tokKID[:], PublicKey: tokPub[:]},
			},
			ControllerTimeUnixS: fixedNow.Unix(),
		}
	}))

	verifier := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return fixedNow }))
	var skewEvents atomic.Int32
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      verifier,
		Codec:         testCodec{},
		Now:           func() time.Time { return fixedNow },
		OnClockSkew:   func() { skewEvents.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatalf("FetchOnce: %v", err)
	}
	if skewEvents.Load() != 0 {
		t.Fatalf("unexpected clock skew events: %d", skewEvents.Load())
	}
	wire := signedTestToken(t, tokPriv, tokKID, fixedNow.Unix())
	if _, err := verifier.AdmitWithProof(wire, fixedNow, proofOK); err != nil {
		t.Fatalf("verifier rejected token admitted under fetched state: %v", err)
	}
}

func TestFetchOnce_WrongControllerIDRefused(t *testing.T) {
	signer := newTestSigner(0x12)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	var sawProof atomic.Bool
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, func(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		var nonce [relayproto.NonceSize]byte
		_, _ = rand.Read(nonce[:])
		if err := stream.Send(&relayv1.FetchStateResponse{
			Payload: &relayv1.FetchStateResponse_Challenge{
				Challenge: &relayv1.RelayChallenge{
					Nonce:         nonce[:],
					ControllerId:  "impostor.controller.test",
					SelectedMajor: 1,
					SelectedMinor: 0,
				},
			},
		}); err != nil {
			return err
		}
		if _, err := stream.Recv(); err == nil {
			sawProof.Store(true)
		}
		return nil
	})

	verifier := relaytoken.NewVerifier()
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      verifier,
		Codec:         testCodec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if !errors.Is(err, ErrChallengeInvalid) {
		t.Fatalf("FetchOnce err=%v, want ErrChallengeInvalid", err)
	}
	if sawProof.Load() {
		t.Fatal("client signed challenge for wrong controller_id")
	}
	if strings.Contains(err.Error(), "impostor") || strings.Contains(err.Error(), testControllerID) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("AB-21 error leaked identifier/address: %q", err.Error())
	}
}

func TestFetchOnce_ChallengeVersionOutsideOfferedRange(t *testing.T) {
	signer := newTestSigner(0x13)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, func(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		var nonce [relayproto.NonceSize]byte
		_, _ = rand.Read(nonce[:])
		return stream.Send(&relayv1.FetchStateResponse{
			Payload: &relayv1.FetchStateResponse_Challenge{
				Challenge: &relayv1.RelayChallenge{
					Nonce:         nonce[:],
					ControllerId:  testControllerID,
					SelectedMajor: 1,
					SelectedMinor: 1,
				},
			},
		})
	})

	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      relaytoken.NewVerifier(),
		Codec:         testCodec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.FetchOnce(context.Background()); !errors.Is(err, ErrChallengeInvalid) {
		t.Fatalf("FetchOnce err=%v, want ErrChallengeInvalid", err)
	}
}

func TestFetchOnce_WrongCertificate(t *testing.T) {
	signer := newTestSigner(0x14)
	cert, pool := testServerCert(t, "wrong.example.test", nil)
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{Revision: 1, ControllerTimeUnixS: time.Now().UTC().Unix()}
	}))

	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + addr,
		RootCAs:          pool,
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if !errors.Is(err, ErrTLSPolicy) {
		t.Fatalf("FetchOnce wrong cert err=%v, want ErrTLSPolicy", err)
	}
	for _, forbidden := range []string{"wrong.example.test", "127.0.0.1", testRelayID, testControllerID} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("AB-21 error leaked %q: %q", forbidden, err.Error())
		}
	}
}

func TestFetchOnce_UntrustedCertificate(t *testing.T) {
	signer := newTestSigner(0x15)
	cert, _ := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	_, otherPool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{Revision: 1, ControllerTimeUnixS: time.Now().UTC().Unix()}
	}))

	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + addr,
		RootCAs:          otherPool,
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if !errors.Is(err, ErrTLSPolicy) {
		t.Fatalf("FetchOnce untrusted cert err=%v, want ErrTLSPolicy", err)
	}
}

func TestFetchOnce_TLS12ServerRefused(t *testing.T) {
	signer := newTestSigner(0x16)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{Revision: 1, ControllerTimeUnixS: time.Now().UTC().Unix()}
	}))

	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + addr,
		RootCAs:          pool,
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if !errors.Is(err, ErrTLSPolicy) {
		t.Fatalf("FetchOnce TLS 1.2 err=%v, want ErrTLSPolicy", err)
	}
}

func TestFetchOnce_PlaintextServerRefused(t *testing.T) {
	signer := newTestSigner(0x17)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(
		grpc.Creds(insecure.NewCredentials()),
		grpc.ForceServerCodecV2(testCodec{}),
	)
	relayv1.RegisterRelayControlServiceServer(gs, &mockFeedServer{
		handler: standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
			return &relayv1.RelayState{Revision: 1, ControllerTimeUnixS: time.Now().UTC().Unix()}
		}),
	})
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = ln.Close()
	})

	// http:// URL must be refused at construction.
	if _, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "http://" + ln.Addr().String(),
		Signer:        signer,
		Verifier:      relaytoken.NewVerifier(),
		Codec:         testCodec{},
	}); err == nil {
		t.Fatal("NewClient accepted http:// URL")
	}

	// https:// pointing at a plaintext h2c gRPC server must fail closed.
	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + ln.Addr().String(),
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if err == nil {
		t.Fatal("FetchOnce succeeded against plaintext server")
	}
}

func TestFetchOnce_StalledServerTimesOut(t *testing.T) {
	signer := newTestSigner(0x18)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, func(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
		<-release
		return nil
	})

	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + addr,
		RootCAs:          pool,
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = cli.FetchOnce(context.Background())
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("FetchOnce stalled err=%v, want DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("FetchOnce stalled too long: %v", elapsed)
	}
}

func TestFetchOnce_OversizedStateRefused(t *testing.T) {
	signer := newTestSigner(0x19)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	blocks := make([]*relayv1.RelayBlock, 0, 7000)
	for i := range 7000 {
		blocks = append(blocks, &relayv1.RelayBlock{
			NetworkId:          testNetworkID,
			NodeId:             fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1),
			RevokedBeforeUnixS: 1770000000,
		})
	}
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{
			Revision:            1,
			Blocks:              blocks,
			ControllerTimeUnixS: time.Now().UTC().Unix(),
		}
	}), grpc.MaxSendMsgSize(2<<20))

	verifier := relaytoken.NewVerifier()
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      verifier,
		Codec:         testCodec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.FetchOnce(context.Background())
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("FetchOnce oversized err=%v, want ErrMessageTooLarge", err)
	}
}

func TestFetchOnce_LowerRevisionRefusedAndKeepsOldState(t *testing.T) {
	signer := newTestSigner(0x1a)
	priv1, pub1, kid1 := syntheticSigningKey(0x41)
	priv2, pub2, kid2 := syntheticSigningKey(0x51)
	fixedNow := time.Unix(1770000000, 0).UTC()
	var rev atomic.Uint64
	rev.Store(5)

	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		if rev.Load() == 5 {
			return &relayv1.RelayState{
				Revision:            5,
				Keys:                []*relayv1.RelayVerificationKey{{KeyId: kid1[:], PublicKey: pub1[:]}},
				ControllerTimeUnixS: fixedNow.Unix(),
			}
		}
		return &relayv1.RelayState{
			Revision:            4,
			Keys:                []*relayv1.RelayVerificationKey{{KeyId: kid2[:], PublicKey: pub2[:]}},
			ControllerTimeUnixS: fixedNow.Unix(),
		}
	}))

	verifier := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return fixedNow }))
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      verifier,
		Codec:         testCodec{},
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatalf("first FetchOnce: %v", err)
	}
	rev.Store(4)
	if err := cli.FetchOnce(context.Background()); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("lower revision FetchOnce err=%v, want ErrStateInvalid", err)
	}
	// Old state must remain active: token signed by key1 admitted, key2 refused.
	if _, err := verifier.AdmitWithProof(signedTestToken(t, priv1, kid1, fixedNow.Unix()), fixedNow, proofOK); err != nil {
		t.Fatalf("old state lost after refused lower revision: %v", err)
	}
	if _, err := verifier.AdmitWithProof(signedTestToken(t, priv2, kid2, fixedNow.Unix()), fixedNow, proofOK); err == nil {
		t.Fatal("lower revision key was mistakenly accepted")
	}
}

func TestFetchOnce_ClockSkewEventOncePerTransition(t *testing.T) {
	signer := newTestSigner(0x1b)
	baseTime := time.Unix(1770000000, 0).UTC()
	var ctrlTime atomic.Int64
	ctrlTime.Store(baseTime.Unix())

	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		return &relayv1.RelayState{
			Revision:            1,
			ControllerTimeUnixS: ctrlTime.Load(),
		}
	}))

	var skewCount atomic.Int32
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return baseTime })),
		Codec:         testCodec{},
		Now:           func() time.Time { return baseTime },
		OnClockSkew:   func() { skewCount.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Exactly 30s difference is allowed (no event).
	ctrlTime.Store(baseTime.Unix() + 30)
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if skewCount.Load() != 0 {
		t.Fatalf("skew count at +30s = %d, want 0", skewCount.Load())
	}

	// +31s triggers one event.
	ctrlTime.Store(baseTime.Unix() + 31)
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if skewCount.Load() != 1 {
		t.Fatalf("skew count at +31s = %d, want 1", skewCount.Load())
	}

	// Repeated skew (-60s) stays in skewed condition: no duplicate event.
	ctrlTime.Store(baseTime.Unix() - 60)
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if skewCount.Load() != 1 {
		t.Fatalf("skew count repeated skew = %d, want 1", skewCount.Load())
	}

	// Back within 30s clears the condition without emitting another event.
	ctrlTime.Store(baseTime.Unix())
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if skewCount.Load() != 1 {
		t.Fatalf("skew count after recovery = %d, want 1", skewCount.Load())
	}

	// Skewing again triggers a second event.
	ctrlTime.Store(baseTime.Unix() - 31)
	if err := cli.FetchOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if skewCount.Load() != 2 {
		t.Fatalf("skew count on second transition = %d, want 2", skewCount.Load())
	}
}

func TestRun_BackoffAndJitterBoundsWithFakeClock(t *testing.T) {
	signer := newTestSigner(0x1c)
	fixedNow := time.Unix(1770000000, 0).UTC()
	var failMode atomic.Bool
	failMode.Store(true)

	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, standardHandler(signer.pub, testControllerID, func() *relayv1.RelayState {
		if failMode.Load() {
			// Invalid revision=0 triggers an ordinary fetch failure.
			return &relayv1.RelayState{Revision: 0, ControllerTimeUnixS: fixedNow.Unix()}
		}
		return &relayv1.RelayState{Revision: 1, ControllerTimeUnixS: fixedNow.Unix()}
	}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var waits []time.Duration
	var states []string
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://" + addr,
		RootCAs:       pool,
		Signer:        signer,
		Verifier:      relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return fixedNow })),
		Codec:         testCodec{},
		Now:           func() time.Time { return fixedNow },
		OnFetchState:  func(category string) { states = append(states, category) },
		Wait: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			waits = append(waits, d)
			n := len(waits)
			mu.Unlock()
			if n == 8 {
				failMode.Store(false)
			}
			if n == 11 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = cli.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run err=%v, want context.Canceled", err)
	}

	mu.Lock()
	defer mu.Unlock()
	// Eight failures and three successes are two conditions, so two reports.
	if len(states) != 2 || states[0] == FetchStateOK || states[1] != FetchStateOK {
		t.Fatalf("reported fetch states = %q, want one failure then %q", states, FetchStateOK)
	}
	// First 8 waits are failures: starts at 1s, grows, never exceeds 30s.
	wantBackoff := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for i, want := range wantBackoff {
		if waits[i] != want {
			t.Fatalf("failure backoff[%d] = %v, want %v (all=%v)", i, waits[i], want, waits)
		}
	}
	// Last 3 waits are successes: 30s with jitter at most 10% ([27s, 33s]).
	for i := 8; i < 11; i++ {
		if waits[i] < 27*time.Second || waits[i] > 33*time.Second {
			t.Fatalf("success wait[%d] = %v outside [27s, 33s]", i, waits[i])
		}
	}
}

func TestRun_ShutdownDuringExchange(t *testing.T) {
	signer := newTestSigner(0x1d)
	cert, pool := testServerCert(t, "", net.ParseIP("127.0.0.1"))
	entered := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	addr := startTLSFeedServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}, func(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
		if _, err := stream.Recv(); err != nil {
			return err
		}
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return nil
	})

	cli, err := NewClient(Config{
		RelayID:          testRelayID,
		ControllerID:     testControllerID,
		ControllerURL:    "https://" + addr,
		RootCAs:          pool,
		Signer:           signer,
		Verifier:         relaytoken.NewVerifier(),
		Codec:            testCodec{},
		ExchangeDeadline: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cli.Run(ctx)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("server never received hello")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run err=%v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit promptly after context cancellation")
	}
}

func TestClient_RedactionAndConfigValidation(t *testing.T) {
	signer := newTestSigner(0x1e)
	cli, err := NewClient(Config{
		RelayID:       testRelayID,
		ControllerID:  testControllerID,
		ControllerURL: "https://controller.test:443",
		Signer:        signer,
		Verifier:      relaytoken.NewVerifier(),
		Codec:         testCodec{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("client", "c", cli)
	for _, out := range []string{
		fmt.Sprintf("%s", cli),
		fmt.Sprintf("%+v", cli),
		fmt.Sprintf("%#v", cli),
		logBuf.String(),
	} {
		for _, secret := range []string{testRelayID, testControllerID, "controller.test"} {
			if strings.Contains(out, secret) {
				t.Fatalf("AB-21 client formatted output leaked %q: %q", secret, out)
			}
		}
	}

	// Missing required fields must fail closed.
	for name, cfg := range map[string]Config{
		"bad relay id":      {RelayID: "not-uuid", ControllerID: testControllerID, ControllerURL: "https://c.test", Signer: signer, Verifier: relaytoken.NewVerifier(), Codec: testCodec{}},
		"bad controller id": {RelayID: testRelayID, ControllerID: "", ControllerURL: "https://c.test", Signer: signer, Verifier: relaytoken.NewVerifier(), Codec: testCodec{}},
		"http url":          {RelayID: testRelayID, ControllerID: testControllerID, ControllerURL: "http://c.test", Signer: signer, Verifier: relaytoken.NewVerifier(), Codec: testCodec{}},
		"nil signer":        {RelayID: testRelayID, ControllerID: testControllerID, ControllerURL: "https://c.test", Signer: nil, Verifier: relaytoken.NewVerifier(), Codec: testCodec{}},
		"nil verifier":      {RelayID: testRelayID, ControllerID: testControllerID, ControllerURL: "https://c.test", Signer: signer, Verifier: nil, Codec: testCodec{}},
		"nil codec":         {RelayID: testRelayID, ControllerID: testControllerID, ControllerURL: "https://c.test", Signer: signer, Verifier: relaytoken.NewVerifier(), Codec: nil},
	} {
		if _, err := NewClient(cfg); err == nil {
			t.Fatalf("%s: expected error, got nil", name)
		}
	}
	_ = io.Discard
}

func TestClockSkewExceededOverflowSafe(t *testing.T) {
	if clockSkewExceeded(100, 130) {
		t.Fatal("30s difference flagged as skew")
	}
	if !clockSkewExceeded(100, 131) {
		t.Fatal("31s difference not flagged as skew")
	}
	if !clockSkewExceeded(131, 100) {
		t.Fatal("-31s difference not flagged as skew")
	}
	if !clockSkewExceeded(1<<62, -(1 << 62)) {
		t.Fatal("huge difference not flagged as skew")
	}
}
