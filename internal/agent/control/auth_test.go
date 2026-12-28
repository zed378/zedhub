package control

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
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type testFailClosedNetmap struct{}

func (testFailClosedNetmap) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: v.Major, ProtocolMinor: v.Minor}, nil
}

func (testFailClosedNetmap) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error {
	return errors.New("unexpected netmap")
}

func testSelfSignedServerCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, pool
}

func TestAuthenticators_RedactionAndControllerIDCheck(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	wire := pak.WireValue()

	netUUID := "11111111-1111-4111-8111-111111111111"
	nodeUUID := "22222222-2222-4222-8222-222222222222"

	enrollAuth, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   pak,
		ControllerID: "ctrl.test",
		NetworkID:    netUUID,
	})
	if err != nil {
		t.Fatalf("NewEnrollAuthenticator: %v", err)
	}
	machAuth, err := NewMachineAuthenticator(MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "ctrl.test",
		NetworkID:    netUUID,
		NodeID:       nodeUUID,
	})
	if err != nil {
		t.Fatalf("NewMachineAuthenticator: %v", err)
	}

	// AB-21: unexported container struct holding authenticators never exposes wire secret.
	type unexportedHolder struct {
		e *EnrollAuthenticator
		m *MachineAuthenticator
	}
	h := unexportedHolder{e: enrollAuth, m: machAuth}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("auth", "enroll", enrollAuth, "machine", machAuth)

	for _, out := range []string{
		fmt.Sprint(enrollAuth),
		fmt.Sprintf("%+v", enrollAuth),
		fmt.Sprintf("%#v", enrollAuth),
		fmt.Sprintf("%+v", h),
		logBuf.String(),
	} {
		if strings.Contains(out, wire) || strings.Contains(out, "zhpa_") {
			t.Fatalf("pre-auth secret leaked in formatted output: %s", out)
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(out)); err != nil {
			t.Fatalf("secret scanner flagged authenticator output: %v", err)
		}
	}

	// Byte-for-byte controller_id mismatch MUST be rejected before signing.
	badChallenge := &controlv1.MachineChallenge{
		Nonce:               make([]byte, 32),
		AttemptId:           make([]byte, 16),
		ControllerBootEpoch: make([]byte, 16),
		ControllerId:        "evil.ctrl.test",
		SelectedMajor:       1,
		SelectedMinor:       0,
	}
	if _, err := enrollAuth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, badChallenge); err == nil {
		t.Fatal("EnrollAuthenticator signed challenge with mismatched controller_id")
	}
	if _, err := machAuth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, badChallenge); err == nil {
		t.Fatal("MachineAuthenticator signed challenge with mismatched controller_id")
	}

	// Valid controller_id produces a valid RFC 8032 Ed25519 signature over the ENROLL transcript.
	goodChallenge := &controlv1.MachineChallenge{
		Nonce:               bytes.Repeat([]byte{0x11}, 32),
		AttemptId:           bytes.Repeat([]byte{0x22}, 16),
		ControllerBootEpoch: bytes.Repeat([]byte{0x33}, 16),
		ControllerId:        "ctrl.test",
		SelectedMajor:       1,
		SelectedMinor:       0,
	}
	msg, err := enrollAuth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, goodChallenge)
	if err != nil {
		t.Fatalf("SignChallenge failed: %v", err)
	}
	enr := msg.GetEnroll()
	if enr == nil || enr.GetProof().GetNodeId() != "" {
		t.Fatalf("expected ENROLL message with empty node_id, got %+v", enr)
	}
	var nonce [32]byte
	var attempt [16]byte
	var epoch [16]byte
	pub := id.PublicKeys()
	copy(nonce[:], goodChallenge.Nonce)
	copy(attempt[:], goodChallenge.AttemptId)
	copy(epoch[:], goodChallenge.ControllerBootEpoch)
	tr, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce,
		AttemptID:     attempt,
		MachinePubKey: pub.Machine,
		BootEpoch:     epoch,
		ControllerID:  "ctrl.test",
		NetworkID:     netUUID,
		NodeID:        "",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		SelectedMajor: 1,
		SelectedMinor: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub.Machine[:], tr, enr.GetProof().GetSignature()) {
		t.Fatal("EnrollAuthenticator signature failed Ed25519 verification against ADR-054 transcript")
	}
}

func TestEndToEnd_AgentClientEnrollAndAuthenticateOverTLS13(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	nowUnix := time.Now().UTC().Unix()
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "e2e-net",
		IPv4Prefix:       "100.64.90.0/24",
		IPv6ULAPrefix:    "fd12:3456:0090::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          nowUnix,
		Audit: store.AuditInput{
			Actor: "host command: admin network create", Action: store.AuditActionNetworkCreate,
			TargetType: "network", TargetID: &netID, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix,
		},
	}); err != nil {
		t.Fatal(err)
	}

	var pepBytes [pepper.Size]byte
	_, _ = rand.Read(pepBytes[:])
	pep := pepper.FromBytes(pepBytes)
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepBytes, []byte(pak.WireValue()))
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := store.NewID()
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID: cid, NetworkID: netID, VerifierVersion: 1,
		Salt: salt, LookupTag: tag, Verifier: verifier, Reusable: false,
		CreatedAt: nowUnix, ExpiresAt: nowUnix + 3600,
		CreatedBy: "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor: "host command: admin preauth-key create", Action: "preauth_key.create",
			TargetType: "preauth_credential", TargetID: &cid, Outcome: "success", MetadataJSON: "{}", OccurredAt: nowUnix,
		},
	}); err != nil {
		t.Fatal(err)
	}

	chalHandler, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         s,
		Pepper:       pep,
	})
	if err != nil {
		t.Fatal(err)
	}

	serverCert, caPool := testSelfSignedServerCert(t, "controller.test")
	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:      []tls.Certificate{serverCert},
		SourceAttribution: transport.SourceAttributionDirectTCP,
		ChallengeHandler:  chalHandler,
		NetmapStreamer:    nil, // Fail-closed P1-08 seam
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		wg.Wait()
	})

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctrlURL := "https://controller.test:" + port
	// Map controller.test -> 127.0.0.1 via explicit HTTP CONNECT? No, NewClient uses DNS,
	// so use 127.0.0.1 with matching IP SAN in cert!
	_ = ctrlURL
	ipCert, ipPool := testSelfSignedServerCert(t, "127.0.0.1")
	srvIP, err := transport.NewServer(transport.ServerConfig{
		Certificates:      []tls.Certificate{ipCert},
		SourceAttribution: transport.SourceAttributionDirectTCP,
		ChallengeHandler:  chalHandler,
		NetmapStreamer:    nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	lnIP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srvIP.Serve(ctx, lnIP)
	}()
	t.Cleanup(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srvIP.Shutdown(shutCtx)
	})
	_ = caPool

	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	var self *controlv1.SelfNode
	t.Run("TestAB01_AB02_EnrollmentOnlyRetry", func(t *testing.T) {
		// ADR-032: a separate call must preserve the exact redemption tuple,
		// yet obtain a fresh challenge; no netmap streamer is configured.
		// Four total exchanges, including final AUTHENTICATE below, stay
		// within the real controller's ADR-040 per-machine admission bound.
		cfg := EnrollmentConfig{
			ControllerURL: "https://" + lnIP.Addr().String(),
			RootCAs:       ipPool, Identity: id, PreAuthKey: pak,
			ControllerID: "controller.test", NetworkID: netID.String(),
			ClientOpID: []byte("enrollment-only-operation"),
		}
		initial, enrollErr := Enroll(ctx, cfg)
		if enrollErr != nil {
			t.Fatalf("fresh enrollment-only call failed: %v", enrollErr)
		}
		if initial.GetNodeId() == "" || len(initial.GetAddresses()) != 2 {
			t.Fatal("missing complete enrollment result")
		}
		addresses := append([]string(nil), initial.GetAddresses()...)
		initial.Addresses[0] = "mutated"
		self, enrollErr = Enroll(ctx, cfg)
		if enrollErr != nil {
			t.Fatalf("enrollment-only retry failed: %v", enrollErr)
		}
		if self.GetNodeId() != initial.GetNodeId() || !bytes.Equal(self.GetNodePublicKey(), initial.GetNodePublicKey()) ||
			strings.Join(self.GetAddresses(), ",") != strings.Join(addresses, ",") ||
			self.GetNodeKeyExpiresUnixS() != initial.GetNodeKeyExpiresUnixS() {
			t.Fatal("retry changed the committed result or shared returned data")
		}
		cfg.ClientOpID = []byte("different-operation")
		if result, err := Enroll(ctx, cfg); err == nil || result != nil {
			t.Fatal("consumed key accepted with a different client operation")
		}
	})

	// Now authenticate as the enrolled node using MachineAuthenticator.
	machAuth, err := NewMachineAuthenticator(MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		NodeID:       self.GetNodeId(),
	})
	if err != nil {
		t.Fatal(err)
	}
	clientAuth, err := NewClient(ClientConfig{
		ControllerURL: "https://" + lnIP.Addr().String(),
		RootCAs:       ipPool,
		Authenticator: machAuth,
		NetmapHandler: testFailClosedNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	authErr := clientAuth.DialAndRunOnce(ctx)
	if status.Code(authErr) != codes.FailedPrecondition {
		t.Fatalf("DialAndRunOnce auth err = %v, want FailedPrecondition (P1-08 seam)", authErr)
	}
}
