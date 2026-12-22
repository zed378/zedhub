package abuse

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

const (
	abCtrlNetUUID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	abCtrlNodeUUID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	abCtrlPeerUUID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

type abPKI struct {
	caPool      *x509.CertPool
	serverCert  tls.Certificate
	clientCert  tls.Certificate
	wrongHost   tls.Certificate
	expiredCert tls.Certificate
	untrusted   tls.Certificate
	untrustedCA *x509.CertPool
}

func newSyntheticPKI(t *testing.T, host string) abPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zedhub-ab-test-ca"},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, dns []string, ips []net.IP, nb, na time.Time, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    nb,
			NotAfter:     na,
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dns,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &k.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	}

	// Independent untrusted / inspection CA.
	badCAKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	badCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "inspection-ca"},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	badCADER, _ := x509.CreateCertificate(rand.Reader, badCATmpl, badCATmpl, &badCAKey.PublicKey, badCAKey)
	badCACert, _ := x509.ParseCertificate(badCADER)
	badPool := x509.NewCertPool()
	badPool.AddCert(badCACert)

	loopback := []net.IP{net.ParseIP("127.0.0.1")}
	return abPKI{
		caPool:      caPool,
		serverCert:  makeLeaf(2, host, x509.ExtKeyUsageServerAuth, []string{host}, loopback, now.Add(-time.Hour), now.Add(24*time.Hour), caCert, caKey),
		clientCert:  makeLeaf(3, "cloudflared-client", x509.ExtKeyUsageClientAuth, []string{"cloudflared.internal"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour), caCert, caKey),
		wrongHost:   makeLeaf(4, "wrong.example", x509.ExtKeyUsageServerAuth, []string{"wrong.example"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour), caCert, caKey),
		expiredCert: makeLeaf(5, host, x509.ExtKeyUsageServerAuth, []string{host}, loopback, now.Add(-48*time.Hour), now.Add(-time.Hour), caCert, caKey),
		untrusted:   makeLeaf(6, host, x509.ExtKeyUsageServerAuth, []string{host}, loopback, now.Add(-time.Hour), now.Add(24*time.Hour), badCACert, badCAKey),
		untrustedCA: badPool,
	}
}

type abChallengeRecord struct {
	streamID uint64
	nonce    [controlproto.NonceSize]byte
	consumed atomic.Bool
}

type mockChallengeHandler struct {
	mu          sync.Mutex
	bootEpoch   [controlproto.BootEpochSize]byte
	attempts    map[[controlproto.AttemptIDSize]byte]*abChallengeRecord
	issueCalls  atomic.Int64
	verifyCalls atomic.Int64
	verifyDelay time.Duration
	nodeID      string
}

func newMockChallengeHandler(nodeID string) *mockChallengeHandler {
	var epoch [controlproto.BootEpochSize]byte
	_, _ = rand.Read(epoch[:])
	return &mockChallengeHandler{
		bootEpoch: epoch,
		attempts:  make(map[[controlproto.AttemptIDSize]byte]*abChallengeRecord),
		nodeID:    nodeID,
	}
}

func (m *mockChallengeHandler) IssueChallenge(_ context.Context, in transport.IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	m.issueCalls.Add(1)
	var nonce [controlproto.NonceSize]byte
	var attemptID [controlproto.AttemptIDSize]byte
	_, _ = rand.Read(nonce[:])
	_, _ = rand.Read(attemptID[:])
	m.mu.Lock()
	m.attempts[attemptID] = &abChallengeRecord{streamID: in.StreamID, nonce: nonce}
	m.mu.Unlock()
	return &controlv1.MachineChallenge{
		Nonce:               nonce[:],
		AttemptId:           attemptID[:],
		ControllerBootEpoch: m.bootEpoch[:],
		ControllerId:        "controller.test",
		SelectedMajor:       in.SelectedVersion.Major,
		SelectedMinor:       in.SelectedVersion.Minor,
	}, nil
}

func (m *mockChallengeHandler) VerifyAndConsumeProof(_ context.Context, in transport.VerifyProofInput, admit transport.ProofAdmissionGate) (*transport.AuthenticatedSession, error) {
	var attemptID [controlproto.AttemptIDSize]byte
	copy(attemptID[:], in.Proof.GetAttemptId())

	m.mu.Lock()
	rec, ok := m.attempts[attemptID]
	m.mu.Unlock()
	if !ok || rec.streamID != in.StreamID {
		return nil, status.Error(codes.Unauthenticated, "unknown or foreign attempt")
	}
	// ADR-040: atomically consume on first well-formed submission BEFORE verification.
	if !rec.consumed.CompareAndSwap(false, true) {
		return nil, status.Error(codes.Unauthenticated, "attempt already consumed")
	}

	var key [controlproto.Ed25519PublicKeySize]byte
	copy(key[:], in.Proof.GetMachinePublicKey())
	if admit != nil {
		rel, err := admit(key)
		if err != nil {
			return nil, err
		}
		defer rel()
	}

	m.verifyCalls.Add(1)
	if m.verifyDelay > 0 {
		time.Sleep(m.verifyDelay)
	}
	if !ed25519.Verify(key[:], rec.nonce[:], in.Proof.GetSignature()) {
		return nil, status.Error(codes.Unauthenticated, "invalid signature")
	}
	nodeID := in.Proof.GetNodeId()
	if nodeID == "" {
		nodeID = m.nodeID
	}
	return &transport.AuthenticatedSession{
		StreamID:        in.StreamID,
		AttemptID:       attemptID,
		MachinePubKey:   key,
		NetworkID:       in.Proof.GetNetworkId(),
		NodeID:          nodeID,
		SelectedVersion: in.SelectedVersion,
	}, nil
}

func (m *mockChallengeHandler) VerifyAndEnroll(context.Context, transport.VerifyEnrollInput, transport.ProofAdmissionGate) (*transport.EnrollAuthResult, error) {
	return nil, status.Error(codes.Unimplemented, "enroll not wired in mock")
}

type mockNetmapStreamer struct {
	onSubscribe func(ctx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error
}

func (m *mockNetmapStreamer) StreamNetmap(ctx context.Context, session *transport.AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *transport.SubscriberSender) error {
	if m.onSubscribe != nil {
		return m.onSubscribe(ctx, session, sender)
	}
	env := makeSessionSnapshot(session, 1)
	if err := sender.Send(env); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// makeSessionSnapshot returns a valid snapshot in the version the session selected.
func makeSessionSnapshot(session *transport.AuthenticatedSession, seq uint64) *controlv1.NetmapEnvelope {
	env := makeValidSnapshot(session.NetworkID, session.NodeID, seq)
	env.ProtocolMinor = session.SelectedVersion.Minor
	return env
}

func makeValidSnapshot(netID, nodeID string, seq uint64) *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor:   1,
		ProtocolMinor:   0,
		NetworkId:       netID,
		RecipientNodeId: nodeID,
		HistoryEpoch:    1,
		Seq:             seq,
		BaseSeq:         0,
		PolicyRevision:  1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: &controlv1.NetmapSnapshot{
				Self: &controlv1.SelfNode{
					NodeId:         nodeID,
					NetworkId:      netID,
					LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
					NodePublicKey:  make([]byte, 32),
					Addresses:      []string{"100.64.0.1/32"},
				},
			},
		},
	}
}

type mockAgentAuth struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	net  string
	node string
}

func newMockAgentAuth(t *testing.T, netID, nodeID string) *mockAgentAuth {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &mockAgentAuth{pub: pub, priv: priv, net: netID, node: nodeID}
}

func (a *mockAgentAuth) PrepareChallenge(context.Context, controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return &controlv1.IssueMachineChallengeRequest{
		MachinePublicKey: append([]byte(nil), a.pub...),
		Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		NetworkId:        a.net,
		NodeId:           a.node,
	}, nil
}

func (a *mockAgentAuth) SignChallenge(_ context.Context, ver controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	sig := ed25519.Sign(a.priv, ch.GetNonce())
	return &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        append([]byte(nil), ch.GetAttemptId()...),
				MachinePublicKey: append([]byte(nil), a.pub...),
				Signature:        sig,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        a.net,
				NodeId:           a.node,
				SelectedMajor:    ver.Major,
				SelectedMinor:    ver.Minor,
			},
		},
	}, nil
}

func (a *mockAgentAuth) OnAuthenticated(context.Context, *controlv1.ControllerMessage) error {
	return nil
}

type mockAgentNetmap struct {
	ch chan *controlv1.NetmapEnvelope
}

func (n *mockAgentNetmap) BuildSubscribeRequest(_ context.Context, v controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: v.Major, ProtocolMinor: v.Minor}, nil
}

func (n *mockAgentNetmap) HandleNetmap(_ context.Context, env *controlv1.NetmapEnvelope) error {
	if n.ch != nil {
		select {
		case n.ch <- env:
		default:
		}
	}
	return nil
}

func dialABControlClient(t *testing.T, addr string, caPool *x509.CertPool, serverName string, extra ...grpc.DialOption) (*grpc.ClientConn, controlv1.ControlServiceClient) {
	t.Helper()
	opts := append([]grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    caPool,
			ServerName: serverName,
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(controlproto.BoundedCodec{}),
			grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
			grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
		),
	}, extra...)
	cc, err := grpc.NewClient("passthrough:///"+addr, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc, controlv1.NewControlServiceClient(cc)
}

func startABServer(t *testing.T, cfg transport.ServerConfig) (*transport.Server, net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := transport.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		<-done
	})
	return srv, ln
}

func authenticateRawStream(t *testing.T, stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage], auth *mockAgentAuth) {
	t.Helper()
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	req, err := auth.PrepareChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req},
	}); err != nil {
		t.Fatal(err)
	}
	chMsg, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	proofMsg, err := auth.SignChallenge(context.Background(), controlproto.ProtocolVersion{Major: 1, Minor: 0}, chMsg.GetChallenge())
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(proofMsg); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
}

type testFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestFakeClock() *testFakeClock {
	return &testFakeClock{now: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
}

func (c *testFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func mustRawGRPCConnectClient(t *testing.T, addr string, caPool *x509.CertPool, serverName string) *grpc.ClientConn {
	t.Helper()
	// Raw client without BoundedCodec so tests can inject oversized/malformed messages onto the wire.
	cc, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    caPool,
			ServerName: serverName,
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(4<<20),
			grpc.MaxCallSendMsgSize(4<<20),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

var _ agentctl.Authenticator = (*mockAgentAuth)(nil)
var _ agentctl.NetmapHandler = (*mockAgentNetmap)(nil)
var _ = errors.New
