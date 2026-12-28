package serve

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
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type readySignalWriter struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

func newReadySignalWriter() *readySignalWriter {
	return &readySignalWriter{ready: make(chan struct{})}
}

func (w *readySignalWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	s := w.buf.String()
	w.mu.Unlock()
	if strings.Contains(s, "listening on configured address") {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

func testServePKI(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zedhub-serve-compat"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: cert}, pool
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release reserved port: %v", err)
	}
	return addr
}

func startServedController(
	t *testing.T,
	ctx context.Context,
	repo store.Repository,
	pep pepper.Secret,
	cert tls.Certificate,
	now func() time.Time,
) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	addr := freeLoopbackAddr(t)
	runCtx, cancel := context.WithCancel(ctx)
	ready := newReadySignalWriter()
	var stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- Run(runCtx, Config{
			ControllerID: "controller.compat.test",
			Repo:         repo,
			Pepper:       pep,
			Certificates: []tls.Certificate{cert},
			ListenAddr:   addr,
			Now:          now,
			MonoNow:      now,
			Stdout:       ready,
			Stderr:       &stderr,
		})
	}()
	select {
	case <-ready.ready:
	case err := <-done:
		cancel()
		t.Fatalf("serve.Run exited before listening: %v (stderr=%q)", err, stderr.String())
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatalf("serve.Run did not start listening in time (stderr=%q)", stderr.String())
	}
	return addr, cancel, done
}

func dialServeGRPC(t *testing.T, addr string, pool *x509.CertPool, bypassClientValidation bool) controlv1.ControlServiceClient {
	t.Helper()
	callOpts := []grpc.CallOption{
		grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
		grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
	}
	if !bypassClientValidation {
		callOpts = append(callOpts, grpc.ForceCodecV2(controlproto.BoundedCodec{}))
	}
	cc, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: "127.0.0.1",
			NextProtos: []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(callOpts...),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return controlv1.NewControlServiceClient(cc)
}

func newServeEnrollment(t *testing.T, ctx context.Context, nowUnix int64) (store.Repository, store.ID, pepper.Secret, preauthkey.Key) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "compat-net",
		IPv4Prefix:       "100.64.20.0/24",
		IPv6ULAPrefix:    "fd12:3456:0020::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          nowUnix,
		Audit: store.AuditInput{
			Actor:        "host command: admin network create",
			Action:       store.AuditActionNetworkCreate,
			TargetType:   "network",
			TargetID:     &netID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	var pepBytes [pepper.Size]byte
	copy(pepBytes[:], "0123456789abcdef0123456789abcdef")
	pep := pepper.FromBytes(pepBytes)

	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pakWire := pak.WireValue()
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepBytes, []byte(pakWire))
	if err != nil {
		t.Fatal(err)
	}
	credID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        true,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: admin preauth-key create",
		Audit: store.AuditInput{
			Actor:        "host command: admin preauth-key create",
			Action:       "preauth_key.create",
			TargetType:   "preauth_credential",
			TargetID:     &credID,
			Outcome:      "success",
			MetadataJSON: "{}",
			OccurredAt:   nowUnix,
		},
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}
	return repo, netID, pep, pak
}

func TestCompat_ServeVersionNegotiationAndAdditiveKeepalive(t *testing.T) {
	ctx, testCancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer testCancel()

	fixedNow := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	repo, netID, pep, pak := newServeEnrollment(t, ctx, fixedNow.Unix())
	pakWire := pak.WireValue()

	cert, pool := testServePKI(t)
	addr, stopServe, serveDone := startServedController(t, ctx, repo, pep, cert, nowFn)
	rawClient := dialServeGRPC(t, addr, pool, true)
	client := dialServeGRPC(t, addr, pool, false)

	// ADR-083: incompatible version offers must fail closed before challenge issuance.
	for _, offer := range []*controlv1.VersionHelloRequest{
		{MinimumMajor: 2, MaximumMajor: 2, MinimumMinor: 0, MaximumMinor: 0},
		{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 6, MaximumMinor: 7},
		{MinimumMajor: 0, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		{MinimumMajor: 2, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
	} {
		stream, err := rawClient.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{Hello: offer},
		}); err != nil {
			t.Fatalf("Send hello: %v", err)
		}
		if msg, err := stream.Recv(); err == nil || msg != nil {
			t.Fatalf("offer %+v unexpectedly succeeded with %+v", offer, msg)
		} else if code := status.Code(err); code != codes.FailedPrecondition && code != codes.InvalidArgument && code != codes.Internal {
			t.Fatalf("offer %+v err = %v (code=%v), want FailedPrecondition, InvalidArgument, or Internal", offer, err, code)
		}
	}

	// An agent that knows 1.0 only selects 1.0 (ADR-167) and accepts both pre-ADR-139 (false)
	// and ADR-139 (true) SubscribeNetmapRequest.accepts_keepalive values.
	enrollAndSubscribe := func(c controlv1.ControlServiceClient, pub ed25519.PublicKey, priv ed25519.PrivateKey, opID []byte, acceptsKeepalive bool) (string, *controlv1.NetmapEnvelope) {
		t.Helper()
		stream, err := c.Connect(ctx)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{
					MinimumMajor: 1, MaximumMajor: 2,
					MinimumMinor: 0, MaximumMinor: 0,
				},
			},
		}); err != nil {
			t.Fatalf("Send hello: %v", err)
		}
		helloResp, err := stream.Recv()
		if err != nil {
			t.Fatalf("Recv hello: %v", err)
		}
		if helloResp.GetHello().GetSelectedMajor() != 1 || helloResp.GetHello().GetSelectedMinor() != 0 {
			t.Fatalf("selected version = %d.%d, want 1.0", helloResp.GetHello().GetSelectedMajor(), helloResp.GetHello().GetSelectedMinor())
		}
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: pub,
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        netID.String(),
				},
			},
		}); err != nil {
			t.Fatalf("Send challenge_request: %v", err)
		}
		chalMsg, err := stream.Recv()
		if err != nil {
			t.Fatalf("Recv challenge: %v", err)
		}
		ch := chalMsg.GetChallenge()
		var nonce [controlproto.NonceSize]byte
		var attemptID [controlproto.AttemptIDSize]byte
		var machPub [controlproto.Ed25519PublicKeySize]byte
		var bootEpoch [controlproto.BootEpochSize]byte
		copy(nonce[:], ch.GetNonce())
		copy(attemptID[:], ch.GetAttemptId())
		copy(machPub[:], pub)
		copy(bootEpoch[:], ch.GetControllerBootEpoch())
		transcript, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
			Nonce:         nonce,
			AttemptID:     attemptID,
			MachinePubKey: machPub,
			BootEpoch:     bootEpoch,
			ControllerID:  ch.GetControllerId(),
			NetworkID:     netID.String(),
			Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			SelectedMajor: ch.GetSelectedMajor(),
			SelectedMinor: ch.GetSelectedMinor(),
		})
		if err != nil {
			t.Fatalf("BuildChallengeTranscript: %v", err)
		}
		sig := ed25519.Sign(priv, transcript)
		var wgKey [controlproto.WireGuardPublicKeySize]byte
		copy(wgKey[:], pub)
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Enroll{
				Enroll: &controlv1.EnrollRequest{
					Proof: &controlv1.ProveMachineChallengeRequest{
						AttemptId:        ch.GetAttemptId(),
						MachinePublicKey: pub,
						Signature:        sig,
						Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
						NetworkId:        netID.String(),
						SelectedMajor:    1,
						SelectedMinor:    0,
					},
					PreauthKey:    []byte(pakWire),
					NodePublicKey: wgKey[:],
					ClientOpId:    opID,
				},
			},
		}); err != nil {
			t.Fatalf("Send enroll: %v", err)
		}
		enrollResp, err := stream.Recv()
		if err != nil {
			t.Fatalf("Recv enroll_result: %v", err)
		}
		nodeID := enrollResp.GetEnrollResult().GetSelf().GetNodeId()
		if nodeID == "" {
			t.Fatal("missing node_id in enroll_result")
		}
		if err := stream.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_NetmapRequest{
				NetmapRequest: &controlv1.SubscribeNetmapRequest{
					ProtocolMajor:    1,
					ProtocolMinor:    0,
					AcceptsKeepalive: acceptsKeepalive,
				},
			},
		}); err != nil {
			t.Fatalf("Send netmap_request: %v", err)
		}
		netmapMsg, err := stream.Recv()
		if err != nil {
			t.Fatalf("Recv netmap: %v", err)
		}
		env := netmapMsg.GetNetmap()
		if env == nil || env.GetSnapshot() == nil {
			t.Fatalf("expected snapshot envelope, got %+v", netmapMsg)
		}
		if env.GetProtocolMajor() != 1 || env.GetProtocolMinor() != 0 {
			t.Fatalf("envelope version = %d.%d, want 1.0", env.GetProtocolMajor(), env.GetProtocolMinor())
		}
		_ = stream.CloseSend()
		return nodeID, env
	}

	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeA, envA := enrollAndSubscribe(client, pubA, privA, []byte("compat-op-a"), false)
	_, envB := enrollAndSubscribe(client, pubB, privB, []byte("compat-op-b"), true)

	wantEpoch1 := uint64(1)<<32 | 1
	wantEpoch2 := uint64(1)<<32 | 2
	if envA.GetHistoryEpoch() != wantEpoch1 || envA.GetSeq() != 1 {
		t.Fatalf("first subscriber epoch/seq = (%d, %d), want (%d, 1)", envA.GetHistoryEpoch(), envA.GetSeq(), wantEpoch1)
	}
	if envB.GetHistoryEpoch() != wantEpoch2 || envB.GetSeq() != 1 {
		t.Fatalf("second subscriber epoch/seq = (%d, %d), want (%d, 1)", envB.GetHistoryEpoch(), envB.GetSeq(), wantEpoch2)
	}

	stopServe()
	if err := <-serveDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("first serve shutdown = %v", err)
	}

	// ADR-114: restarting serve.Run against the same DB must advance the durable
	// high-32-bit epoch base and reset per-stream seq to 1 without losing revision.
	addr2, stopServe2, serveDone2 := startServedController(t, ctx, repo, pep, cert, nowFn)
	client2 := dialServeGRPC(t, addr2, pool, false)
	stream2, err := client2.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect after restart: %v", err)
	}
	if err := stream2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: 0, MaximumMinor: 0},
		},
	}); err != nil {
		t.Fatalf("Send hello after restart: %v", err)
	}
	if _, err := stream2.Recv(); err != nil {
		t.Fatalf("Recv hello after restart: %v", err)
	}
	if err := stream2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: pubA,
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        netID.String(),
				NodeId:           nodeA,
			},
		},
	}); err != nil {
		t.Fatalf("Send challenge_request after restart: %v", err)
	}
	chalMsg2, err := stream2.Recv()
	if err != nil {
		t.Fatalf("Recv challenge after restart: %v", err)
	}
	ch2 := chalMsg2.GetChallenge()
	var nonce2 [controlproto.NonceSize]byte
	var attempt2 [controlproto.AttemptIDSize]byte
	var machPubA [controlproto.Ed25519PublicKeySize]byte
	var bootEpoch2 [controlproto.BootEpochSize]byte
	copy(nonce2[:], ch2.GetNonce())
	copy(attempt2[:], ch2.GetAttemptId())
	copy(machPubA[:], pubA)
	copy(bootEpoch2[:], ch2.GetControllerBootEpoch())
	transcript2, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce:         nonce2,
		AttemptID:     attempt2,
		MachinePubKey: machPubA,
		BootEpoch:     bootEpoch2,
		ControllerID:  ch2.GetControllerId(),
		NetworkID:     netID.String(),
		NodeID:        nodeA,
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: ch2.GetSelectedMajor(),
		SelectedMinor: ch2.GetSelectedMinor(),
	})
	if err != nil {
		t.Fatalf("BuildChallengeTranscript after restart: %v", err)
	}
	if err := stream2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch2.GetAttemptId(),
				MachinePublicKey: pubA,
				Signature:        ed25519.Sign(privA, transcript2),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        netID.String(),
				NodeId:           nodeA,
				SelectedMajor:    1,
				SelectedMinor:    0,
			},
		},
	}); err != nil {
		t.Fatalf("Send proof after restart: %v", err)
	}
	if _, err := stream2.Recv(); err != nil {
		t.Fatalf("Recv proof_result after restart: %v", err)
	}
	if err := stream2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{
			NetmapRequest: &controlv1.SubscribeNetmapRequest{
				ProtocolMajor:    1,
				ProtocolMinor:    0,
				LastHistoryEpoch: envA.GetHistoryEpoch(),
				LastSeq:          envA.GetSeq(),
				AcceptsKeepalive: true,
			},
		},
	}); err != nil {
		t.Fatalf("Send netmap_request after restart: %v", err)
	}
	netmapMsg2, err := stream2.Recv()
	if err != nil {
		t.Fatalf("Recv netmap after restart: %v", err)
	}
	envAfterRestart := netmapMsg2.GetNetmap()
	wantRestartEpoch := uint64(2)<<32 | 1
	if envAfterRestart == nil || envAfterRestart.GetSnapshot() == nil ||
		envAfterRestart.GetHistoryEpoch() != wantRestartEpoch ||
		envAfterRestart.GetSeq() != 1 ||
		envAfterRestart.GetPolicyRevision() < envB.GetPolicyRevision() {
		t.Fatalf("post-restart netmap mismatch: %+v (want epoch %d, seq 1, rev >= %d)",
			envAfterRestart, wantRestartEpoch, envB.GetPolicyRevision())
	}
	_ = stream2.CloseSend()

	stopServe2()
	if err := <-serveDone2; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("second serve shutdown = %v", err)
	}
}
