package abuse

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-02: a valid machine signature must not bypass the stored membership scope;
// the positive case ensures that denial is not caused by a broken signer.
func TestAB02_P10607DoD_SignedMembershipScope(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		wrongNetwork, wrongNode bool
		want                    codes.Code
	}{
		{name: "intended membership", want: codes.OK},
		{name: "other network", wrongNetwork: true, want: codes.PermissionDenied},
		{name: "other node", wrongNode: true, want: codes.PermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, id, nodeID := setupEnrolledNodeHarness(t)
			netID := h.netA.NetworkID
			if tc.wrongNetwork {
				netID = h.netB.NetworkID
			}
			if tc.wrongNode {
				var err error
				nodeID, err = store.ParseID(abCtrlPeerUUID)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client := dialControlRawConn(t, h.addr, h.pki)
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ch, ver := rawHelloAndChallenge(t, stream, id, netID, nodeID)
			auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
				Identity: id, ControllerID: "controller.test", NetworkID: netID.String(), NodeID: nodeID.String(),
			})
			if err != nil {
				t.Fatal(err)
			}
			proof, err := auth.SignChallenge(ctx, ver, ch)
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.Send(proof); err != nil {
				t.Fatal(err)
			}
			response, err := stream.Recv()
			if status.Code(err) != tc.want {
				t.Fatalf("proof status = %v, want %v", status.Code(err), tc.want)
			}
			if tc.want == codes.OK && response.GetProofResult() == nil {
				t.Fatal("successful proof did not authenticate")
			}
			if tc.want != codes.OK && response != nil {
				t.Fatal("denied membership disclosed a response")
			}
		})
	}
}

// AB-10, ADR-050: a reachable, correctly certified origin makes any direct
// fallback observable; an error alone could also mean that fallback TLS failed.
func TestAB10_P10607DoD_ProxyRefusalNeverReachesDirectOrigin(t *testing.T) {
	pki := newSyntheticPKI(t, "127.0.0.1")
	var originCalls atomic.Uint64
	_, listener := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{pki.serverCert},
		ChallengeHandler: &sourceCapturingChallengeHandler{
			inner:   newMockChallengeHandler(abCtrlNodeUUID),
			onIssue: func(transport.IssueChallengeInput) { originCalls.Add(1) },
		},
		NetmapStreamer: &mockNetmapStreamer{},
	})
	// Validate reachability and the same hostname/CA used by the agent before
	// testing refusal, so a bad fixture cannot hide a direct-bypass regression.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pki.caPool, ServerName: "127.0.0.1",
	}}
	conn, err := dialer.DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal("direct origin fixture is unreachable or untrusted")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	var proxyCalls atomic.Uint64
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			proxyCalls.Add(1)
		}
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer proxyServer.Close()
	proxy, err := agentctl.ParseProxyConfig([]byte(`{"url":"`+proxyServer.URL+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + listener.Addr().String(), RootCAs: pki.caPool,
		Proxy: proxy, DialTimeout: time.Second,
		Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID),
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.DialAndRunOnce(ctx); err == nil {
		t.Fatal("proxy refusal succeeded")
	}
	if proxyCalls.Load() == 0 {
		t.Fatal("agent did not try the configured proxy")
	}
	if originCalls.Load() != 0 {
		t.Fatal("agent bypassed refused proxy and reached direct origin")
	}
}

// AB-02, ADR-040/054: removing nonce, boot epoch, controller or version bytes
// from signature verification must break this real-handler regression test.
func TestAB02_P10607DoD_AlteredTranscriptSignature(t *testing.T) {
	for _, field := range []string{"nonce", "boot epoch", "controller", "version"} {
		t.Run(field, func(t *testing.T) {
			h, id, nodeID := setupEnrolledNodeHarness(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client := dialControlRawConn(t, h.addr, h.pki)
			stream, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ch, ver := rawHelloAndChallenge(t, stream, id, h.netA.NetworkID, nodeID)
			pub := id.PublicKeys()
			params := controlproto.ChallengeTranscriptParams{
				MachinePubKey: pub.Machine, ControllerID: "controller.test",
				NetworkID: h.netA.NetworkID.String(), NodeID: nodeID.String(),
				Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				SelectedMajor: ver.Major, SelectedMinor: ver.Minor,
			}
			copy(params.Nonce[:], ch.GetNonce())
			copy(params.AttemptID[:], ch.GetAttemptId())
			copy(params.BootEpoch[:], ch.GetControllerBootEpoch())
			switch field {
			case "nonce":
				params.Nonce[0] ^= 1
			case "boot epoch":
				params.BootEpoch[0] ^= 1
			case "controller":
				params.ControllerID = "other-controller.test"
			case "version":
				params.SelectedMinor = 1
			}
			transcript, err := controlproto.BuildChallengeTranscriptRaw(params)
			if err != nil {
				t.Fatal(err)
			}
			if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Proof{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId: ch.GetAttemptId(), MachinePublicKey: pub.Machine[:],
					Signature: id.SignChallenge(transcript), Operation: params.Operation,
					NetworkId: params.NetworkID, NodeId: params.NodeID,
					SelectedMajor: ver.Major, SelectedMinor: ver.Minor,
				},
			}}); err != nil {
				t.Fatal(err)
			}
			if response, err := stream.Recv(); status.Code(err) != codes.Unauthenticated || response != nil {
				t.Fatalf("altered transcript status = %v; response present = %t", status.Code(err), response != nil)
			}
		})
	}
}

// AB-02, ADR-006/054: even the actual enrolled WireGuard private key cannot
// satisfy an Ed25519 machine challenge by treating its bytes as a signing seed.
func TestAB02_P10607DoD_NodePrivateKeyCannotAuthenticate(t *testing.T) {
	h := newP105Harness(t)
	_, credential := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	nodeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := dialControlRawConn(t, h.addr, h.pki)
	enrollment, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollment.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
	}}); err != nil {
		t.Fatal(err)
	}
	hello, err := enrollment.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ver := controlproto.ProtocolVersion{Major: hello.GetHello().GetSelectedMajor(), Minor: hello.GetHello().GetSelectedMinor()}
	auth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity: id, PreAuthKey: credential, ControllerID: "controller.test",
		NetworkID: h.netA.NetworkID.String(), ClientOpID: []byte("node-key-separation"),
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := auth.PrepareChallenge(ctx, ver)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollment.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: req}}); err != nil {
		t.Fatal(err)
	}
	challengeMessage, err := enrollment.Recv()
	if err != nil {
		t.Fatal(err)
	}
	message, err := auth.SignChallenge(ctx, ver, challengeMessage.GetChallenge())
	if err != nil {
		t.Fatal(err)
	}
	// The ENROLL transcript binds the machine, network and operation; the node
	// public key is a separate enrollment field (ADR-054/067).
	message.GetEnroll().NodePublicKey = nodeKey.PublicKey().Bytes()
	if err := enrollment.Send(message); err != nil {
		t.Fatal(err)
	}
	result, err := enrollment.Recv()
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.ParseID(result.GetEnrollResult().GetSelf().GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollment.CloseSend(); err != nil {
		t.Fatal(err)
	}
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, selected := rawHelloAndChallenge(t, stream, id, h.netA.NetworkID, nodeID)
	machineAuth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: id, ControllerID: "controller.test", NetworkID: h.netA.NetworkID.String(), NodeID: nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := machineAuth.SignChallenge(ctx, selected, ch)
	if err != nil {
		t.Fatal(err)
	}
	pub := id.PublicKeys()
	params := controlproto.ChallengeTranscriptParams{
		MachinePubKey: pub.Machine, ControllerID: "controller.test",
		NetworkID: h.netA.NetworkID.String(), NodeID: nodeID.String(),
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: selected.Major, SelectedMinor: selected.Minor,
	}
	copy(params.Nonce[:], ch.GetNonce())
	copy(params.AttemptID[:], ch.GetAttemptId())
	copy(params.BootEpoch[:], ch.GetControllerBootEpoch())
	transcript, err := controlproto.BuildChallengeTranscript(params)
	if err != nil {
		t.Fatal(err)
	}
	seed := nodeKey.Bytes()
	defer clear(seed)
	wrongSigningKey := ed25519.NewKeyFromSeed(seed)
	defer clear(wrongSigningKey)
	proof.GetProof().Signature = ed25519.Sign(wrongSigningKey, transcript)
	if err := stream.Send(proof); err != nil {
		t.Fatal(err)
	}
	if response, err := stream.Recv(); status.Code(err) != codes.Unauthenticated || response != nil {
		t.Fatalf("node-key proof status = %v; response present = %t", status.Code(err), response != nil)
	}
}

// AB-02: the ledger's monotonic TTL is separate from wall-clock key expiry and
// the real stream handshake timer (ADR-040/046). No wall-clock sleep is needed.
func TestAB02_P10607DoD_ProofAtAttemptExpiry(t *testing.T) {
	h, id, nodeID := setupEnrolledNodeHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := dialControlRawConn(t, h.addr, h.pki)
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, ver := rawHelloAndChallenge(t, stream, id, h.netA.NetworkID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: id, ControllerID: "controller.test", NetworkID: h.netA.NetworkID.String(), NodeID: nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := auth.SignChallenge(ctx, ver, ch)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(challenge.DefaultAttemptTTL)
	if err := stream.Send(proof); err != nil {
		t.Fatal(err)
	}
	if response, err := stream.Recv(); status.Code(err) != codes.Unauthenticated || response != nil {
		t.Fatalf("expired attempt status = %v; response present = %t", status.Code(err), response != nil)
	}
}
