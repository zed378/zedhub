package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A fresh handler separates enrollment's retained attempt from reconnects so
// AB-05 exercises the four-attempt ADR-040 boundary independently.
func reconnectLimitFixture(t *testing.T) (*p105Harness, *keys.Identity, store.ID, *challenge.Handler, controlv1.ControlServiceClient) {
	t.Helper()
	h, identity, nodeID := setupEnrolledNodeHarness(t)
	handler, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test", Repo: h.repo, Pepper: h.pep,
		MonoNow: h.clock.Now, WallNow: h.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, listener := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{h.pki.serverCert},
		ChallengeHandler: handler, Admission: transport.NewAdmissionController(h.clock.Now),
		NetmapStreamer: &mockNetmapStreamer{},
	})
	return h, identity, nodeID, handler, dialControlRawConn(t, listener.Addr().String(), h.pki)
}

func reconnectLimitProof(t *testing.T, h *p105Harness, identity *keys.Identity, nodeID store.ID, client controlv1.ControlServiceClient, badSignature bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	issued, version := rawHelloAndChallenge(t, stream, identity, h.netA.NetworkID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: identity, ControllerID: "controller.test",
		NetworkID: h.netA.NetworkID.String(), NodeID: nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := auth.SignChallenge(ctx, version, issued)
	if err != nil {
		t.Fatal(err)
	}
	if badSignature {
		proof.GetProof().Signature[0] ^= 0xff
	}
	if err := stream.Send(proof); err != nil {
		t.Fatal(err)
	}
	response, err := stream.Recv()
	if badSignature {
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("invalid proof: code = %v, want Unauthenticated", status.Code(err))
		}
		return
	}
	if err != nil || response.GetProofResult() == nil {
		t.Fatalf("fresh reconnect proof: code = %v, proof result = %t", status.Code(err), response.GetProofResult() != nil)
	}
	// AB-05: observe server teardown before a new stream competes for the
	// one-per-node slot; closing only the client context does not join it.
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("closed request stream retained authority")
	}
}

func TestAB02_ReconnectLimit_OneFailedProofAllowsFreshAuthentication(t *testing.T) {
	h, identity, nodeID, handler, client := reconnectLimitFixture(t)
	reconnectLimitProof(t, h, identity, nodeID, client, true)
	reconnectLimitProof(t, h, identity, nodeID, client, false)
	metrics := handler.Ledger().Metrics()
	if metrics.ConsumedRetainedEntries != 2 || metrics.PendingEntries != 0 || metrics.RejectedPerMachine != 0 {
		t.Fatalf("failed proof then fresh authentication: ledger = %+v", metrics)
	}
	if handler.Metrics().AuthSucceeded != 1 || handler.Metrics().RejectedSignature != 1 {
		t.Fatalf("failed proof then fresh authentication: outcomes = %+v", handler.Metrics())
	}
}

func TestAB05_ReconnectLimit_ConsumedAttemptsRecoverAtOriginalDeadline(t *testing.T) {
	h, identity, nodeID, handler, client := reconnectLimitFixture(t)
	// These are allowed delays under ADR-046's full-jitter caps. Successful
	// authentication does not erase ADR-040's retained replay markers.
	for _, delay := range []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second} {
		h.clock.Advance(delay)
		reconnectLimitProof(t, h, identity, nodeID, client, false)
	}
	reject := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		stream, err := client.Connect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
		}}); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); err != nil {
			t.Fatalf("hello before ledger exhaustion: %v", err)
		}
		public := identity.PublicKeys()
		if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: public.Machine[:], NetworkId: h.netA.NetworkID.String(), NodeId: nodeID.String(),
				Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			},
		}}); err != nil {
			t.Fatal(err)
		}
		response, err := stream.Recv()
		if status.Code(err) != codes.ResourceExhausted || status.Convert(err).Message() != "challenge capacity reached" || response != nil {
			t.Fatalf("fifth challenge: code = %v, message = %q, response present = %t", status.Code(err), status.Convert(err).Message(), response != nil)
		}
	}
	h.clock.Advance(8 * time.Second) // t=15s: below all ADR-060 rate budgets.
	reject()
	h.clock.Advance(45*time.Second - time.Nanosecond)
	reject() // Still live immediately before the first issuance deadline.
	if metrics := handler.Ledger().Metrics(); metrics.ActiveEntries != 4 || metrics.RejectedPerMachine != 2 {
		t.Fatalf("rejections changed retained entries: %+v", metrics)
	}
	h.clock.Advance(time.Nanosecond)
	reconnectLimitProof(t, h, identity, nodeID, client, false)
	if metrics := handler.Ledger().Metrics(); metrics.ExpiredSwept != 1 || metrics.ActiveEntries != 4 || metrics.ConsumedTotal != 5 {
		t.Fatalf("original deadline did not free exactly the oldest slot: %+v", metrics)
	}
}

func TestAB05_ReconnectLimit_IdentityBucketsRefillWithoutSlidingLockout(t *testing.T) {
	clock := newTestFakeClock()
	admission := transport.NewAdmissionController(clock.Now)
	var identity [32]byte
	identity[0] = 42
	for range 10 {
		if err := admission.AdmitChallengeIdentity(identity); err != nil {
			t.Fatal(err)
		}
		release, err := admission.AcquireProofVerification(identity)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	reject := func() {
		t.Helper()
		if err := admission.AdmitChallengeIdentity(identity); !errors.Is(err, transport.ErrAdmissionExhausted) {
			t.Fatalf("challenge burst+1 = %v", err)
		}
		if release, err := admission.AcquireProofVerification(identity); !errors.Is(err, transport.ErrAdmissionExhausted) || release != nil {
			t.Fatalf("proof burst+1 = %v", err)
		}
	}
	reject()
	clock.Advance(199 * time.Millisecond)
	reject()
	clock.Advance(time.Millisecond) // ADR-060: 5/s supplies one token at 200ms.
	if err := admission.AdmitChallengeIdentity(identity); err != nil {
		t.Fatalf("challenge refill: %v", err)
	}
	release, err := admission.AcquireProofVerification(identity)
	if err != nil {
		t.Fatalf("proof refill: %v", err)
	}
	release()
	if snapshot := admission.Snapshot(); snapshot.ActiveProofWorkers != 0 || snapshot.ChallengeIdentityRejected != 2 || snapshot.ProofVerifyRateRejected != 2 {
		t.Fatalf("reconnect admission recovery: %+v", snapshot)
	}
}
