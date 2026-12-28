package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-02/AB-13: a committed lifecycle revocation must end stream authority,
// remove installed peer/grant authority, and preserve ADR-031 reservations.
// Host installation is fake; SQLite, TLS transport, proofs, hub and receiver are real.
func TestAB02_AB13_RevocationFlow(t *testing.T) {
	for _, state := range []store.NodeState{store.NodeStateDisabled, store.NodeStateExpired, store.NodeStateRemoved} {
		t.Run(string(state), func(t *testing.T) {
			h := newP105Harness(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			networkID := h.netA.NetworkID
			identityB, selfB := enrollRevocationNode(t, h, "revocation-b")
			// AB-13: stagger issuance so B can expire while A's own lease is valid.
			if state == store.NodeStateExpired {
				h.clock.Advance(10 * time.Minute)
			}
			identityA, selfA := enrollRevocationNode(t, h, "revocation-a")
			nodeA, err := store.ParseID(selfA.GetNodeId())
			if err != nil {
				t.Fatal(err)
			}
			nodeB, err := store.ParseID(selfB.GetNodeId())
			if err != nil {
				t.Fatal(err)
			}
			beforeB, err := h.repo.GetNode(ctx, networkID, nodeB)
			if err != nil {
				t.Fatal(err)
			}
			createNetmapTestGrant(t, h.repo, networkID, nodeA, nodeB, h.clock.Now().Unix())
			createNetmapTestGrant(t, h.repo, networkID, nodeB, nodeA, h.clock.Now().Unix())

			admission := transport.NewAdmissionController(h.clock.Now)
			registry := transport.NewStreamRegistry(controlproto.MaxControllerStreams, admission)
			hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
				Repo: h.repo, Registry: registry, HistoryEpoch: 172, Now: h.clock.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			handler, err := challenge.NewHandler(challenge.HandlerConfig{
				ControllerID: "controller.test", Repo: h.repo, Pepper: h.pep,
				MonoNow: h.clock.Now, WallNow: h.clock.Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, listener := startABServer(t, transport.ServerConfig{
				Certificates: []tls.Certificate{h.pki.serverCert},
				Admission:    admission, Registry: registry, ChallengeHandler: handler, NetmapStreamer: hub,
			})
			_, client := dialABControlClient(t, listener.Addr().String(), h.pki.caPool, "controller.test")
			streamA := authenticatedRevocationStream(t, ctx, client, identityA, networkID, nodeA)
			streamB := authenticatedRevocationStream(t, ctx, client, identityB, networkID, nodeB)
			for _, stream := range []controlv1.ControlService_ConnectClient{streamA, streamB} {
				if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
					NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1},
				}}); err != nil {
					t.Fatal(err)
				}
			}
			initialA, err := streamA.Recv()
			if err != nil {
				t.Fatalf("A initial snapshot: %v", err)
			}
			initialB, err := streamB.Recv()
			if err != nil {
				t.Fatalf("B initial snapshot: %v", err)
			}
			if initialA.GetNetmap().GetSnapshot() == nil || initialB.GetNetmap().GetSnapshot() == nil {
				t.Fatal("authenticated streams did not receive full snapshots")
			}
			installer := &restartFakeInstaller{}
			receiver := newRestartReceiver(t, h.clock, installer, initialA.GetNetmap(), 0)
			if err := receiver.HandleNetmap(ctx, initialA.GetNetmap()); err != nil {
				t.Fatalf("install initial snapshot: %v", err)
			}
			peers := receiver.AuthorizedPeers()
			if len(peers) != 1 || peers[0].NodeID != nodeB.String() || receiver.Status().InboundGrantCount != 1 {
				t.Fatal("initial installed view lacks the peer and inbound grant used by the revocation assertion")
			}

			if state == store.NodeStateExpired {
				// The agent's cutoff for an installed peer key is its expiry minus the ADR-045
				// margin (round 46: receiver and installer share one deadline), so the
				// revocation must arrive just before that cutoff, as the controller's own
				// margin makes it do in service.
				h.clock.Advance(time.Duration(selfB.GetNodeKeyExpiresUnixS()-h.clock.Now().Unix())*time.Second - controllernetmap.DefaultKeyExpiryMargin - time.Second)
			}
			action := map[store.NodeState]string{
				store.NodeStateDisabled: store.AuditActionNodeDisable, store.NodeStateExpired: store.AuditActionNodeExpire,
				store.NodeStateRemoved: store.AuditActionNodeRemove,
			}[state]
			now := h.clock.Now().Unix()
			if _, err := h.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
				NetworkID: networkID, NodeID: nodeB, ToState: state, NowUnix: now,
				Audit: store.AuditInput{Actor: "test", Action: action, TargetType: "node",
					TargetID: &nodeB, Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
			}); err != nil {
				t.Fatal(err)
			}
			if err := hub.PollOnce(ctx); err != nil {
				t.Fatalf("dispatch committed revocation: %v", err)
			}
			update, err := streamA.Recv()
			if err != nil {
				t.Fatalf("surviving peer revocation update: %v", err)
			}
			env := update.GetNetmap()
			if env.GetDelta() == nil || env.GetPolicyRevision() <= initialA.GetNetmap().GetPolicyRevision() {
				t.Fatal("revocation did not deliver a higher-revision delta")
			}
			if err := receiver.HandleNetmap(ctx, env); err != nil {
				t.Fatalf("install revocation delta: %v", err)
			}
			if len(receiver.AuthorizedPeers()) != 0 || receiver.Status().InboundGrantCount != 0 {
				t.Fatal("revoked peer or its inbound grant retained installed receiver authority")
			}
			installed := installer.views[len(installer.views)-1].EffectiveView
			if len(installed.GetPeers()) != 0 || len(installed.GetInboundGrants()) != 0 || !installer.gateOpen {
				t.Fatal("host installer did not receive the empty surviving view")
			}
			// A deadline/caller cancellation is not evidence of server revocation (ADR-067).
			if msg, err := streamB.Recv(); msg != nil || err == nil || ctx.Err() != nil ||
				status.Code(err) == codes.DeadlineExceeded || status.Code(err) == codes.Unavailable {
				t.Fatalf("revoked stream not ended by controller: reply=%t code=%s context=%v", msg != nil, status.Code(err), ctx.Err())
			}

			// A fresh valid machine proof must fail, independently of snapshot filtering.
			reconnect, err := client.Connect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			proof := revocationProof(t, ctx, reconnect, identityB, networkID, nodeB)
			if err := reconnect.Send(proof); err != nil {
				t.Fatal(err)
			}
			if msg, err := reconnect.Recv(); msg != nil || status.Code(err) != codes.PermissionDenied {
				t.Fatalf("revoked identity reconnect: reply=%t code=%s, want PermissionDenied", msg != nil, status.Code(err))
			}

			// Removal is terminal and retains reservations; test it after disable/expiry too (ADR-031).
			if state != store.NodeStateRemoved {
				if _, err := h.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
					NetworkID: networkID, NodeID: nodeB, ToState: store.NodeStateRemoved, NowUnix: now,
					Audit: store.AuditInput{Actor: "test", Action: "node.remove", TargetType: "node", TargetID: &nodeB,
						Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
				}); err != nil {
					t.Fatal(err)
				}
			}
			_, selfE := enrollRevocationNode(t, h, "revocation-e")
			nodeE, err := store.ParseID(selfE.GetNodeId())
			if err != nil {
				t.Fatal(err)
			}
			recordE, err := h.repo.GetNode(ctx, networkID, nodeE)
			if err != nil {
				t.Fatal(err)
			}
			tombstone, err := h.repo.GetNode(ctx, networkID, nodeB)
			if err != nil {
				t.Fatal(err)
			}
			if tombstone.Node.State != store.NodeStateRemoved || tombstone.Allocation != beforeB.Allocation ||
				nodeE == nodeB || recordE.Allocation.IPv4 == beforeB.Allocation.IPv4 || recordE.Allocation.IPv6 == beforeB.Allocation.IPv6 {
				t.Fatal("ADR-031: removal lost reserved addresses or a new enrollment reused them")
			}
		})
	}
}

func enrollRevocationNode(t *testing.T, h *p105Harness, operation string) (*keys.Identity, *controlv1.SelfNode) {
	t.Helper()
	identity, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, key := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
	self, err := runOneEnrollRPC(t, h, identity, h.netA.NetworkID, key, []byte(operation))
	if err != nil {
		t.Fatalf("enroll synthetic node: %v", err)
	}
	return identity, self
}

func revocationProof(t *testing.T, ctx context.Context, stream controlv1.ControlService_ConnectClient, identity *keys.Identity, networkID, nodeID store.ID) *controlv1.AgentMessage {
	t.Helper()
	ch, version := rawHelloAndChallenge(t, stream, identity, networkID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: identity, ControllerID: "controller.test", NetworkID: networkID.String(), NodeID: nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := auth.SignChallenge(ctx, version, ch)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func authenticatedRevocationStream(t *testing.T, ctx context.Context, client controlv1.ControlServiceClient, identity *keys.Identity, networkID, nodeID store.ID) controlv1.ControlService_ConnectClient {
	t.Helper()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(revocationProof(t, ctx, stream, identity, networkID, nodeID)); err != nil {
		t.Fatal(err)
	}
	message, err := stream.Recv()
	if err != nil || message.GetProofResult() == nil {
		t.Fatalf("authenticate synthetic node: proof_result=%t error=%v", message.GetProofResult() != nil, err)
	}
	return stream
}
