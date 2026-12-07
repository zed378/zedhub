package abuse

import (
	"context"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// AB-01, ADR-032: changing the retry tuple must not redeem a second credential
// or rotate a node key. Unlike the existing store-only node-key case, these
// requests traverse the real TLS transport, challenge handler and SQLite store.
func TestAB01_Round40_EnrollmentRetryTupleSubstitution(t *testing.T) {
	g := newEnrollGapHarness(t, "100.64.254.0/24", 3600)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, original := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	otherID, other := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	op := []byte("round40-tuple")
	self, err := g.enrollRPC(t, id, g.netA.NetworkID, original, op)
	if err != nil {
		t.Fatalf("initial enrollment: %v", err)
	}
	before := round40AuditCount(t, ctx, g)
	for _, field := range []string{"credential", "node key"} {
		t.Run(field, func(t *testing.T) {
			credential := original
			if field == "credential" {
				credential = other
			}
			auth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
				Identity: id, PreAuthKey: credential, ControllerID: "controller.test",
				NetworkID: g.netA.NetworkID.String(), ClientOpID: op,
			})
			if err != nil {
				t.Fatal(err)
			}
			client := dialControlRawConn(t, g.addr, g.pki)
			stream, challenge, version, err := u135EnrollChallenge(ctx, client, auth)
			if err != nil {
				t.Fatal(err)
			}
			request, err := auth.SignChallenge(ctx, version, challenge)
			if err != nil {
				t.Fatal(err)
			}
			if field == "node key" {
				otherIdentity, err := keys.Generate()
				if err != nil {
					t.Fatal(err)
				}
				pub := otherIdentity.PublicKeys()
				request.GetEnroll().NodePublicKey = append([]byte(nil), pub.Node[:]...)
			}
			if err := stream.Send(request); err != nil {
				t.Fatal(err)
			}
			reply, err := stream.Recv()
			want := codes.Unauthenticated
			if field == "node key" {
				want = codes.AlreadyExists
			}
			if reply != nil || status.Code(err) != want {
				t.Fatalf("tuple substitution: reply=%t code=%s", reply != nil, status.Code(err))
			}
		})
	}
	if got := round40AuditCount(t, ctx, g); got != before {
		t.Fatal("denied substitutions committed audit events")
	}
	credential, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, otherID)
	if err != nil {
		t.Fatal(err)
	}
	if credential.UseCount != 0 || credential.ConsumedAt != nil {
		t.Fatal("retry substitution consumed the replacement credential")
	}
	nodes, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes.Items) != 1 {
		t.Fatal("retry substitution changed membership count")
	}
	retry, err := g.enrollRPC(t, id, g.netA.NetworkID, original, op)
	if err != nil || !proto.Equal(self, retry) {
		t.Fatalf("unchanged tuple no longer retries: %v", err)
	}
}

// AB-02, ADR-040/067: the mock-handler sibling test cannot establish that the
// real AUTHENTICATE ledger and signer reject a consumed proof on a fresh TLS
// connection. A fresh proof then demonstrates that denial is replay-specific.
func TestAB02_Round40_AuthenticateReplayOnFreshConnection(t *testing.T) {
	g := newEnrollGapHarness(t, "100.64.253.0/24", 3600)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, credential := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	self, err := g.enrollRPC(t, id, g.netA.NetworkID, credential, []byte("round40-replay"))
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.ParseID(self.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: id, ControllerID: "controller.test", NetworkID: g.netA.NetworkID.String(), NodeID: nodeID.String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	request, err := auth.PrepareChallenge(ctx, controlproto.ProtocolVersion{Major: 1})
	if err != nil {
		t.Fatal(err)
	}
	client := dialControlRawConn(t, g.addr, g.pki)
	stream, challenge, version, err := u135ChallengeRPC(ctx, client, request)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := auth.SignChallenge(ctx, version, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(proof); err != nil {
		t.Fatal(err)
	}
	reply, err := stream.Recv()
	if err != nil || reply.GetProofResult() == nil {
		t.Fatalf("original proof not authenticated: %v", err)
	}
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err == nil {
		t.Fatal("original stream did not end")
	}
	before := round40AuditCount(t, ctx, g)
	freshClient := dialControlRawConn(t, g.addr, g.pki)
	fresh, _, _, err := u135ChallengeRPC(ctx, freshClient, request)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.Send(proof); err != nil {
		t.Fatal(err)
	}
	reply, err = fresh.Recv()
	if reply != nil || status.Code(err) != codes.PermissionDenied {
		t.Fatalf("replayed AUTH proof: reply=%t code=%s", reply != nil, status.Code(err))
	}
	if got := round40AuditCount(t, ctx, g); got != before {
		t.Fatal("replayed AUTH proof changed durable audit state")
	}
	if err := g.authenticateRPC(t, id, g.netA.NetworkID, nodeID); err != nil {
		t.Fatalf("fresh proof after rejected replay: %v", err)
	}
}
func round40AuditCount(t *testing.T, ctx context.Context, g *enrollGapHarness) int {
	t.Helper()
	events, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	return len(events.Items)
}
