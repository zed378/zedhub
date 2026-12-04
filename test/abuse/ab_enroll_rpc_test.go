package abuse

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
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
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// AB-02: removing the ENROLL stream binding must not let concurrent sibling
// streams redeem one proof, even when all streams present the same machine
// identity on one TLS connection (ADR-040, ADR-067).
func TestAB02_EnrollRPC_ConcurrentSiblingReplayCommitsOnce(t *testing.T) {
	g := newEnrollGapHarness(t, "100.64.97.0/24", 3600)
	credID, key := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	auth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity: id, PreAuthKey: key, ControllerID: "controller.test",
		NetworkID: g.netA.NetworkID.String(), ClientOpID: []byte("u135-rpc-race"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := dialControlRawConn(t, g.addr, g.pki)
	// ADR-040 permits four outstanding attempts for this same machine.
	var streams [4]controlv1.ControlService_ConnectClient
	var proof *controlv1.AgentMessage
	for i := range streams {
		st, ch, ver, err := u135EnrollChallenge(ctx, client, auth)
		if err != nil {
			t.Fatalf("prepare stream %d: %v", i, err)
		}
		streams[i] = st
		if i == 0 {
			proof, err = auth.SignChallenge(ctx, ver, ch)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	auditsBefore, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var replies [4]*controlv1.ControllerMessage
	var errs [4]error
	for i, st := range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := st.Send(proof); err != nil {
				errs[i] = err
				return
			}
			replies[i], errs[i] = st.Recv()
		}()
	}
	close(start)
	wg.Wait()
	// Read replies only after joining every writer (AB-02, Linux race gate).
	if errs[0] != nil || replies[0].GetEnrollResult().GetSelf().GetNodeId() == "" {
		t.Fatalf("issuing stream did not enroll: %v", errs[0])
	}
	for i := 1; i < len(streams); i++ {
		if replies[i] != nil || status.Code(errs[i]) != codes.PermissionDenied {
			t.Fatalf("sibling %d: reply=%t code=%s, want no reply and PermissionDenied", i, replies[i] != nil, status.Code(errs[i]))
		}
	}
	nodes, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes.Items) != 1 || nodes.Items[0].Node.NodeID.String() != replies[0].GetEnrollResult().GetSelf().GetNodeId() {
		t.Fatal("replay race did not leave exactly the issuing stream's node")
	}
	cred, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, credID)
	if err != nil {
		t.Fatal(err)
	}
	if cred.ConsumedAt == nil || cred.UseCount != 1 {
		t.Fatal("replay race did not consume the single-use credential exactly once")
	}
	auditsAfter, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(auditsAfter.Items) != len(auditsBefore.Items)+1 {
		t.Fatal("replay race did not commit exactly one audit event")
	}
	if got := g.handler.Metrics(); got.EnrollSucceeded != 1 || got.EnrollReplayed != 0 {
		t.Fatalf("replay race admitted duplicate enrollment: %+v", got)
	}
	if got := g.handler.Ledger().Metrics(); got.ConsumedTotal != 1 {
		t.Fatalf("replay race consumed %d attempts, want 1", got.ConsumedTotal)
	}
}

// AB-05: honoring rotated forwarded headers on a direct-TCP listener would
// bypass the actual peer's 32-attempt ledger cap (ADR-040, ADR-049).
func TestAB05_EnrollRPC_RotatingHeadersCannotBypassDirectSourceCap(t *testing.T) {
	g := newEnrollGapHarness(t, "100.64.98.0/24", 3600)
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{g.pki.serverCert},
		SourceAttribution: transport.SourceAttributionDirectTCP,
		Admission:         g.adm, ChallengeHandler: g.handler, NetmapStreamer: &mockNetmapStreamer{},
	})
	client := dialControlRawConn(t, ln.Addr().String(), g.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Each identity is new, so rejection must come from the real source bucket.
	for i := 0; i <= challenge.MaxPerSource; i++ {
		if i > 0 && i%10 == 0 {
			// ADR-060 hello/challenge refill without expiring ADR-040 attempts.
			g.clock.Advance(2 * time.Second)
		}
		id, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		pub := id.PublicKeys()
		request := &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pub.Machine[:], NetworkId: g.netA.NetworkID.String(),
			Operation: controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		}
		md := metadata.Pairs(
			"cf-connecting-ip", fmt.Sprintf("198.51.100.%d", i+1),
			"x-forwarded-for", fmt.Sprintf("203.0.113.%d", i+1),
			"x-real-ip", fmt.Sprintf("192.0.2.%d", i+1),
			"forwarded", fmt.Sprintf("for=192.0.2.%d", i+1),
		)
		callCtx, callCancel := context.WithCancel(metadata.NewOutgoingContext(ctx, md))
		_, _, _, callErr := u135ChallengeRPC(callCtx, client, request)
		callCancel()
		if i < challenge.MaxPerSource && callErr != nil {
			t.Fatalf("challenge %d within source capacity: %v", i+1, callErr)
		}
		if i == challenge.MaxPerSource && status.Code(callErr) != codes.ResourceExhausted {
			t.Fatalf("rotated headers bypassed source capacity: code=%s", status.Code(callErr))
		}
	}
	got := g.handler.Ledger().Metrics()
	if got.IssuedTotal != 32 || got.RejectedPerSource != 1 || got.RejectedPerMachine != 0 || got.ConsumedTotal != 0 {
		t.Fatalf("wrong source-limit outcome: %+v", got)
	}
	nodes, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes.Items) != 0 {
		t.Fatal("challenge-only traffic created membership")
	}
}

func u135EnrollChallenge(ctx context.Context, client controlv1.ControlServiceClient, auth *agentctl.EnrollAuthenticator) (controlv1.ControlService_ConnectClient, *controlv1.MachineChallenge, controlproto.ProtocolVersion, error) {
	request, err := auth.PrepareChallenge(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0})
	if err != nil {
		return nil, nil, controlproto.ProtocolVersion{}, err
	}
	return u135ChallengeRPC(ctx, client, request)
}

func u135ChallengeRPC(ctx context.Context, client controlv1.ControlServiceClient, request *controlv1.IssueMachineChallengeRequest) (controlv1.ControlService_ConnectClient, *controlv1.MachineChallenge, controlproto.ProtocolVersion, error) {
	var ver controlproto.ProtocolVersion
	st, err := client.Connect(ctx)
	if err != nil {
		return nil, nil, ver, err
	}
	if err := st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
	}}); err != nil {
		return st, nil, ver, err
	}
	hello, err := st.Recv()
	if err != nil {
		return st, nil, ver, err
	}
	if hello.GetHello() == nil {
		return st, nil, ver, fmt.Errorf("missing server hello")
	}
	ver = controlproto.ProtocolVersion{Major: hello.GetHello().GetSelectedMajor(), Minor: hello.GetHello().GetSelectedMinor()}
	if err := st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: request}}); err != nil {
		return st, nil, ver, err
	}
	reply, err := st.Recv()
	if err != nil {
		return st, nil, ver, err
	}
	if reply.GetChallenge() == nil {
		return st, nil, ver, fmt.Errorf("missing server challenge")
	}
	return st, reply.GetChallenge(), ver, nil
}
