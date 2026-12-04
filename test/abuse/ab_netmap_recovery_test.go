package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/httpapi"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only the global outbox read fails: ADR-103 must isolate this failure from
// actual SQLite enrollment, snapshot reads, health checks and the HTTP API.
type recoveryPollRepository struct {
	store.Repository
	fail atomic.Bool
}

func (r *recoveryPollRepository) ListOutboxEventsAfter(ctx context.Context, pos int64, limit int) ([]store.OutboxEvent, error) {
	if r.fail.Load() {
		return nil, errors.New("synthetic outbox read failure")
	}
	return r.Repository.ListOutboxEventsAfter(ctx, pos, limit)
}

type recoveryTick struct {
	delay time.Duration
	tick  chan time.Time
}

// TestAB05_AB12_Netmap_PollRecovery exercises ADR-103 over real TLS/gRPC and
// SQLite. Missing cancellation, admission refusal or fresh-view compilation
// must fail this test rather than leave stale peer authority after recovery.
func TestAB05_AB12_Netmap_PollRecovery(t *testing.T) {
	h := newEnrollGapHarness(t, "100.64.91.0/24", 3600)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	r := &recoveryPollRepository{Repository: h.repo}
	scheduled := make(chan recoveryTick, 1)
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
		Repo: r, HistoryEpoch: 134, Now: h.clock.Now,
		NewTicker: func(delay time.Duration) (<-chan time.Time, func()) {
			tick := make(chan time.Time, 1)
			select {
			case scheduled <- recoveryTick{delay: delay, tick: tick}:
			case <-ctx.Done():
			}
			return tick, func() {}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{h.pki.serverCert},
		ChallengeHandler: h.handler, NetmapStreamer: hub,
		Admission:   transport.NewAdmissionController(h.clock.Now),
		RESTHandler: httpapi.NewHandler(), HealthCheck: h.repo.Ping,
	})
	h.addr = ln.Addr().String()
	client := dialControlRawConn(t, h.addr, h.pki)

	var ids []*keys.Identity
	var nodes []store.ID
	for i := range 3 {
		id, keyErr := keys.Generate()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		_, key := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
		self, enrollErr := h.enrollRPC(t, id, h.netA.NetworkID, key, []byte{134, byte(i)})
		if enrollErr != nil {
			t.Fatalf("seed enrollment: %v", enrollErr)
		}
		node, parseErr := store.ParseID(self.GetNodeId())
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		ids, nodes = append(ids, id), append(nodes, node)
	}
	createNetmapTestGrant(t, h.repo, h.netA.NetworkID, nodes[0], nodes[1], h.clock.Now().Unix())
	streams := make([]controlv1.ControlService_ConnectClient, 0, len(nodes))
	var revision uint64
	for i, node := range nodes {
		stream := recoverySubscribe(t, ctx, client, ids[i], h.netA.NetworkID, node)
		msg, recvErr := stream.Recv()
		if recvErr != nil {
			t.Fatalf("initial snapshot: %v", recvErr)
		}
		env := msg.GetNetmap()
		wantPeers := 1
		if i == 2 {
			wantPeers = 0
		}
		if env.GetSnapshot() == nil || len(env.GetSnapshot().GetPeers()) != wantPeers {
			t.Fatal("initial authorized view missing or unrelated peers disclosed")
		}
		revision = env.GetPolicyRevision()
		streams = append(streams, stream)
	}

	done := make(chan error, 1)
	go func() { done <- hub.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case runErr := <-done:
			if !errors.Is(runErr, context.Canceled) {
				t.Errorf("poll worker exit: %v", runErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("poll worker did not stop")
		}
	})
	nextTick := func(want time.Duration) recoveryTick {
		t.Helper()
		select {
		case next := <-scheduled:
			if next.delay != want {
				t.Fatalf("poll delay = %s, want %s", next.delay, want)
			}
			return next
		case <-ctx.Done():
			t.Fatal("poll worker failed to schedule retry")
			return recoveryTick{}
		}
	}
	first := nextTick(time.Second)
	r.fail.Store(true)
	first.tick <- h.clock.Now()
	retry := nextTick(time.Second) // Scheduling acknowledges the failed poll completed.
	for _, stream := range streams {
		// A subscription still initializing when the poll fails ends as
		// canceled instead of EOF; both close it without another netmap.
		msg, recvErr := stream.Recv()
		if msg != nil || (!errors.Is(recvErr, io.EOF) && status.Code(recvErr) != codes.Canceled) {
			t.Fatalf("failed poll did not close stream: %v", recvErr)
		}
	}
	refused := recoverySubscribe(t, ctx, client, ids[0], h.netA.NetworkID, nodes[0])
	if msg, recvErr := refused.Recv(); status.Code(recvErr) != codes.Unavailable || msg != nil {
		t.Fatalf("subscription during outbox outage: %v", recvErr)
	}

	// ADR-035 keeps remote management forbidden in P1; availability means its
	// real authorization response survives, not that recovery bypasses it.
	httpTransport := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: h.pki.caPool, ServerName: "controller.test",
	}}
	defer httpTransport.CloseIdleConnections()
	httpClient := &http.Client{Transport: httpTransport, Timeout: 5 * time.Second}
	for _, check := range []struct {
		path string
		code int
	}{{"/healthz", http.StatusOK}, {"/api/v1/networks", http.StatusForbidden}} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h.addr+check.path, nil)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		resp, requestErr := httpClient.Do(req)
		if requestErr != nil {
			t.Fatalf("API during outbox outage: %v", requestErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != check.code || resp.ProtoMajor != 2 {
			t.Fatalf("%s during outage: HTTP/%d status %d", check.path, resp.ProtoMajor, resp.StatusCode)
		}
	}
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, key := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
	if self, enrollErr := h.enrollRPC(t, id, h.netA.NetworkID, key, []byte("recovery-outage-enroll")); enrollErr != nil || self.GetNodeId() == "" {
		t.Fatalf("real enrollment during outbox outage: %v", enrollErr)
	}
	if err := h.repo.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
		NetworkID: h.netA.NetworkID, SourceNodeID: nodes[0], DestNodeID: nodes[1], NowUnix: h.clock.Now().Unix(),
		Audit: auditFor("grant.delete", "echo_grant", nil, h.clock.Now().Unix()),
	}); err != nil {
		t.Fatal(err)
	}
	// A second failed poll must keep refusing subscriptions and back off.
	retry.tick <- h.clock.Now()
	retry = nextTick(2 * time.Second)
	refused = recoverySubscribe(t, ctx, client, ids[2], h.netA.NetworkID, nodes[2])
	if msg, recvErr := refused.Recv(); status.Code(recvErr) != codes.Unavailable || msg != nil {
		t.Fatalf("subscription after repeated poll failure: %v", recvErr)
	}
	r.fail.Store(false)
	retry.tick <- h.clock.Now()
	_ = nextTick(time.Second) // Successful poll restores the normal schedule/admission.
	for i, node := range nodes {
		stream := recoverySubscribe(t, ctx, client, ids[i], h.netA.NetworkID, node)
		msg, recvErr := stream.Recv()
		if recvErr != nil {
			t.Fatalf("recovery snapshot: %v", recvErr)
		}
		env := msg.GetNetmap()
		if env.GetSnapshot() == nil || env.GetSeq() != 1 || env.GetBaseSeq() != 0 || env.GetPolicyRevision() <= revision ||
			env.GetRecipientNodeId() != node.String() || env.GetNetworkId() != h.netA.NetworkID.String() ||
			len(env.GetSnapshot().GetPeers()) != 0 || len(env.GetSnapshot().GetInboundGrants()) != 0 {
			t.Fatal("recovery did not return a fresh isolated snapshot without revoked peers/grants")
		}
	}
}

func recoverySubscribe(t *testing.T, ctx context.Context, client controlv1.ControlServiceClient, id *keys.Identity, networkID, nodeID store.ID) controlv1.ControlService_ConnectClient {
	t.Helper()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	challenge, version := rawHelloAndChallenge(t, stream, id, networkID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity: id, ControllerID: "controller.test", NetworkID: networkID.String(), NodeID: nodeID.String(),
	})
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
	resp, err := stream.Recv()
	if err != nil {
		t.Fatalf("real machine authentication: %v", err)
	}
	if err := auth.OnAuthenticated(ctx, resp); err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1},
	}}); err != nil {
		t.Fatal(err)
	}
	return stream
}
