package abuse

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestAB12_NetmapCompile_MinimalReciprocalVisibilityAndCrossNetworkIsolation(t *testing.T) {
	repo, netA, h := openNetmapTestStore(t)
	now := h.clock.Now().Unix()

	netB, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID: netB, Name: "netmap-compile-other", IPv4Prefix: "10.123.0.0/16", IPv6ULAPrefix: "fd11:2233:4488::/48",
		NodeKeyLifetimeS: 3600, NowUnix: now,
		Audit: store.AuditInput{Actor: "test", Action: "network.create", TargetType: "network", TargetID: &netB, Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}); err != nil {
		t.Fatal(err)
	}

	a := enrollNetmapTestNode(t, repo, h, netA, "comp-a", 2)
	b := enrollNetmapTestNode(t, repo, h, netA, "comp-b", 3)
	c := enrollNetmapTestNode(t, repo, h, netA, "comp-c", 4)
	other := enrollNetmapTestNode(t, repo, h, netB, "comp-other", 2)

	// Grant A -> B only in netA; C and other-network nodes have no grants with A or B.
	createNetmapTestGrant(t, repo, netA, a, b, now+2)

	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 81, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	recvSnapshot := func(netID, nodeID store.ID) *controlv1.NetmapEnvelope {
		st := startNetmapStream(t, client, netID, nodeID, ctx)
		msg, recvErr := st.Recv()
		if recvErr != nil {
			t.Fatalf("Recv(%s): %v", nodeID, recvErr)
		}
		_ = st.CloseSend()
		env := msg.GetNetmap()
		if err := controlproto.ValidateStrictP1NetmapEnvelope(env); err != nil {
			t.Fatalf("ValidateStrictP1NetmapEnvelope(%s): %v", nodeID, err)
		}
		return env
	}

	envA := recvSnapshot(netA, a)
	snapA := envA.GetSnapshot()
	if len(snapA.GetPeers()) != 1 || snapA.GetPeers()[0].GetNodeId() != b.String() || !snapA.GetPeers()[0].GetMayInitiateEcho() {
		t.Fatalf("A peers = %+v, want only B with may_initiate_echo=true", snapA.GetPeers())
	}
	if len(snapA.GetInboundGrants()) != 0 {
		t.Fatalf("A inbound grants = %+v, want 0", snapA.GetInboundGrants())
	}

	envB := recvSnapshot(netA, b)
	snapB := envB.GetSnapshot()
	if len(snapB.GetPeers()) != 1 || snapB.GetPeers()[0].GetNodeId() != a.String() || snapB.GetPeers()[0].GetMayInitiateEcho() {
		t.Fatalf("B peers = %+v, want only A with may_initiate_echo=false", snapB.GetPeers())
	}
	if len(snapB.GetInboundGrants()) != 1 || snapB.GetInboundGrants()[0].GetSourceNodeId() != a.String() {
		t.Fatalf("B inbound grants = %+v, want A->B", snapB.GetInboundGrants())
	}

	envC := recvSnapshot(netA, c)
	if len(envC.GetSnapshot().GetPeers()) != 0 || len(envC.GetSnapshot().GetInboundGrants()) != 0 {
		t.Fatalf("unrelated C saw peers/grants: %+v", envC.GetSnapshot())
	}

	envOther := recvSnapshot(netB, other)
	if envOther.GetNetworkId() != netB.String() || len(envOther.GetSnapshot().GetPeers()) != 0 {
		t.Fatalf("cross-network isolation failed: %+v", envOther)
	}
}

func TestAB03_NetmapCompile_ExactHostAllowedIPsEndToEnd(t *testing.T) {
	repo, netA, h := openNetmapTestStore(t)
	now := h.clock.Now().Unix()

	a := enrollNetmapTestNode(t, repo, h, netA, "ip-a", 10)
	b := enrollNetmapTestNode(t, repo, h, netA, "ip-b", 11)
	createNetmapTestGrant(t, repo, netA, a, b, now+2)

	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 82, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stB := startNetmapStream(t, client, netA, b, ctx)
	msg, err := stB.Recv()
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	env := msg.GetNetmap()
	snap := env.GetSnapshot()

	wantSelf := []string{"10.122.0.11/32", "fd11:2233:4477::11/128"}
	wantPeer := []string{"10.122.0.10/32", "fd11:2233:4477::10/128"}
	if !slices.Equal(snap.GetSelf().GetAddresses(), wantSelf) {
		t.Fatalf("Self.Addresses = %v, want %v", snap.GetSelf().GetAddresses(), wantSelf)
	}
	if !slices.Equal(snap.GetPeers()[0].GetAllowedIps(), wantPeer) {
		t.Fatalf("Peer.AllowedIps = %v, want %v", snap.GetPeers()[0].GetAllowedIps(), wantPeer)
	}
	if !slices.Equal(snap.GetInboundGrants()[0].GetSourceIps(), wantPeer) {
		t.Fatalf("InboundGrant.SourceIps = %v, want %v", snap.GetInboundGrants()[0].GetSourceIps(), wantPeer)
	}
	for _, cidr := range append(slices.Clone(snap.GetSelf().GetAddresses()), snap.GetPeers()[0].GetAllowedIps()...) {
		pfx, parseErr := netip.ParsePrefix(cidr)
		if parseErr != nil || !pfx.IsSingleIP() {
			t.Fatalf("non-host prefix in compiled netmap: %q", cidr)
		}
	}

	// Any widened AllowedIPs or mismatched grant source_ips fails strict P1 validation.
	widened := proto.Clone(env).(*controlv1.NetmapEnvelope)
	widened.GetSnapshot().GetPeers()[0].AllowedIps = []string{"10.122.0.0/24", "fd11:2233:4477::10/128"}
	if err := controlproto.ValidateStrictP1NetmapEnvelope(widened); err == nil {
		t.Fatal("ValidateStrictP1NetmapEnvelope accepted widened peer AllowedIPs")
	}

	mismatchGrant := proto.Clone(env).(*controlv1.NetmapEnvelope)
	mismatchGrant.GetSnapshot().GetInboundGrants()[0].SourceIps = []string{"10.122.0.99/32", "fd11:2233:4477::10/128"}
	if err := controlproto.ValidateStrictP1NetmapEnvelope(mismatchGrant); err == nil {
		t.Fatal("ValidateStrictP1NetmapEnvelope accepted grant with mismatched source_ips")
	}
}

func TestAB04_NetmapCompile_SizeLimitsAndDeltaBounds(t *testing.T) {
	repo, netA, h := openNetmapTestStore(t)
	now := h.clock.Now().Unix()

	hubNode := enrollNetmapTestNode(t, repo, h, netA, "scale-hub", 2)
	// Enroll 49 active peers (50 nodes total = Q-02 P1 maximum) and grant hub -> peer.
	for i := 0; i < controlproto.MaxPeersPerView; i++ {
		p := enrollNetmapTestNode(t, repo, h, netA, fmt.Sprintf("scale-p-%02d", i), byte(3+i))
		createNetmapTestGrant(t, repo, netA, hubNode, p, now+2+int64(i))
	}

	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 83, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 49 peers compiles, validates, and digests cleanly.
	st := startNetmapStream(t, client, netA, hubNode, ctx)
	msg, err := st.Recv()
	if err != nil {
		t.Fatalf("49-peer snapshot Recv: %v", err)
	}
	env49 := msg.GetNetmap()
	if len(env49.GetSnapshot().GetPeers()) != controlproto.MaxPeersPerView {
		t.Fatalf("peer count = %d, want %d", len(env49.GetSnapshot().GetPeers()), controlproto.MaxPeersPerView)
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelope(env49); err != nil {
		t.Fatalf("49-peer strict validation failed: %v", err)
	}
	if _, err := netmapdigest.EnvelopeDigest(env49); err != nil {
		t.Fatalf("49-peer EnvelopeDigest failed: %v", err)
	}
	_ = st.CloseSend()

	// Adding a 50th peer (>49 per recipient view) must fail closed on subscribe.
	p50 := enrollNetmapTestNode(t, repo, h, netA, "scale-p-50", 52)
	createNetmapTestGrant(t, repo, netA, hubNode, p50, now+100)
	st50 := startNetmapStream(t, client, netA, hubNode, ctx)
	_, err50 := st50.Recv()
	if status.Code(err50) != codes.FailedPrecondition {
		t.Fatalf("50-peer subscribe err = %v, want FailedPrecondition", err50)
	}

	// Verify 256 KiB delta limit inside outer ControllerMessage wrapper and 1 MiB message limit (ADR-046).
	var innerDelta []byte
	innerDelta = protowire.AppendTag(innerDelta, 11, protowire.BytesType)
	innerDelta = protowire.AppendBytes(innerDelta, make([]byte, controlproto.MaxSerializedDeltaBytes+1))
	var wrapped []byte
	wrapped = protowire.AppendTag(wrapped, 5, protowire.BytesType)
	wrapped = protowire.AppendBytes(wrapped, innerDelta)
	if _, err := controlproto.DecodeControllerMessage(wrapped); !errors.Is(err, controlproto.ErrDeltaTooLarge) {
		t.Fatalf("wrapped >256 KiB delta err = %v, want ErrDeltaTooLarge", err)
	}
	over1MiB := make([]byte, controlproto.MaxControlMessageBytes+1)
	if _, err := controlproto.DecodeControllerMessage(over1MiB); !errors.Is(err, controlproto.ErrMessageTooLarge) {
		t.Fatalf(">1 MiB ControllerMessage err = %v, want ErrMessageTooLarge", err)
	}
}

func TestAB10_NetmapCompile_EndpointUpdatePreservesAuthDigestAndDeltaDeterminism(t *testing.T) {
	repo, netA, h := openNetmapTestStore(t)
	now := h.clock.Now().Unix()

	a := enrollNetmapTestNode(t, repo, h, netA, "ep-a", 2)
	b := enrollNetmapTestNode(t, repo, h, netA, "ep-b", 3)
	createNetmapTestGrant(t, repo, netA, a, b, now+2)

	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: repo, HistoryEpoch: 84, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	st := startNetmapStream(t, client, netA, a, ctx)
	snapMsg, err := st.Recv()
	if err != nil {
		t.Fatalf("snapshot Recv: %v", err)
	}
	snapEnv := snapMsg.GetNetmap()
	authBefore, err := netmapdigest.AuthorizationDigest(snapEnv.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	envBefore, err := netmapdigest.EnvelopeDigest(snapEnv)
	if err != nil {
		t.Fatal(err)
	}

	// Admin sets B's numeric UDP endpoint (ADR-091); A receives a deterministic delta.
	if _, err := repo.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
		NetworkID: netA, NodeID: b, Endpoint: "198.51.100.44:51820", NowUnix: now + 3,
		Audit: store.AuditInput{Actor: "test", Action: "node.endpoint.set", TargetType: "node", TargetID: &b, Outcome: "success", MetadataJSON: "{}", OccurredAt: now + 3},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	deltaMsg, err := st.Recv()
	if err != nil {
		t.Fatalf("endpoint delta Recv: %v", err)
	}
	deltaEnv := deltaMsg.GetNetmap()
	if err := controlproto.ValidateStrictP1NetmapEnvelope(deltaEnv); err != nil {
		t.Fatalf("endpoint delta ValidateStrictP1NetmapEnvelope: %v", err)
	}
	if deltaEnv.GetSeq() != 2 || deltaEnv.GetBaseSeq() != 1 ||
		len(deltaEnv.GetDelta().GetUpsertPeers()) != 1 ||
		!slices.Equal(deltaEnv.GetDelta().GetUpsertPeers()[0].GetEndpoints(), []string{"198.51.100.44:51820"}) {
		t.Fatalf("unexpected endpoint delta: %+v", deltaEnv)
	}
	_ = st.CloseSend()

	// Reconnect snapshot with updated endpoint must keep AuthorizationDigest identical (ADR-088).
	st2 := startNetmapStream(t, client, netA, a, ctx)
	snapMsg2, err := st2.Recv()
	if err != nil {
		t.Fatalf("reconnect snapshot Recv: %v", err)
	}
	snapEnv2 := snapMsg2.GetNetmap()
	authAfter, err := netmapdigest.AuthorizationDigest(snapEnv2.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	envAfter, err := netmapdigest.EnvelopeDigest(snapEnv2)
	if err != nil {
		t.Fatal(err)
	}
	if authBefore != authAfter {
		t.Fatal("endpoint-only update changed AuthorizationDigest")
	}
	if envBefore == envAfter {
		t.Fatal("endpoint-only update did not change EnvelopeDigest")
	}
	_ = st2.CloseSend()
}
