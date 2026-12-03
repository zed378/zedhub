package abuse

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// cutoverRepository pauses after SQLite has returned its committed snapshot so a
// concurrent WAL commit lands strictly between the read and stream catch-up.
type cutoverRepository struct {
	store.Repository
	readComplete chan struct{}
	releaseRead  chan struct{}
}

func (r *cutoverRepository) ReadNetworkSnapshotForNode(ctx context.Context, networkID, nodeID store.ID) (*store.NetmapSnapshotInput, error) {
	snap, err := r.Repository.ReadNetworkSnapshotForNode(ctx, networkID, nodeID)
	select {
	case r.readComplete <- struct{}{}:
	default:
	}
	<-r.releaseRead
	return snap, err
}

func openNetmapTestStore(t *testing.T) (*sqlite.Store, store.ID, *p105Harness) {
	t.Helper()
	h := newP105Harness(t)
	repo, err := sqlite.Open(context.Background(), sqlite.Config{Path: filepath.Join(t.TempDir(), "netmap-delivery.db")})
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the harness's network and pre-auth material in this separate file-backed WAL DB.
	netID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := h.clock.Now().Unix()
	if _, err := repo.CreateNetwork(context.Background(), store.CreateNetworkParams{
		NetworkID: netID, Name: "netmap-delivery", IPv4Prefix: "10.122.0.0/16", IPv6ULAPrefix: "fd11:2233:4477::/48",
		NodeKeyLifetimeS: 3600, NowUnix: now,
		Audit: store.AuditInput{Actor: "test", Action: "network.create", TargetType: "network", TargetID: &netID, Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return repo, netID, h
}

func enrollNetmapTestNode(t *testing.T, repo *sqlite.Store, h *p105Harness, networkID store.ID, name string, octet byte) store.ID {
	t.Helper()
	_, token := h.issueKey(t, h.netA.NetworkID, true, time.Hour)
	// Credentials are network-scoped; create equivalent verifier material for the test DB.
	// The source harness only provides a convenient synthetic pepper and clock.
	tokBytes := []byte(token.WireValue())
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(h.pepRaw, tokBytes)
	if err != nil {
		t.Fatal(err)
	}
	credentialID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	now := h.clock.Now().Unix()
	if _, err := repo.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID: credentialID, NetworkID: networkID, VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt: salt, LookupTag: tag, Verifier: verifier, Reusable: true, CreatedAt: now, ExpiresAt: now + 3600, CreatedBy: "test",
		Audit: store.AuditInput{Actor: "test", Action: "preauth_key.create", TargetType: "preauth_credential", TargetID: &credentialID, Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	var machineKey, nodeKey [32]byte
	if _, err := rand.Read(machineKey[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(nodeKey[:]); err != nil {
		t.Fatal(err)
	}
	ipv4 := netip.AddrFrom4([4]byte{10, 122, 0, octet}).As4()
	ipv6 := netip.MustParseAddr("fd11:2233:4477::" + itoaByte(octet)).As16()
	result, err := repo.EnrollNode(context.Background(), store.EnrollNodeParams{
		NetworkID: networkID, ClientOpID: []byte("netmap-" + name), MachinePubKey: machineKey, NodePubKey: nodeKey,
		NodeName: name, PresentedToken: tokBytes, Pepper: h.pepRaw, StaticIPv4: &ipv4, StaticIPv6: &ipv6,
		NowUnix: now + 1, RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit: store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", MetadataJSON: "{}", OccurredAt: now + 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.Node.Node.NodeID
}

func itoaByte(n byte) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return string([]byte{'0' + n/10, '0' + n%10})
}

func createNetmapTestGrant(t *testing.T, repo *sqlite.Store, networkID, sourceID, destID store.ID, now int64) {
	t.Helper()
	grantID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateEchoGrant(context.Background(), store.CreateEchoGrantParams{
		GrantID: grantID, NetworkID: networkID, SourceNodeID: sourceID, DestNodeID: destID, CreatedAt: now, CreatedBy: "test",
		Audit: store.AuditInput{Actor: "test", Action: "grant.create", TargetType: "echo_grant", TargetID: &grantID, Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}); err != nil {
		t.Fatal(err)
	}
}

func startNetmapStream(t *testing.T, client controlv1.ControlServiceClient, networkID, nodeID store.ID, ctx context.Context) controlv1.ControlService_ConnectClient {
	t.Helper()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, stream, newMockAgentAuth(t, networkID.String(), nodeID.String()))
	if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0},
	}}); err != nil {
		t.Fatal(err)
	}
	return stream
}

func newNetmapIntegrationServer(t *testing.T, h *p105Harness, hub *controllernetmap.Hub) (controlv1.ControlServiceClient, func()) {
	t.Helper()
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{pki.serverCert}, ChallengeHandler: newMockChallengeHandler(""), NetmapStreamer: hub,
	})
	conn, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	t.Cleanup(func() { _ = conn.Close() })
	return client, func() {}
}

func TestAB10_Netmap_ConcurrentWALCommitCrossesSnapshotCutover(t *testing.T) {
	repo, networkID, h := openNetmapTestStore(t)
	a := enrollNetmapTestNode(t, repo, h, networkID, "cutover-a", 2)
	b := enrollNetmapTestNode(t, repo, h, networkID, "cutover-b", 3)
	wrapped := &cutoverRepository{Repository: repo, readComplete: make(chan struct{}, 1), releaseRead: make(chan struct{})}
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{Repo: wrapped, HistoryEpoch: 71, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := newNetmapIntegrationServer(t, h, hub)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream := startNetmapStream(t, client, networkID, a, ctx)
	cut := <-wrapped.readComplete
	_ = cut
	createNetmapTestGrant(t, repo, networkID, a, b, h.clock.Now().Unix()+2)
	close(wrapped.releaseRead)

	snapshot, err := stream.Recv()
	if err != nil {
		t.Fatalf("snapshot receive: %v", err)
	}
	if snapshot.GetNetmap().GetSeq() != 1 || len(snapshot.GetNetmap().GetSnapshot().GetPeers()) != 0 {
		t.Fatalf("cutover snapshot = %+v", snapshot.GetNetmap())
	}
	delta, err := stream.Recv()
	if err != nil {
		t.Fatalf("catch-up delta receive: %v", err)
	}
	env := delta.GetNetmap()
	if env.GetSeq() != 2 || env.GetBaseSeq() != 1 || len(env.GetDelta().GetUpsertPeers()) != 1 || env.GetDelta().GetUpsertPeers()[0].GetNodeId() != b.String() {
		t.Fatalf("cutover delta = %+v", env)
	}
}
