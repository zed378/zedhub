package abuse

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB10_AB11_StreamedEndpointWithdrawalClearsLiveEcho(t *testing.T) {
	pki := newSyntheticPKI(t, "controller.test")
	updates := &mockNetmapStreamer{onSubscribe: func(ctx context.Context, _ *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
		if err := sender.Send(abRuntimeSnapshot(1, 1, 7, 1000, 4300, 4600)); err != nil {
			return err
		}
		peer := abRuntimeSnapshot(1, 1, 7, 1000, 4300, 4600).GetSnapshot().Peers[0]
		peer.Endpoints = nil
		if err := sender.Send(&controlv1.NetmapEnvelope{
			ProtocolMajor: 1, NetworkId: abRuntimeNetUUID, RecipientNodeId: abRuntimeNodeUUID,
			HistoryEpoch: 1, Seq: 2, BaseSeq: 1, PolicyRevision: 7,
			Payload: &controlv1.NetmapEnvelope_Delta{Delta: &controlv1.NetmapDelta{UpsertPeers: []*controlv1.PeerView{peer}}},
		}); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	}}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{pki.serverCert}, ChallengeHandler: newMockChallengeHandler(abRuntimeNodeUUID), NetmapStreamer: updates,
	})
	_, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	authenticateRawStream(t, stream, newMockAgentAuth(t, abRuntimeNetUUID, abRuntimeNodeUUID))
	if err := stream.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
		NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1},
	}}); err != nil {
		t.Fatal(err)
	}

	f := &removalFilter{}
	d := &removalDevice{filter: f}
	clock := newABRuntimeClock(1000)
	i := newABRuntimeInstaller(t, f, d, &abRuntimeStore{}, clock)
	if err := i.Start(ctx, abRuntimeMachinePub()); err != nil {
		t.Fatal(err)
	}
	r := newABRuntimeReceiver(t, i, clock)
	if err := r.HandleNetmap(ctx, receiveDeltaReconnectEnvelope(t, stream)); err != nil {
		t.Fatal(err)
	}
	if !f.isOpen() || len(d.spec.Peers) != 1 || d.spec.Peers[0].Endpoint == nil || *d.spec.Peers[0].Endpoint != netip.MustParseAddrPort("198.51.100.2:51820") {
		t.Fatal("initial peer endpoint was not installed")
	}
	f.live, f.script = true, ""
	if err := r.HandleNetmap(ctx, receiveDeltaReconnectEnvelope(t, stream)); err != nil {
		t.Fatal(err)
	}
	if f.live || !strings.Contains(f.script, "flush set inet zhlab-removal live4\n") || !strings.Contains(f.script, "flush set inet zhlab-removal live6\n") {
		t.Fatal("endpoint withdrawal retained live echo state")
	}
	want := []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd12::2/128")}
	if len(d.spec.Peers) != 1 || d.spec.Peers[0].Endpoint != nil || d.spec.Peers[0].PublicKey != abRuntimePeerPub() || !slices.Equal(d.routes, want) {
		t.Fatal("endpoint withdrawal retained the endpoint or changed peer identity or routes")
	}
	peers := r.AuthorizedPeers()
	if len(peers) != 1 || !peers[0].MayInitiateEcho || !f.isOpen() || !i.Status().GateOpen || i.Status().LeaseExpiresUnixS != 4300 || r.Status().Seq != 2 || r.Status().PolicyRevision != 7 {
		t.Fatal("endpoint withdrawal failed to preserve authority and lease at the new sequence")
	}
}
