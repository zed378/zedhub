package abuse

import (
	"context"
	"crypto/tls"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB03_AB12_Netmap_WithdrawOneOfTwoEchoGrants(t *testing.T) {
	h := newEnrollGapHarness(t, "100.64.224.0/26", 3600)
	h.clock.Advance(time.Since(h.clock.Now()))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	hub, err := netmap.NewHub(netmap.HubConfig{Repo: h.repo, HistoryEpoch: 524, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates: []tls.Certificate{h.pki.serverCert}, ChallengeHandler: h.handler, NetmapStreamer: hub,
	})
	h.addr = ln.Addr().String()
	client := dialControlRawConn(t, h.addr, h.pki)
	network := h.netA.NetworkID
	var nodes [2]struct {
		id       store.ID
		identity *keys.Identity
		self     *controlv1.SelfNode
		stream   controlv1.ControlService_ConnectClient
		wiring   *daemon.Wiring
		filter   abRuntimeFilter
		disk     abRuntimeStore
		digest   [32]byte
	}
	for i := range nodes {
		n := &nodes[i]
		n.identity, err = keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		_, credential := h.issueKey(t, network, false, time.Hour)
		n.self, err = h.enrollRPC(t, n.identity, network, credential, []byte{224, byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		n.id, err = store.ParseID(n.self.GetNodeId())
		if err != nil {
			t.Fatal(err)
		}
	}
	now := h.clock.Now().Unix()
	for i := range nodes {
		createNetmapTestGrant(t, h.repo, network, nodes[i].id, nodes[1-i].id, now)
	}
	for i := range nodes {
		n := &nodes[i]
		pub := n.identity.PublicKeys()
		n.disk.rec = &state.Record{
			NetworkID: network.String(), RecipientNodeID: n.id.String(), ControllerOrigin: "https://controller.test",
			MachinePublicKey: pub.Machine, NodePublicKey: pub.Node,
		}
		n.wiring, err = daemon.Compose(daemon.Inputs{
			Identity: n.identity, ControllerID: "controller.test",
			Installation: install.Config{
				Local:            admission.LocalIdentity{NetworkID: network.String(), NodeID: n.id.String(), NodePublicKey: pub.Node},
				ControllerOrigin: "https://controller.test", Enrolled: true, ListenPort: 51820,
				Filter: &n.filter, Dataplane: &abRuntimeDataplane{}, StateStore: &n.disk,
			},
			Transport: agentctl.ClientConfig{ControllerURL: "https://controller.test", RootCAs: h.pki.caPool},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.wiring.Installer.Start(ctx, pub.Machine); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := n.wiring.Installer.Down(cleanup); err != nil {
				t.Error(err)
			}
		})
		n.stream = recoverySubscribe(t, ctx, client, n.identity, network, n.id)
		initial := receiveDeltaReconnectEnvelope(t, n.stream)
		if err := n.wiring.Receiver.HandleNetmap(ctx, initial); err != nil {
			t.Fatal(err)
		}
		peers := n.wiring.Receiver.AuthorizedPeers()
		if len(peers) != 1 || !peers[0].MayInitiateEcho || n.wiring.Receiver.Status().InboundGrantCount != 1 {
			t.Fatalf("node %d did not install both directions", i)
		}
		n.digest = n.disk.rec.CommittedInstall.AuthDigest
	}

	if err := h.repo.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
		NetworkID: network, SourceNodeID: nodes[1].id, DestNodeID: nodes[0].id, NowUnix: now + 1,
		Audit: store.AuditInput{Actor: "test", Action: "grant.delete", TargetType: "echo_grant", Outcome: "success", MetadataJSON: "{}", OccurredAt: now + 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range nodes {
		n, other := &nodes[i], &nodes[1-i]
		update := receiveDeltaReconnectEnvelope(t, n.stream)
		if update.GetDelta() == nil || len(update.GetDelta().GetRemovePeerIds()) != 0 || update.GetPolicyRevision() <= n.wiring.Receiver.Status().PolicyRevision {
			t.Fatalf("node %d expected a higher-revision delta retaining the peer", i)
		}
		if err := n.wiring.Receiver.HandleNetmap(ctx, update); err != nil {
			t.Fatal(err)
		}
		assertDeltaReconnectView(t, i, n.wiring, &n.filter, other.id.String(), update)
		peers := n.wiring.Receiver.AuthorizedPeers()
		if len(peers) != 1 || peers[0].NodePublicKey != other.identity.PublicKeys().Node || len(other.self.GetAddresses()) != 2 {
			t.Fatalf("node %d lost the enrolled peer binding", i)
		}
		for _, address := range other.self.GetAddresses() {
			prefix := netip.MustParsePrefix(address)
			if !prefix.IsSingleIP() || !slices.Contains(peers[0].Addresses, prefix.Addr()) {
				t.Errorf("node %d did not retain the assigned host address", i)
			}
		}
		if got := n.disk.rec.CommittedInstall.AuthDigest; got == n.digest || got == [32]byte{} {
			t.Errorf("node %d did not persist the authorization change", i)
		}
	}
}
