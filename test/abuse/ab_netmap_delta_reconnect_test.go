package abuse

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/daemon"
	"github.com/zed378/zedhub/internal/agent/install"
	"github.com/zed378/zedhub/internal/agent/keys"
	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/agent/state"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// AB-10/12/13: exercise the production view adapter, not a permissive applier
// that would hide delta lease metadata errors (U166). Only host operations and
// protected agent storage are fake; SQLite, enrollment, TLS, auth and the hub
// are real. This does not establish kernel filtering or packet continuity.
func TestAB10_AB12_AB13_Netmap_DeltaThenReconnect(t *testing.T) {
	h := newEnrollGapHarness(t, "100.64.168.0/24", 3600)
	// Compose uses the receiver's real clock. Align synthetic controller time
	// before enrollment so generated leases are valid without changing the wire.
	h.clock.Advance(time.Since(h.clock.Now()))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
		Repo: h.repo, HistoryEpoch: 168, Now: h.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{h.pki.serverCert},
		ChallengeHandler: h.handler, NetmapStreamer: hub,
	})
	h.addr = ln.Addr().String()
	client := dialControlRawConn(t, h.addr, h.pki)

	type member struct {
		identity *keys.Identity
		node     store.ID
		wiring   *daemon.Wiring
		filter   *abRuntimeFilter
		stream   controlv1.ControlService_ConnectClient
		cancel   context.CancelFunc
		initial  *controlv1.NetmapEnvelope
		delta    *controlv1.NetmapEnvelope
	}
	var members [2]member
	for index := range members {
		m := &members[index]
		m.identity, err = keys.Generate()
		if err != nil {
			t.Fatal("generate synthetic identity")
		}
		_, credential := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
		self, enrollErr := h.enrollRPC(t, m.identity, h.netA.NetworkID, credential, []byte{168, byte(index)})
		if enrollErr != nil {
			t.Fatalf("enroll member %d: %v", index, enrollErr)
		}
		m.node, err = store.ParseID(self.GetNodeId())
		if err != nil {
			t.Fatal(err)
		}
	}
	for index := range members {
		m := &members[index]
		pub := m.identity.PublicKeys()
		m.filter = &abRuntimeFilter{}
		// ADR-108: the fake store starts with enrollment's initial record;
		// it grants no traffic or revision authority from disk (ADR-057).
		agentStore := &abRuntimeStore{rec: &state.Record{
			NetworkID: h.netA.NetworkID.String(), RecipientNodeID: m.node.String(),
			MachinePublicKey: pub.Machine, NodePublicKey: pub.Node,
			ControllerOrigin: "https://controller.test",
		}}
		m.wiring, err = daemon.Compose(daemon.Inputs{
			Identity: m.identity, ControllerID: "controller.test",
			Installation: install.Config{
				Local: admission.LocalIdentity{
					NetworkID: h.netA.NetworkID.String(), NodeID: m.node.String(), NodePublicKey: pub.Node,
				},
				ControllerOrigin: "https://controller.test", Enrolled: true, ListenPort: 51820,
				Filter: m.filter, Dataplane: &abRuntimeDataplane{}, StateStore: agentStore,
			},
			Transport: agentctl.ClientConfig{ControllerURL: "https://controller.test", RootCAs: h.pki.caPool},
		})
		if err != nil {
			t.Fatalf("compose member %d: %v", index, err)
		}
		if err := m.wiring.Installer.Start(ctx, pub.Machine); err != nil {
			t.Fatalf("start member %d: %v", index, err)
		}
		t.Cleanup(func() {
			cleanupCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := m.wiring.Installer.Down(cleanupCtx); err != nil {
				t.Errorf("installer cleanup: %v", err)
			}
		})
		streamCtx, stop := context.WithCancel(ctx)
		m.cancel = stop
		defer stop()
		m.stream = recoverySubscribe(t, streamCtx, client, m.identity, h.netA.NetworkID, m.node)
		m.initial = receiveDeltaReconnectEnvelope(t, m.stream)
		if m.initial.GetSnapshot() == nil || len(m.initial.GetSnapshot().GetPeers()) != 0 {
			t.Fatalf("member %d: initial snapshot disclosed peers without a grant", index)
		}
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.initial); err != nil {
			t.Fatalf("member %d initial install: %v", index, err)
		}
		if !m.wiring.Installer.Status().GateOpen || !m.filter.isOpen() {
			t.Fatalf("member %d initial deny-only gate not open", index)
		}
	}

	// Both subscriptions have delivered their initial snapshots before the
	// transaction commits. Poll explicitly so no background schedule is assumed.
	createNetmapTestGrant(t, h.repo, h.netA.NetworkID, members[0].node, members[1].node, h.clock.Now().Unix())
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	for index := range members {
		m := &members[index]
		m.delta = receiveDeltaReconnectEnvelope(t, m.stream)
		if m.delta.GetDelta() == nil || m.delta.GetBaseSeq() != m.initial.GetSeq() ||
			m.delta.GetSeq() != m.initial.GetSeq()+1 || m.delta.GetPolicyRevision() <= m.initial.GetPolicyRevision() {
			t.Fatalf("member %d: grant did not emit a consecutive higher-revision delta", index)
		}
		if m.delta.GetLeaseIssuedUnixS() != 0 || m.delta.GetLeaseExpiresUnixS() != 0 {
			t.Errorf("U166 member %d: controller delta carried lease timestamps", index)
		}
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.delta); err != nil {
			t.Errorf("U166 member %d: real delta admission failed: %v", index, err)
		}
		assertDeltaReconnectView(t, index, m.wiring, m.filter, members[1-index].node.String(), m.delta)
		if got := m.wiring.Receiver.Status(); got.LeaseIssuedUnixS != m.initial.GetLeaseIssuedUnixS() || got.LeaseExpiresUnixS != m.initial.GetLeaseExpiresUnixS() {
			t.Errorf("U166 member %d: delta changed installed snapshot lease", index)
		}
	}

	for index := range members {
		m := &members[index]
		m.cancel()
		if _, err := m.stream.Recv(); err == nil {
			t.Fatalf("member %d: dropped stream remained readable", index)
		}
		if !m.wiring.Receiver.CheckLease(ctx) || !m.wiring.Installer.Status().GateOpen || !m.filter.isOpen() {
			t.Errorf("member %d: transport loss closed the valid installed gate", index)
		}
		streamCtx, stop := context.WithCancel(ctx)
		defer stop()
		stream := recoverySubscribe(t, streamCtx, client, m.identity, h.netA.NetworkID, m.node)
		fresh := receiveDeltaReconnectEnvelope(t, stream)
		if fresh.GetSnapshot() == nil || fresh.GetPolicyRevision() != m.delta.GetPolicyRevision() {
			t.Fatalf("U167 member %d: reconnect did not send current complete snapshot", index)
		}
		if err := m.wiring.Receiver.HandleNetmap(ctx, fresh); err != nil {
			t.Errorf("U167 member %d: same-controller reconnect rejected (epoch=%d seq=%d): %v", index, fresh.GetHistoryEpoch(), fresh.GetSeq(), err)
		}
		assertDeltaReconnectView(t, index, m.wiring, m.filter, members[1-index].node.String(), fresh)
	}
}

func receiveDeltaReconnectEnvelope(t *testing.T, stream controlv1.ControlService_ConnectClient) *controlv1.NetmapEnvelope {
	t.Helper()
	msg, err := stream.Recv()
	if err != nil {
		t.Fatalf("receive bounded netmap stream: %v", err)
	}
	if msg.GetNetmap() == nil {
		t.Fatal("stream did not deliver a netmap envelope")
	}
	return msg.GetNetmap()
}

func assertDeltaReconnectView(t *testing.T, index int, wiring *daemon.Wiring, host *abRuntimeFilter, peerID string, env *controlv1.NetmapEnvelope) {
	t.Helper()
	status := wiring.Receiver.Status()
	if !status.HasInstalled || status.HistoryEpoch != env.GetHistoryEpoch() || status.Seq != env.GetSeq() || status.PolicyRevision != env.GetPolicyRevision() {
		t.Errorf("member %d: receiver did not converge to delivered generation", index)
	}
	peers := wiring.Receiver.AuthorizedPeers()
	if len(peers) != 1 || peers[0].NodeID != peerID || len(peers[0].Addresses) != 2 || peers[0].MayInitiateEcho != (index == 0) {
		t.Errorf("member %d: installed minimal reciprocal view or directional echo permission is wrong", index)
	}
	if status.InboundGrantCount != index {
		t.Errorf("member %d: inbound grants=%d, want %d", index, status.InboundGrantCount, index)
	}
	installed := wiring.Installer.Status()
	if !installed.GateOpen || !host.isOpen() || installed.ActiveEpoch != env.GetHistoryEpoch() || installed.ActiveSeq != env.GetSeq() || installed.ActivePolicyRevision != env.GetPolicyRevision() {
		t.Errorf("member %d: installer did not converge with an open gate", index)
	}
}

var _ agentnetmap.ViewApplier = (*restartFakeInstaller)(nil)
