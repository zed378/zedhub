package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"reflect"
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
	"google.golang.org/protobuf/proto"
)

// AB-10/12/13: a new hub must reset stream sequence without resetting policy
// authority, accepting old-epoch replay, or making control loss close a valid
// gate. SQLite, TLS/auth, hub, receiver, production view adapter and installer
// are real; host operations and protected agent storage are fake. This is not
// a controller executable restart or evidence of WireGuard packet continuity.
func TestAB10_AB12_AB13_Netmap_ControllerEpochRestart(t *testing.T) {
	t.Run("one_subscriber", func(t *testing.T) { testControllerEpochRestart(t, 1) })
	t.Run("two_subscribers_same_serve_base", func(t *testing.T) { testControllerEpochRestart(t, 2) })
}

func testControllerEpochRestart(t *testing.T, subscriberCount int) {
	t.Helper()
	h := newEnrollGapHarness(t, "100.64.180.0/24", 3600)
	h.clock.Advance(time.Since(h.clock.Now()))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := func() (*controllernetmap.Hub, *transport.Server, controlv1.ControlServiceClient, uint64) {
		t.Helper()
		epoch, err := h.repo.NextHistoryEpoch(ctx)
		if err != nil || epoch == 0 {
			t.Fatalf("allocate nonzero history epoch: epoch=%d err=%v", epoch, err)
		}
		hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
			Repo: h.repo, HistoryEpoch: epoch, Now: h.clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		server, ln := startABServer(t, transport.ServerConfig{
			Certificates:     []tls.Certificate{h.pki.serverCert},
			ChallengeHandler: h.handler, NetmapStreamer: hub,
		})
		return hub, server, dialControlRawConn(t, ln.Addr().String(), h.pki), epoch
	}
	hub, server, client, firstEpoch := start()

	type member struct {
		identity               *keys.Identity
		node                   store.ID
		wiring                 *daemon.Wiring
		filter                 *abRuntimeFilter
		clock                  *abRuntimeClock
		stream                 controlv1.ControlService_ConnectClient
		initial, before, fresh *controlv1.NetmapEnvelope
	}
	var members [2]member
	for i := range members {
		m := &members[i]
		var err error
		m.identity, err = keys.Generate()
		if err != nil {
			t.Fatal("generate synthetic identity")
		}
		_, credential := h.issueKey(t, h.netA.NetworkID, false, time.Hour)
		self, err := h.enrollRPC(t, m.identity, h.netA.NetworkID, credential, []byte{180, byte(i)})
		if err != nil {
			t.Fatalf("enroll member %d: %v", i, err)
		}
		m.node, err = store.ParseID(self.GetNodeId())
		if err != nil {
			t.Fatal(err)
		}
	}
	// ADR-029: enrollment and the A->B grant determine visibility, independent
	// of subscription count. In the one-subscriber case B never subscribes;
	// A still learns B and is the only member allowed to initiate echo.
	active := members[:subscriberCount]
	var lastEpoch uint64
	for i := range active {
		m := &active[i]
		pub := m.identity.PublicKeys()
		m.filter = &abRuntimeFilter{}
		// ADR-045: only the installer's clock advances for deterministic gate
		// expiry checks; Compose retains the production receiver/view adapter.
		m.clock = newABRuntimeClock(h.clock.Now().Unix())
		wiring, err := daemon.Compose(daemon.Inputs{
			Identity: m.identity, ControllerID: "controller.test",
			Installation: install.Config{
				Local:            admission.LocalIdentity{NetworkID: h.netA.NetworkID.String(), NodeID: m.node.String(), NodePublicKey: pub.Node},
				ControllerOrigin: "https://controller.test", Enrolled: true, ListenPort: 51820,
				Filter: m.filter, Dataplane: &abRuntimeDataplane{}, Clock: m.clock,
				StateStore: &abRuntimeStore{rec: &state.Record{
					NetworkID: h.netA.NetworkID.String(), RecipientNodeID: m.node.String(),
					MachinePublicKey: pub.Machine, NodePublicKey: pub.Node, ControllerOrigin: "https://controller.test",
				}},
			},
			Transport: agentctl.ClientConfig{ControllerURL: "https://controller.test", RootCAs: h.pki.caPool},
		})
		if err != nil {
			t.Fatalf("compose member %d: %v", i, err)
		}
		m.wiring = wiring
		if err := m.wiring.Installer.Start(ctx, pub.Machine); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanupCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			if err := m.wiring.Installer.Down(cleanupCtx); err != nil {
				t.Errorf("installer cleanup: %v", err)
			}
		})
		m.stream = recoverySubscribe(t, ctx, client, m.identity, h.netA.NetworkID, m.node)
		m.initial = receiveDeltaReconnectEnvelope(t, m.stream)
		wantEpoch := firstEpoch<<32 | uint64(i+1)
		if m.initial.GetSnapshot() == nil || m.initial.GetHistoryEpoch() != wantEpoch ||
			m.initial.GetHistoryEpoch() <= lastEpoch || m.initial.GetSeq() != 1 || len(m.initial.GetSnapshot().GetPeers()) != 0 {
			t.Fatalf("member %d: first epoch=%d want=%d seq=%d peers=%d; ADR-114 requires a subscription counter within the serve base", i,
				m.initial.GetHistoryEpoch(), wantEpoch, m.initial.GetSeq(), len(m.initial.GetSnapshot().GetPeers()))
		}
		lastEpoch = m.initial.GetHistoryEpoch()
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.initial); err != nil {
			t.Fatal(err)
		}
	}
	createNetmapTestGrant(t, h.repo, h.netA.NetworkID, members[0].node, members[1].node, h.clock.Now().Unix())
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range active {
		m := &active[i]
		m.before = receiveDeltaReconnectEnvelope(t, m.stream)
		if m.before.GetDelta() == nil || m.before.GetHistoryEpoch() != m.initial.GetHistoryEpoch() || m.before.GetSeq() != 2 ||
			m.before.GetPolicyRevision() <= m.initial.GetPolicyRevision() {
			t.Fatalf("member %d: missing higher-revision delta before restart", i)
		}
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.before); err != nil {
			t.Fatal(err)
		}
		assertDeltaReconnectView(t, i, m.wiring, m.filter, members[1-i].node.String(), m.before)
	}
	// Same-server resubscription needs the previous stream closed first (one
	// active stream per node, ADR-046); hub-level epoch uniqueness per
	// subscription is covered in internal/controller/netmap.
	stopServer := func(s *transport.Server) {
		t.Helper()
		stopCtx, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		if err := s.Shutdown(stopCtx); err != nil {
			t.Fatalf("stop controller transport: %v", err)
		}
	}
	stopServer(server)
	for i := range active {
		m := &active[i]
		if msg, err := m.stream.Recv(); err == nil || msg != nil {
			t.Fatalf("member %d: stopped controller still delivered data", i)
		}
		if !m.wiring.Receiver.CheckLease(ctx) || !m.wiring.Installer.Status().GateOpen || !m.filter.isOpen() {
			t.Fatalf("member %d: controller shutdown closed a leased gate", i)
		}
	}
	_, server, client, secondEpoch := start()
	if secondEpoch <= firstEpoch {
		t.Fatalf("restart epoch %d did not advance beyond %d", secondEpoch, firstEpoch)
	}
	for i := range active {
		m := &active[i]
		m.stream = recoverySubscribe(t, ctx, client, m.identity, h.netA.NetworkID, m.node)
		m.fresh = receiveDeltaReconnectEnvelope(t, m.stream)
		wantEpoch := secondEpoch<<32 | uint64(i+1)
		if m.fresh.GetSnapshot() == nil || m.fresh.GetHistoryEpoch() != wantEpoch || m.fresh.GetHistoryEpoch() <= lastEpoch ||
			m.fresh.GetSeq() != 1 || m.fresh.GetBaseSeq() != 0 || m.fresh.GetPolicyRevision() != m.before.GetPolicyRevision() {
			t.Fatalf("member %d: restart did not preserve revision and reset stream sequence", i)
		}
		lastEpoch = m.fresh.GetHistoryEpoch()
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.fresh); err != nil {
			t.Fatalf("member %d: higher-epoch fresh snapshot rejected: %v", i, err)
		}
		assertDeltaReconnectView(t, i, m.wiring, m.filter, members[1-i].node.String(), m.fresh)
		if got := m.wiring.Receiver.Status(); got.RevisionFloor != m.before.GetPolicyRevision() {
			t.Fatalf("member %d: revision floor lost across controller restart", i)
		}
		// AB-10: use a current valid snapshot so the lower epoch is the only
		// replay defect; a higher revision must not legitimize that epoch.
		// AB-12: rejection invalidates the local peer directory until a fresh
		// snapshot, while preserving the installed generation and leased gate.
		installedBeforeReplay := m.wiring.Installer.Status()
		for _, higherRevision := range []bool{false, true} {
			replay := proto.Clone(m.fresh).(*controlv1.NetmapEnvelope)
			replay.HistoryEpoch = m.initial.GetHistoryEpoch()
			if higherRevision {
				replay.PolicyRevision++
			}
			before := m.wiring.Receiver.Status()
			if err := m.wiring.Receiver.HandleNetmap(ctx, replay); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
				t.Fatalf("member %d: older epoch replay accepted or wrong rejection: %v", i, err)
			}
			if got := m.wiring.Receiver.Status(); got != before {
				t.Fatalf("member %d: rejected replay changed installed synchronization state", i)
			}
			if len(m.wiring.Receiver.AuthorizedPeers()) != 0 {
				t.Fatalf("member %d: rejected epoch replay left the peer directory visible", i)
			}
			if got := m.wiring.Installer.Status(); !reflect.DeepEqual(got, installedBeforeReplay) || !m.filter.isOpen() {
				t.Fatalf("member %d: rejected epoch replay changed the installed generation or gate", i)
			}
		}
		beforeDeltaReplay := m.wiring.Receiver.Status()
		if err := m.wiring.Receiver.HandleNetmap(ctx, m.before); !errors.Is(err, agentnetmap.ErrSequenceDivergence) {
			t.Fatalf("member %d: pre-restart delta replay accepted: %v", i, err)
		}
		if got := m.wiring.Receiver.Status(); got != beforeDeltaReplay || len(m.wiring.Receiver.AuthorizedPeers()) != 0 {
			t.Fatalf("member %d: rejected delta replay changed synchronization state or disclosed peers", i)
		}
		if got := m.wiring.Installer.Status(); !reflect.DeepEqual(got, installedBeforeReplay) || !m.filter.isOpen() {
			t.Fatalf("member %d: rejected delta replay changed the installed generation or gate", i)
		}
	}
	stopServer(server)
	for i := range active {
		m := &active[i]
		if msg, err := m.stream.Recv(); err == nil || msg != nil {
			t.Fatalf("member %d: second controller shutdown did not end stream", i)
		}
		// ADR-045/051: a disconnected controller neither closes a still-valid
		// gate nor extends it past the installed snapshot's lease deadline.
		remaining := time.Unix(m.fresh.GetLeaseExpiresUnixS(), 0).Sub(m.clock.NowWall())
		if remaining <= time.Second {
			t.Fatal("fixture has no positive offline lease")
		}
		m.clock.advance(remaining - time.Second)
		if open, err := m.wiring.Installer.CheckLease(ctx); err != nil || !open || !m.filter.isOpen() {
			t.Fatalf("member %d: gate closed before offline lease expiry: %v", i, err)
		}
		m.clock.advance(time.Second)
		if open, err := m.wiring.Installer.CheckLease(ctx); err != nil || open || m.filter.isOpen() || m.wiring.Installer.Status().GateOpen {
			t.Fatalf("member %d: offline lease expiry left gate open: %v", i, err)
		}
	}
}
