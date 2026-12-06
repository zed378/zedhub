package abuse

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	agentnetmap "github.com/zed378/zedhub/internal/agent/netmap"
	controllernetmap "github.com/zed378/zedhub/internal/controller/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

type restartFakeInstaller struct {
	gateOpen bool
	views    []agentnetmap.CandidateView
}

func (i *restartFakeInstaller) ApplyView(_ context.Context, view agentnetmap.CandidateView) error {
	i.views = append(i.views, view)
	i.gateOpen = true
	return nil
}

func (i *restartFakeInstaller) OnIntegrityError(_ context.Context, _ error) {
	i.gateOpen = false
}

func startRestartController(
	t *testing.T,
	repo store.Repository,
	clock *testFakeClock,
	pki abPKI,
	epoch uint64,
) (controlv1.ControlServiceClient, func()) {
	t.Helper()
	hub, err := controllernetmap.NewHub(controllernetmap.HubConfig{
		Repo: repo, HistoryEpoch: epoch, Now: clock.Now,
	})
	if err != nil {
		t.Fatalf("NewHub(epoch=%d): %v", epoch, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := transport.NewServer(transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(""),
		NetmapStreamer:   hub,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	serveCtx, cancelServe := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(serveCtx, ln) }()
	conn, client := dialABControlClient(t, ln.Addr().String(), pki.caPool, "controller.test")

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			_ = conn.Close()
			shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancelShutdown()
			_ = srv.Shutdown(shutdownCtx)
			cancelServe()
			_ = ln.Close()
			if err := <-serveDone; err != nil {
				t.Errorf("controller Serve exit: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return client, stop
}

func newRestartReceiver(t *testing.T, clock *testFakeClock, applier *restartFakeInstaller, snapshot *controlv1.NetmapEnvelope, floor uint64) *agentnetmap.Receiver {
	t.Helper()
	var selfKey [controlproto.WireGuardPublicKeySize]byte
	copy(selfKey[:], snapshot.GetSnapshot().GetSelf().GetNodePublicKey())
	receiver, err := agentnetmap.NewReceiver(agentnetmap.ReceiverConfig{
		NetworkID:            snapshot.GetNetworkId(),
		NodeID:               snapshot.GetRecipientNodeId(),
		SelfNodePubKey:       selfKey,
		InitialRevisionFloor: floor,
		Applier:              applier,
		MonoNow:              clock.Now,
		WallNow:              clock.Now,
	})
	if err != nil {
		t.Fatalf("NewReceiver: %v", err)
	}
	return receiver
}

func TestAB10_AB12_AB13_Netmap_ControllerRestartContinuity(t *testing.T) {
	repo, networkID, h := openNetmapTestStore(t)
	nodeA := enrollNetmapTestNode(t, repo, h, networkID, "restart-a", 2)
	nodeB := enrollNetmapTestNode(t, repo, h, networkID, "restart-b", 3)
	pki := newSyntheticPKI(t, "controller.test")

	// ADR-114: the controller start base is the high 32 bits; the first subscription is 1.
	const firstBase, restartedBase = 201, 202
	const firstEpoch, restartedEpoch = firstBase<<32 | 1, restartedBase<<32 | 1
	client1, stopController1 := startRestartController(t, repo, h.clock, pki, firstBase)
	streamCtx1, cancelStream1 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStream1()
	stream1 := startNetmapStream(t, client1, networkID, nodeA, streamCtx1)
	initialMsg, err := stream1.Recv()
	if err != nil {
		t.Fatalf("initial snapshot receive: %v", err)
	}
	initial := proto.Clone(initialMsg.GetNetmap()).(*controlv1.NetmapEnvelope)
	if initial.GetHistoryEpoch() != firstEpoch || initial.GetSnapshot() == nil {
		t.Fatalf("initial controller view = epoch %d, snapshot=%t", initial.GetHistoryEpoch(), initial.GetSnapshot() != nil)
	}
	initialInstaller := &restartFakeInstaller{}
	receiver := newRestartReceiver(t, h.clock, initialInstaller, initial, 0)
	if err := receiver.HandleNetmap(context.Background(), initial); err != nil {
		t.Fatalf("install initial snapshot: %v", err)
	}
	if !initialInstaller.gateOpen || receiver.Status().HistoryEpoch != firstEpoch {
		t.Fatalf("initial snapshot not installed: gate=%t status=%+v", initialInstaller.gateOpen, receiver.Status())
	}

	createNetmapTestGrant(t, repo, networkID, nodeA, nodeB, h.clock.Now().Unix()+1)
	cancelStream1()
	stopController1()
	if !receiver.CheckLease(context.Background()) || !initialInstaller.gateOpen {
		t.Fatal("valid installed view lost authority during controller restart")
	}
	h.clock.Advance(10 * time.Minute)
	if !receiver.CheckLease(context.Background()) || !initialInstaller.gateOpen {
		t.Fatal("installed view did not remain usable within its offline lease")
	}

	client2, stopController2 := startRestartController(t, repo, h.clock, pki, restartedBase)
	streamCtx2, cancelStream2 := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStream2()
	stream2 := startNetmapStream(t, client2, networkID, nodeA, streamCtx2)
	restartMsg, err := stream2.Recv()
	if err != nil {
		t.Fatalf("restart snapshot receive: %v", err)
	}
	restarted := proto.Clone(restartMsg.GetNetmap()).(*controlv1.NetmapEnvelope)
	if restarted.GetSnapshot() == nil || restarted.GetHistoryEpoch() != restartedEpoch || restarted.GetSeq() != 1 {
		t.Fatalf("restart did not send fresh snapshot: epoch=%d seq=%d snapshot=%t", restarted.GetHistoryEpoch(), restarted.GetSeq(), restarted.GetSnapshot() != nil)
	}
	if restarted.GetPolicyRevision() <= initial.GetPolicyRevision() {
		t.Fatalf("restart revision=%d did not advance beyond initial revision=%d", restarted.GetPolicyRevision(), initial.GetPolicyRevision())
	}
	if len(restarted.GetSnapshot().GetPeers()) != 1 || restarted.GetSnapshot().GetPeers()[0].GetNodeId() != nodeB.String() {
		t.Fatal("restart snapshot did not reflect the committed authorized peer view")
	}
	if err := receiver.HandleNetmap(context.Background(), restarted); err != nil {
		t.Fatalf("install restart snapshot: %v", err)
	}
	if !initialInstaller.gateOpen || receiver.Status().HistoryEpoch != restartedEpoch || receiver.Status().PolicyRevision != restarted.GetPolicyRevision() {
		t.Fatalf("restart snapshot not installed: gate=%t status=%+v", initialInstaller.gateOpen, receiver.Status())
	}

	// A protected revision floor must reject an old controller snapshot even if
	// that snapshot was valid when it was first received.
	replayInstaller := &restartFakeInstaller{}
	replayReceiver := newRestartReceiver(t, h.clock, replayInstaller, initial, initial.GetPolicyRevision())
	if err := replayReceiver.HandleNetmap(context.Background(), initial); err != nil {
		t.Fatalf("replay receiver initial snapshot: %v", err)
	}
	if err := replayReceiver.HandleNetmap(context.Background(), restarted); err != nil {
		t.Fatalf("replay receiver restart snapshot: %v", err)
	}
	if err := replayReceiver.HandleNetmap(context.Background(), initial); !errors.Is(err, agentnetmap.ErrPolicyRevisionConflict) {
		t.Errorf("lower revision after restart error=%v, want ErrPolicyRevisionConflict", err)
	}
	if got := replayReceiver.Status(); got.HistoryEpoch != restartedEpoch || got.PolicyRevision != restarted.GetPolicyRevision() {
		t.Errorf("lower revision changed installed view: %+v", got)
	}

	// Even a higher policy revision cannot make an older history epoch current.
	olderEpoch := proto.Clone(restarted).(*controlv1.NetmapEnvelope)
	olderEpoch.HistoryEpoch = firstEpoch
	olderEpoch.PolicyRevision = restarted.GetPolicyRevision() + 1
	appliedBefore := len(replayInstaller.views)
	err = replayReceiver.HandleNetmap(context.Background(), olderEpoch)
	if err == nil {
		t.Errorf("accepted snapshot from older history epoch %d after epoch %d", firstEpoch, restartedEpoch)
	}
	if got := replayReceiver.Status(); len(replayInstaller.views) != appliedBefore || got.HistoryEpoch != restartedEpoch {
		t.Errorf("older epoch changed installed view: applied=%d status=%+v", len(replayInstaller.views)-appliedBefore, got)
	}

	cancelStream2()
	stopController2()
	if !receiver.CheckLease(context.Background()) || !initialInstaller.gateOpen {
		t.Fatal("valid view lost authority before the offline lease expired")
	}
	remaining := time.Duration(restarted.GetLeaseExpiresUnixS()-h.clock.Now().Unix()) * time.Second
	if remaining <= time.Second {
		t.Fatalf("restart lease has insufficient test window remaining: %s", remaining)
	}
	h.clock.Advance(remaining - time.Second)
	if !receiver.CheckLease(context.Background()) || !initialInstaller.gateOpen {
		t.Fatal("view lost authority before its monotonic lease deadline")
	}
	h.clock.Advance(time.Second)
	if receiver.CheckLease(context.Background()) || initialInstaller.gateOpen {
		t.Fatalf("controller outage beyond lease retained authority: status=%+v gate=%t", receiver.Status(), initialInstaller.gateOpen)
	}
}
