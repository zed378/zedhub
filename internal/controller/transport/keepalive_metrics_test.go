package transport

import (
	"bytes"
	"context"
	"errors"
	"log"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

const (
	metricsNetworkID = "11111111-1111-4111-8111-111111111111"
	metricsNodeID    = "22222222-2222-4222-8222-222222222222"
)

func keepaliveMessage() *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}}
}

func metricsNetmap(seq uint64) *controlv1.NetmapEnvelope {
	return &controlv1.NetmapEnvelope{
		ProtocolMajor: 1, NetworkId: metricsNetworkID, RecipientNodeId: metricsNodeID,
		HistoryEpoch: 1, Seq: seq, PolicyRevision: 1,
		Payload: &controlv1.NetmapEnvelope_Snapshot{Snapshot: &controlv1.NetmapSnapshot{
			Self: &controlv1.SelfNode{
				NodeId: metricsNodeID, NetworkId: metricsNetworkID,
				LifecycleState: controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
				NodePublicKey:  make([]byte, 32), Addresses: []string{"100.64.0.1/32"},
			},
		}},
	}
}

// ADR-139/AB-26: only a completed keepalive write counts as sent.
func TestAB26_KeepaliveSentCountsOnlySuccessfulKeepaliveWrites(t *testing.T) {
	t.Run("keepalive", func(t *testing.T) {
		adm := NewAdmissionController(nil)
		svc := &controlService{admission: adm, writeDeadline: time.Minute}
		if err := svc.sendWithDeadline(t.Context(), &stalledWriteStream{exited: make(chan struct{})}, keepaliveMessage()); err != nil {
			t.Fatal(err)
		}
		if got := adm.Snapshot().KeepaliveSent; got != 1 {
			t.Fatalf("KeepaliveSent = %d, want 1", got)
		}
	})
	t.Run("other message", func(t *testing.T) {
		adm := NewAdmissionController(nil)
		svc := &controlService{admission: adm, writeDeadline: time.Minute}
		if err := svc.sendWithDeadline(t.Context(), &stalledWriteStream{exited: make(chan struct{})}, helloResponse()); err != nil {
			t.Fatal(err)
		}
		if got := adm.Snapshot().KeepaliveSent; got != 0 {
			t.Fatalf("KeepaliveSent = %d after a hello, want 0", got)
		}
	})
	t.Run("failed write", func(t *testing.T) {
		adm := NewAdmissionController(nil)
		svc := &controlService{admission: adm, writeDeadline: time.Minute}
		stream := &stalledWriteStream{exited: make(chan struct{}), err: errors.New("write failed")}
		if err := svc.sendWithDeadline(t.Context(), stream, keepaliveMessage()); err == nil {
			t.Fatal("failed write reported success")
		}
		if got := adm.Snapshot().KeepaliveSent; got != 0 {
			t.Fatalf("KeepaliveSent = %d after a failed write, want 0", got)
		}
	})
	t.Run("write deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			adm := NewAdmissionController(nil)
			svc := &controlService{admission: adm, writeDeadline: time.Second}
			release := make(chan struct{})
			if err := svc.sendWithDeadline(t.Context(), &stalledWriteStream{done: release, exited: make(chan struct{})}, keepaliveMessage()); err == nil {
				t.Fatal("stalled write reported success")
			}
			close(release)
			synctest.Wait()
			if got := adm.Snapshot().KeepaliveSent; got != 0 {
				t.Fatalf("KeepaliveSent = %d after a write deadline, want 0", got)
			}
		})
	})
}

// ADR-139/AB-26: queue activity rechecks a due keepalive, but one due keepalive
// is one skip however many rechecks it needs.
func TestAB26_KeepaliveSkipCountsOncePerDueKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		q := newSubscriberQueue(4, controlproto.MaxSubscriberQueueBytes)
		defer q.Close()
		idle := newSendIdleTracker(time.Now)
		idle.Mark()
		for seq := range uint64(3) {
			if err := q.Enqueue(metricsNetmap(seq + 1)); err != nil {
				t.Fatal(err)
			}
		}
		skips := 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			runKeepalive(ctx, q, idle, controlproto.KeepaliveInterval, func() { skips++ })
		}()
		time.Sleep(controlproto.KeepaliveInterval)
		synctest.Wait()
		for range 3 {
			if msg, ok := q.Dequeue(ctx); !ok || msg.GetNetmap() == nil {
				t.Fatal("pending netmap was displaced")
			}
			synctest.Wait()
		}
		if msg, ok := q.Dequeue(ctx); !ok || msg.GetKeepalive() == nil {
			t.Fatal("drained queue did not receive the due keepalive")
		}
		cancel()
		<-done
		if skips != 1 {
			t.Fatalf("skips = %d, want 1 for one due keepalive", skips)
		}
	})
}

// ADR-139: a stream that is ending did not skip a keepalive for queue capacity.
func TestKeepaliveClosedQueueIsNotASkip(t *testing.T) {
	q := newSubscriberQueue(1, controlproto.MaxSubscriberQueueBytes)
	idle := newSendIdleTracker(time.Now)
	idle.Mark()
	q.Close()
	if got := maybeQueueKeepalive(q, idle, time.Now().Add(time.Hour), time.Minute); got != keepaliveNotDue {
		t.Fatalf("outcome = %v, want keepaliveNotDue", got)
	}
}

type metricsChallengeHandler struct{ ChallengeHandler }

func (metricsChallengeHandler) IssueChallenge(context.Context, IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	return &controlv1.MachineChallenge{
		Nonce: make([]byte, controlproto.NonceSize), AttemptId: make([]byte, controlproto.AttemptIDSize),
		ControllerBootEpoch: make([]byte, controlproto.BootEpochSize), ControllerId: "controller-test", SelectedMajor: 1,
	}, nil
}

func (metricsChallengeHandler) VerifyAndConsumeProof(_ context.Context, in VerifyProofInput, _ ProofAdmissionGate) (*AuthenticatedSession, error) {
	return &AuthenticatedSession{StreamID: in.StreamID, NetworkID: metricsNetworkID, NodeID: metricsNodeID}, nil
}

type twoNetmapStreamer struct{}

func (twoNetmapStreamer) StreamNetmap(ctx context.Context, _ *AuthenticatedSession, _ *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error {
	for seq := range uint64(2) {
		if err := sender.Send(metricsNetmap(seq + 1)); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

type gatedNetmapStream struct {
	grpc.ServerStream
	ctx     context.Context
	msgs    chan *controlv1.AgentMessage
	release chan struct{}
}

func (s *gatedNetmapStream) Context() context.Context { return s.ctx }
func (s *gatedNetmapStream) Send(msg *controlv1.ControllerMessage) error {
	if msg.GetNetmap() != nil {
		<-s.release
	}
	return nil
}
func (s *gatedNetmapStream) Recv() (*controlv1.AgentMessage, error) {
	select {
	case m := <-s.msgs:
		return m, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// ADR-139/AB-26: Connect reports a skip behind a slow netmap write, then the
// delivered keepalive; a stream that did not opt in reports neither.
func TestAB26_ConnectReportsKeepaliveCounters(t *testing.T) {
	for _, tc := range []struct {
		name          string
		optIn         bool
		skipped, sent uint64
	}{{"opted in", true, 1, 1}, {"not opted in", false, 0, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				adm := NewAdmissionController(nil)
				svc := &controlService{
					admission: adm, registry: NewStreamRegistry(4, adm),
					challengeHandler: metricsChallengeHandler{}, netmapStreamer: twoNetmapStreamer{},
					handshakeDeadline: controlproto.AuthHandshakeDeadline,
					writeDeadline:     time.Hour,
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				op := controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE
				stream := &gatedNetmapStream{ctx: ctx, msgs: make(chan *controlv1.AgentMessage, 4), release: make(chan struct{})}
				stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
					Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
				}}
				stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
					ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
						MachinePublicKey: make([]byte, 32), Operation: op, NetworkId: metricsNetworkID, NodeId: metricsNodeID,
					},
				}}
				stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Proof{
					Proof: &controlv1.ProveMachineChallengeRequest{
						AttemptId: make([]byte, controlproto.AttemptIDSize), MachinePublicKey: make([]byte, 32),
						Signature: make([]byte, controlproto.Ed25519SignatureSize), SelectedMajor: 1,
						Operation: op, NetworkId: metricsNetworkID, NodeId: metricsNodeID,
					},
				}}
				stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_NetmapRequest{
					NetmapRequest: &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, AcceptsKeepalive: tc.optIn},
				}}
				connectErr := make(chan error, 1)
				go func() { connectErr <- svc.Connect(stream) }()

				time.Sleep(controlproto.KeepaliveInterval)
				synctest.Wait()
				if got := adm.Snapshot(); got.KeepaliveSkipped != tc.skipped || got.KeepaliveSent != 0 {
					t.Fatalf("behind a slow write: skipped=%d sent=%d, want %d and 0", got.KeepaliveSkipped, got.KeepaliveSent, tc.skipped)
				}
				close(stream.release)
				synctest.Wait()
				if got := adm.Snapshot(); got.KeepaliveSkipped != tc.skipped || got.KeepaliveSent != tc.sent {
					t.Fatalf("after recovery: skipped=%d sent=%d, want %d and %d", got.KeepaliveSkipped, got.KeepaliveSent, tc.skipped, tc.sent)
				}
				cancel()
				if err := <-connectErr; err != nil {
					t.Fatalf("Connect: %v", err)
				}
			})
		})
	}
}

// AB-21/ADR-124: the counters are plain totals with no place for a label value,
// and counting emits no log line that could carry stream context.
func TestAB21_KeepaliveCountersCarryNoLabels(t *testing.T) {
	snapshot := reflect.TypeFor[AdmissionSnapshot]()
	for _, name := range []string{"KeepaliveSent", "KeepaliveSkipped"} {
		field, ok := snapshot.FieldByName(name)
		if !ok || field.Type.Kind() != reflect.Uint64 {
			t.Fatalf("%s must be an unlabelled uint64 total", name)
		}
	}
	var captured bytes.Buffer
	restore := captureLog(&captured)
	defer restore()
	adm := NewAdmissionController(nil)
	adm.recordKeepaliveSent()
	adm.recordKeepaliveSkipped()
	if got := adm.Snapshot(); got.KeepaliveSent != 1 || got.KeepaliveSkipped != 1 {
		t.Fatalf("counters = %d, %d; want 1, 1", got.KeepaliveSent, got.KeepaliveSkipped)
	}
	if captured.Len() != 0 {
		t.Fatalf("keepalive counting logged %q", captured.String())
	}
}

func captureLog(w *bytes.Buffer) func() {
	previous := log.Writer()
	log.SetOutput(w)
	return func() { log.SetOutput(previous) }
}
