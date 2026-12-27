package transport

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// AB-05: reconnect churn before authentication must release slots exactly once and
// never evict a live node. Only a verified stream replaces it (ADR-190).
func TestAB05_Netmap_ReconnectStormRegistry(t *testing.T) {
	adm := NewAdmissionController(nil)
	r := NewStreamRegistry(4, adm)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	unbind := r.bindNode("healthy", 1, cancel)
	// Fill the registry once by hand: the storm alone may never reach the limit.
	var held []func()
	for range 4 {
		release, err := r.acquireStream()
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	if _, err := r.acquireStream(); !errors.Is(err, ErrAdmissionExhausted) {
		t.Fatalf("fifth of four streams: %v", err)
	}
	for _, release := range held {
		release()
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Go(func() {
			for j := 0; j < 32; j++ {
				release, err := r.acquireStream()
				if err != nil {
					if !errors.Is(err, ErrAdmissionExhausted) {
						t.Error("unexpected admission error")
					}
					continue
				}
				release()
				release()
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		t.Fatal("storm canceled healthy node")
	}
	metrics := adm.Snapshot()
	if metrics.ActiveStreams != 0 || metrics.PeakStreams > 4 || metrics.StreamCapRejected == 0 {
		t.Fatalf("unexpected stream accounting: %+v", metrics)
	}
	var ended atomic.Int32
	undo := r.bindNode("healthy", 2, func() { ended.Add(1) })
	if ctx.Err() == nil {
		t.Fatal("the previous stream kept running beside its replacement")
	}
	// An old stream cleanup cannot remove the replacement binding (ADR-048).
	unbind()
	if ended.Load() != 0 || !r.RevokeNodeStream("healthy") || ended.Load() != 1 {
		t.Fatal("stale cleanup removed replacement")
	}
	undo()
	if got := adm.Snapshot().StreamReplaced; got != 1 {
		t.Fatalf("%d replaced streams counted, want 1", got)
	}
}

type stalledWriteStream struct {
	grpc.ServerStream
	done   <-chan struct{}
	exited chan struct{}
	err    error
}

type stalledReadStream struct {
	grpc.ServerStream
	ctx  context.Context
	done <-chan struct{}
}

func (s *stalledReadStream) Context() context.Context              { return s.ctx }
func (*stalledReadStream) Send(*controlv1.ControllerMessage) error { return nil }
func (s *stalledReadStream) Recv() (*controlv1.AgentMessage, error) {
	<-s.done
	return nil, io.EOF
}

func (s *stalledWriteStream) Send(*controlv1.ControllerMessage) error {
	if s.done != nil {
		<-s.done
	}
	close(s.exited)
	return s.err
}
func (*stalledWriteStream) Recv() (*controlv1.AgentMessage, error) { return nil, errors.New("unused") }

func helloResponse() *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1}}}
}

// AB-05: a stalled transport write is abandoned at the bound; RPC teardown owns its release.
func TestAB05_Netmap_SlowWriteDeadlineAndRecovery(t *testing.T) {
	adm := NewAdmissionController(nil)
	svc := &controlService{admission: adm, writeDeadline: 10 * time.Millisecond}
	done := make(chan struct{})
	stream := &stalledWriteStream{done: done, exited: make(chan struct{})}
	err := svc.sendWithDeadline(t.Context(), stream, helloResponse())
	close(done)
	select {
	case <-stream.exited:
	case <-time.After(time.Second):
		t.Fatal("write worker failed to stop after transport close")
	}
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("write code=%v", status.Code(err))
	}
	healthy := &stalledWriteStream{exited: make(chan struct{})}
	svc.writeDeadline = controlproto.StreamWriteDeadline
	if err := svc.sendWithDeadline(t.Context(), healthy, helloResponse()); err != nil {
		t.Fatal(err)
	}
	if adm.Snapshot().WriteDeadlineClosed != 1 {
		t.Fatal("missing deadline metric")
	}
}

func TestAB21_Netmap_WriteErrorRedacted(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_write_internal"
	svc := &controlService{admission: NewAdmissionController(nil), writeDeadline: controlproto.StreamWriteDeadline}
	stream := &stalledWriteStream{exited: make(chan struct{}), err: status.Error(codes.Unavailable, canary)}
	err := svc.sendWithDeadline(t.Context(), stream, helloResponse())
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("write code=%v", status.Code(err))
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatal("write diagnostic leaked")
	}
}

// ADR-144: a Send worker that ignores cancellation is counted and never joined forever.
func TestADR144_StuckSendJoinIsBoundedAndCounted(t *testing.T) {
	adm := NewAdmissionController(nil)
	svc := &controlService{admission: adm, writeDeadline: time.Second, joinTimeout: 10 * time.Millisecond}
	blocked := make(chan struct{})
	stream := &stalledWriteStream{done: blocked, exited: make(chan struct{})}
	tracker := newStreamWorkerTracker()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := svc.sendWithDeadlineTracked(ctx, stream, helloResponse(), tracker); status.Code(err) != codes.Canceled {
		t.Fatalf("send error = %v, want canceled", err)
	}
	start := time.Now()
	svc.joinStreamWorkers(closedWorker(), tracker.doneChan())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("join exceeded bound: %v", elapsed)
	}
	if got := adm.Snapshot().StreamJoinTimeout; got != 1 {
		t.Fatalf("join timeout count = %d, want 1", got)
	}
	close(blocked)
	<-stream.exited
}

// ADR-144: a Recv worker that ignores cancellation is counted and never joined forever.
func TestADR144_StuckRecvJoinIsBoundedAndCounted(t *testing.T) {
	adm := NewAdmissionController(nil)
	svc := &controlService{admission: adm, joinTimeout: 10 * time.Millisecond}
	blocked := make(chan struct{})
	stream := &stalledReadStream{ctx: t.Context(), done: blocked}
	_, readerDone := startStreamReaderWithDone(stream)
	start := time.Now()
	svc.joinStreamWorkers(readerDone, closedWorker())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("join exceeded bound: %v", elapsed)
	}
	if got := adm.Snapshot().StreamJoinTimeout; got != 1 {
		t.Fatalf("join timeout count = %d, want 1", got)
	}
	close(blocked)
	select {
	case <-readerDone:
	case <-time.After(time.Second):
		t.Fatal("stuck reader did not exit after transport release")
	}
}

func closedWorker() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

type deadlineProbeHandler struct {
	ChallengeHandler
	canceled chan bool
}

func (h deadlineProbeHandler) IssueChallenge(ctx context.Context, _ IssueChallengeInput) (*controlv1.MachineChallenge, error) {
	select {
	case <-ctx.Done():
		h.canceled <- true
		return nil, ctx.Err()
	case <-time.After(2 * time.Second):
		h.canceled <- false
		return nil, status.Error(codes.Internal, "handler outlived the deadline")
	}
}

type scriptedStream struct {
	grpc.ServerStream
	ctx  context.Context
	msgs chan *controlv1.AgentMessage
}

func (s *scriptedStream) Context() context.Context              { return s.ctx }
func (*scriptedStream) Send(*controlv1.ControllerMessage) error { return nil }
func (s *scriptedStream) Recv() (*controlv1.AgentMessage, error) {
	select {
	case m := <-s.msgs:
		return m, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// AB-05: the authentication deadline also bounds handler and database work (ADR-046).
func TestAB05_HandshakeDeadlineCoversHandlerWork(t *testing.T) {
	adm := NewAdmissionController(nil)
	h := deadlineProbeHandler{canceled: make(chan bool, 1)}
	svc := &controlService{
		admission:         adm,
		registry:          NewStreamRegistry(4, adm),
		challengeHandler:  h,
		handshakeDeadline: 100 * time.Millisecond,
		writeDeadline:     time.Second,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &scriptedStream{ctx: ctx, msgs: make(chan *controlv1.AgentMessage, 2)}
	stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
	}}
	stream.msgs <- &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
		ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: make([]byte, 32),
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        "11111111-1111-4111-8111-111111111111",
			NodeId:           "22222222-2222-4222-8222-222222222222",
		},
	}}
	err := svc.Connect(stream)
	if !<-h.canceled {
		t.Fatal("handler context carried no authentication deadline")
	}
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("Connect err = %v, want DeadlineExceeded", err)
	}
	if adm.Snapshot().HandshakeDeadlineExpired != 1 {
		t.Fatal("handshake expiry not counted")
	}
}
