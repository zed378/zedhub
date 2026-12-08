package transport

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type joinProbeStream struct {
	grpc.ServerStream
	ctx          context.Context
	hello        bool
	blockSend    bool
	ignoreCancel bool
	release      chan struct{}
	sendDone     chan struct{}
	recvDone     chan struct{}
}

func (s *joinProbeStream) Context() context.Context { return s.ctx }
func (s *joinProbeStream) Send(*controlv1.ControllerMessage) error {
	if s.blockSend {
		if s.ignoreCancel {
			<-s.release
		} else {
			<-s.ctx.Done()
		}
	}
	close(s.sendDone)
	return s.ctx.Err()
}
func (s *joinProbeStream) Recv() (*controlv1.AgentMessage, error) {
	if s.hello {
		s.hello = false
		return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
		}}, nil
	}
	if s.ignoreCancel {
		<-s.release
	} else {
		<-s.ctx.Done()
	}
	close(s.recvDone)
	return nil, context.Canceled
}

// AB-05, ADR-144: cancel the actual RPC before joining its Send/Recv workers.
func TestAB05_ConnectCancelsAndJoinsRPCWorkers(t *testing.T) {
	for _, stuckSend := range []bool{false, true} {
		t.Run(map[bool]string{false: "Recv", true: "Send"}[stuckSend], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx = context.WithValue(ctx, rpcCancelKey{}, context.CancelFunc(cancel))
			adm := NewAdmissionController(nil)
			svc := &controlService{admission: adm, registry: NewStreamRegistry(4, adm),
				handshakeDeadline: 20 * time.Millisecond, writeDeadline: 10 * time.Millisecond}
			stream := &joinProbeStream{ctx: ctx, hello: stuckSend, blockSend: stuckSend,
				sendDone: make(chan struct{}), recvDone: make(chan struct{})}
			if err := svc.Connect(stream); status.Code(err) != codes.DeadlineExceeded {
				t.Fatalf("Connect = %v, want deadline", err)
			}
			if ctx.Err() == nil {
				t.Fatal("RPC context was not canceled")
			}
			select {
			case <-stream.recvDone:
			default:
				t.Fatal("Recv worker was not joined")
			}
			if stuckSend {
				select {
				case <-stream.sendDone:
				default:
					t.Fatal("Send worker was not joined")
				}
			}
			if adm.Snapshot().StreamJoinFailures != 0 {
				t.Fatal("cooperative workers counted as failures")
			}
		})
	}
}

// AB-05/AB-21, ADR-144: an uncooperative dependency cannot hold stream admission forever.
func TestAB05_ConnectJoinTimeoutCountsEachStuckWorker(t *testing.T) {
	for _, stuckSend := range []bool{false, true} {
		t.Run(map[bool]string{false: "Recv", true: "SendAndRecv"}[stuckSend], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx = context.WithValue(ctx, rpcCancelKey{}, context.CancelFunc(cancel))
			adm := NewAdmissionController(nil)
			svc := &controlService{admission: adm, registry: NewStreamRegistry(4, adm),
				handshakeDeadline: 20 * time.Millisecond, writeDeadline: 10 * time.Millisecond,
				joinTimeout: 30 * time.Millisecond}
			stream := &joinProbeStream{ctx: ctx, hello: stuckSend, blockSend: stuckSend, ignoreCancel: true,
				release: make(chan struct{}), sendDone: make(chan struct{}), recvDone: make(chan struct{})}
			defer func() {
				close(stream.release)
				select {
				case <-stream.recvDone:
				case <-time.After(time.Second):
					t.Error("test Recv failed to exit")
				}
				if stuckSend {
					select {
					case <-stream.sendDone:
					case <-time.After(time.Second):
						t.Error("test Send failed to exit")
					}
				}
			}()
			started := time.Now()
			err := svc.Connect(stream)
			if status.Code(err) != codes.Internal || status.Convert(err).Message() != "control stream worker join failed" {
				t.Fatalf("Connect = %v, want fixed join failure", err)
			}
			if time.Since(started) > time.Second {
				t.Fatal("join exceeded its bound")
			}
			want := uint64(1)
			if stuckSend {
				want = 2
			}
			if got := adm.Snapshot(); got.StreamJoinFailures != want || got.ActiveStreams != 0 {
				t.Fatalf("accounting = %+v, want %d join failures and no admission slot", got, want)
			}
		})
	}
}

// AB-21, ADR-125/144: successful EOF is not overwritten by teardown cancellation.
func TestAB21_ConnectJoinPreservesEOF(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctx = context.WithValue(ctx, rpcCancelKey{}, context.CancelFunc(cancel))
	adm := NewAdmissionController(nil)
	svc := &controlService{admission: adm, registry: NewStreamRegistry(4, adm),
		handshakeDeadline: time.Second, writeDeadline: time.Second}
	if err := svc.Connect(&hygieneStream{ctx: ctx, err: io.EOF}); err != io.EOF {
		t.Fatalf("Connect = %v, want EOF", err)
	}
	if ctx.Err() == nil || adm.Snapshot().StreamJoinFailures != 0 {
		t.Fatal("EOF cleanup failed")
	}
}

// AB-05, ADR-144: exercise both sides of the production initial-value join budget.
func TestAB05_StreamJoinBudgetBoundary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		want  int
	}{
		{"before", 5*time.Second - time.Nanosecond, 0},
		{"after", 5*time.Second + time.Nanosecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &streamWorkers{changed: make(chan struct{}, 1)}
				w.goRun(func() { time.Sleep(tc.delay) })
				if got := w.join(streamJoinTimeout); got != tc.want {
					t.Fatalf("pending = %d, want %d", got, tc.want)
				}
				// Join the deliberately late test worker before its synctest bubble exits.
				if pending := w.join(time.Second); pending != 0 {
					t.Fatal("late test worker did not finish")
				}
			})
		})
	}
}
