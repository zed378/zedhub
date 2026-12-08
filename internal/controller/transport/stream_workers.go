package transport

import (
	"context"
	"sync"
	"time"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
)

// ADR-144: 5 s is the initial value for the entire stream worker join, not per worker.
const streamJoinTimeout = 5 * time.Second

// streamWorkers tracks live workers without retaining completed sends on long-lived streams.
type streamWorkers struct {
	mu      sync.Mutex
	active  int
	changed chan struct{}
}

func (w *streamWorkers) goRun(fn func()) {
	w.mu.Lock()
	w.active++
	w.mu.Unlock()
	go func() {
		defer func() {
			w.mu.Lock()
			w.active--
			w.mu.Unlock()
			select {
			case w.changed <- struct{}{}:
			default:
			}
		}()
		fn()
	}()
}

func (w *streamWorkers) join(timeout time.Duration) int {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		w.mu.Lock()
		pending := w.active
		w.mu.Unlock()
		if pending == 0 {
			return 0
		}
		select {
		case <-w.changed:
		case <-timer.C:
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.active
		}
	}
}

type ownedRPCStream struct {
	grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]
	ctx     context.Context
	workers *streamWorkers
}

func (s *ownedRPCStream) Context() context.Context { return s.ctx }

func runStreamWorker(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage], fn func()) {
	if owned, ok := stream.(*ownedRPCStream); ok {
		owned.workers.goRun(fn)
		return
	}
	go fn()
}
