package transport

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// finalWriteTimeout bounds what a stream still has to write after Connect
// returns, including its status (initial value). It is shorter than
// streamJoinTimeout, so the ADR-148 join normally sees the workers finish.
const finalWriteTimeout = 2 * time.Second

// responseLimiter resets one HTTP/2 stream whose client stopped reading.
//
// AB-05: grpc-go cancels the RPC context only after it has written the status.
// A client that keeps the connection open without reading blocks that write, so
// the stream's goroutines would stay after its admission slot is free again.
type responseLimiter struct {
	mu   sync.Mutex
	rc   *http.ResponseController
	over bool
}

type responseLimiterKey struct{}

func withResponseLimiter(ctx context.Context, w http.ResponseWriter) (context.Context, *responseLimiter) {
	l := &responseLimiter{rc: http.NewResponseController(w)}
	return context.WithValue(ctx, responseLimiterKey{}, l), l
}

// limitResponse gives the rest of the response in ctx at most d.
func limitResponse(ctx context.Context, d time.Duration) {
	l, ok := ctx.Value(responseLimiterKey{}).(*responseLimiter)
	if !ok {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.over {
		_ = l.rc.SetWriteDeadline(time.Now().Add(d))
	}
}

// finish must run before the HTTP handler returns: the response writer is
// invalid afterwards, and Connect can outlive the handler on a lost connection.
func (l *responseLimiter) finish() {
	l.mu.Lock()
	l.over = true
	l.mu.Unlock()
}
