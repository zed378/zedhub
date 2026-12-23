package control

import (
	"context"
	"crypto/rand"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// networkChangeDelayMax caps the random reconnect delay after a network change
// so repeated notifications cannot trigger a tight reconnect loop (ADR-189, AB-05, initial value).
const networkChangeDelayMax = time.Second

func cryptoRandDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxDur)+1))
	if err != nil {
		return maxDur
	}
	return time.Duration(n.Int64())
}

// activeAttempt tracks the raw TCP socket and cancel function for one
// dialAndRunOnce attempt. Fields except cancel are protected by Client.mu.
type activeAttempt struct {
	cancel    context.CancelCauseFunc
	conn      net.Conn
	local     net.Addr
	remote    net.Addr
	connected bool
	gone      bool
	reset     bool
}

type trackedConn struct {
	net.Conn
	onClose   func()
	closeOnce sync.Once
}

func (t *trackedConn) Close() error {
	t.closeOnce.Do(t.onClose)
	return t.Conn.Close()
}

func (c *Client) beginAttempt(cancel context.CancelCauseFunc) *activeAttempt {
	att := &activeAttempt{cancel: cancel}
	c.mu.Lock()
	c.active = att
	c.mu.Unlock()
	return att
}

func (c *Client) finishAttempt(att *activeAttempt) {
	c.mu.Lock()
	att.gone = true
	att.conn = nil
	att.local = nil
	att.remote = nil
	if c.active == att {
		c.active = nil
	}
	c.mu.Unlock()
}

func (c *Client) attemptWasReset(att *activeAttempt) bool {
	c.mu.Lock()
	reset := att.reset
	c.mu.Unlock()
	return reset
}

func (c *Client) attachAttemptConn(att *activeAttempt, raw net.Conn) bool {
	if raw == nil {
		return false
	}
	local, remote := raw.LocalAddr(), raw.RemoteAddr()
	c.mu.Lock()
	if c.active != att || att.gone || att.reset {
		c.mu.Unlock()
		_ = raw.Close()
		return false
	}
	att.conn = raw
	att.local = local
	att.remote = remote
	c.mu.Unlock()
	return true
}

func (c *Client) detachAttemptConn(att *activeAttempt, conn net.Conn) {
	c.mu.Lock()
	if att.conn == conn {
		att.conn = nil
		att.local = nil
		att.remote = nil
		if att.connected {
			att.gone = true
		}
	}
	c.mu.Unlock()
}

func (c *Client) wrapAttemptConn(att *activeAttempt, conn net.Conn) net.Conn {
	var tc *trackedConn
	tc = &trackedConn{
		Conn: conn,
		onClose: func() {
			c.detachAttemptConn(att, tc)
		},
	}
	local, remote := conn.LocalAddr(), conn.RemoteAddr()
	c.mu.Lock()
	if c.active != att || att.gone || att.reset {
		c.mu.Unlock()
		return nil
	}
	att.conn = tc
	att.local = local
	att.remote = remote
	c.mu.Unlock()
	return tc
}

func (c *Client) markAttemptConnected(att *activeAttempt) {
	c.mu.Lock()
	att.connected = true
	c.mu.Unlock()
}

// NetworkChanged closes the open connection when affected says so and lets the next attempt
// start without the current back-off, after a random 0 to 1 s (ADR-189).
func (c *Client) NetworkChanged(affected func(local, remote net.Addr) bool) {
	if c == nil || affected == nil {
		return
	}

	c.mu.Lock()
	att := c.active
	if att != nil && !att.gone && !att.reset {
		if att.conn == nil {
			// Dial is in progress before a socket exists: abort it and retry after delay.
			if att.connected {
				c.mu.Unlock()
				return
			}
			att.reset = true
			att.gone = true
			if c.active == att {
				c.active = nil
			}
			c.roamPending = true
			cancel := att.cancel
			c.mu.Unlock()
			if cancel != nil {
				cancel(ErrCauseReconnect)
			}
			return
		}
		conn, local, remote := att.conn, att.local, att.remote
		c.mu.Unlock()

		// Never hold c.mu while invoking affected; it may inspect addresses or take milliseconds.
		if !affected(local, remote) {
			return
		}

		c.mu.Lock()
		if c.active != att || att.conn != conn || att.gone || att.reset {
			c.mu.Unlock()
			return
		}
		att.reset = true
		att.gone = true
		att.conn = nil
		att.local = nil
		att.remote = nil
		c.active = nil
		c.roamPending = true
		cancel := att.cancel
		c.mu.Unlock()

		if cancel != nil {
			cancel(ErrCauseReconnect)
		}
		_ = conn.Close()
		return
	}

	// No live connection: shorten a normal reconnect back-off once, never auth refusal (AB-05).
	if c.backoffCancel != nil && !c.backoffAuth && !c.roamPending {
		c.roamPending = true
		cancel := c.backoffCancel
		c.backoffCancel = nil
		c.mu.Unlock()
		cancel()
		return
	}
	c.mu.Unlock()
}

func (c *Client) roamDelay() time.Duration {
	if c.roamJitter != nil {
		d := c.roamJitter(networkChangeDelayMax)
		if d < 0 {
			return 0
		}
		if d > networkChangeDelayMax {
			return networkChangeDelayMax
		}
		return d
	}
	return cryptoRandDuration(networkChangeDelayMax)
}

func (c *Client) clearRoamPending() {
	c.mu.Lock()
	c.roamPending = false
	c.mu.Unlock()
}

func (c *Client) waitRoamOrBackoff(ctx context.Context, delay time.Duration, authBackoff bool) (bool, error) {
	waitCtx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.backoffCancel = cancel
	c.backoffAuth = authBackoff
	c.mu.Unlock()
	err := c.waitBackoff(waitCtx, delay)
	c.mu.Lock()
	c.backoffCancel = nil
	c.backoffAuth = false
	roam := c.roamPending
	c.mu.Unlock()
	cancel()

	if ctx.Err() != nil {
		c.clearRoamPending()
		return false, ctx.Err()
	}
	if roam && !authBackoff {
		return true, nil
	}
	if roam && authBackoff {
		c.clearRoamPending()
	}
	return false, err
}

func (c *Client) waitRoamDelay(ctx context.Context) error {
	delay := c.roamDelay()
	c.mu.Lock()
	c.roamPending = true
	c.backoffCancel = nil
	c.backoffAuth = false
	c.mu.Unlock()
	defer c.clearRoamPending()

	c.setStatus(ClientStatus{
		State:            StateBackoff,
		BackoffRemaining: delay,
		ConsecutiveFails: 0,
	})
	return c.waitBackoff(ctx, delay)
}

type silenceTimer interface {
	C() <-chan time.Time
	Reset(d time.Duration) bool
	Stop() bool
}

type realSilenceTimer struct {
	t *time.Timer
}

func (r realSilenceTimer) C() <-chan time.Time        { return r.t.C }
func (r realSilenceTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }
func (r realSilenceTimer) Stop() bool                 { return r.t.Stop() }

func defaultSilenceTimer(d time.Duration) silenceTimer {
	return realSilenceTimer{t: time.NewTimer(d)}
}

// silenceWatchdog closes a stream once keepaliveSilenceLimit passes without any
// valid controller message after the first Keepalive (ADR-189, P2-09 §09).
type silenceWatchdog struct {
	limit   time.Duration
	onFire  func()
	timer   silenceTimer
	stopCh  chan struct{}
	done    chan struct{}
	mu      sync.Mutex
	stopped bool
	fired   atomic.Bool
}

func newSilenceWatchdog(limit time.Duration, newTimer func(time.Duration) silenceTimer, onFire func()) *silenceWatchdog {
	if newTimer == nil {
		newTimer = defaultSilenceTimer
	}
	w := &silenceWatchdog{
		limit:  limit,
		onFire: onFire,
		timer:  newTimer(limit),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	go w.run()
	return w
}

func (w *silenceWatchdog) run() {
	defer close(w.done)
	for {
		select {
		case <-w.stopCh:
			return
		case <-w.timer.C():
			w.mu.Lock()
			if w.stopped {
				w.mu.Unlock()
				return
			}
			w.fired.Store(true)
			w.mu.Unlock()
			w.onFire()
			return
		}
	}
}

func (w *silenceWatchdog) reset() {
	w.mu.Lock()
	if !w.stopped && !w.fired.Load() {
		w.timer.Reset(w.limit)
	}
	w.mu.Unlock()
}

func (w *silenceWatchdog) hasFired() bool {
	return w.fired.Load()
}

func (w *silenceWatchdog) stopAndWait() {
	w.mu.Lock()
	if !w.stopped {
		w.stopped = true
		w.timer.Stop()
		close(w.stopCh)
	}
	w.mu.Unlock()
	<-w.done
}
