package relayclient

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
)

// networkChangeDelayMax caps the random reconnect delay after a network change
// so repeated notifications cannot trigger a tight reconnect loop (ADR-189, AB-05, initial value).
const networkChangeDelayMax = time.Second

// connTarget tracks one relay session's raw TCP socket and cancel function across
// dial, handshake, and active serving. Protected by relaySession.mu.
type connTarget struct {
	raw    net.Conn
	local  net.Addr
	remote net.Addr
	cancel context.CancelFunc
	dc     *dialedConn
	ac     *activeConn
	gone   bool
	reset  bool
}

func isRefusalErr(err error) bool {
	return errors.Is(err, ErrAuthFailed) || errors.Is(err, ErrStateStale) || errors.Is(err, ErrCapacity)
}

// NetworkChanged closes the open connection when affected says so and lets the next attempt
// start without the current back-off, after a random 0 to 1 s (ADR-189).
func (c *Client) NetworkChanged(affected func(local, remote net.Addr) bool) {
	if c == nil || affected == nil {
		return
	}
	c.mu.RLock()
	if c.closed {
		c.mu.RUnlock()
		return
	}
	sessions := make([]*relaySession, 0, len(c.sessions))
	for _, s := range c.sessions {
		sessions = append(sessions, s)
	}
	c.mu.RUnlock()

	for _, s := range sessions {
		s.networkChanged(affected)
	}
}

func (s *relaySession) beginTarget(cancel context.CancelFunc) *connTarget {
	ct := &connTarget{cancel: cancel}
	s.mu.Lock()
	s.current = ct
	s.mu.Unlock()
	return ct
}

func (s *relaySession) attachTargetRaw(ct *connTarget, raw net.Conn) bool {
	if raw == nil {
		return false
	}
	local, remote := raw.LocalAddr(), raw.RemoteAddr()
	s.mu.Lock()
	if s.current != ct || ct.gone || ct.reset || s.ctx.Err() != nil {
		s.mu.Unlock()
		return false
	}
	ct.raw = raw
	ct.local = local
	ct.remote = remote
	s.mu.Unlock()
	return true
}

func (s *relaySession) attachTargetDialed(ct *connTarget, dc *dialedConn) bool {
	s.mu.Lock()
	if s.current != ct || ct.gone || ct.reset || s.ctx.Err() != nil {
		s.mu.Unlock()
		return false
	}
	ct.dc = dc
	s.mu.Unlock()
	return true
}

func (s *relaySession) clearTarget(ct *connTarget) bool {
	if ct == nil {
		return false
	}
	s.mu.Lock()
	reset := ct.reset
	ct.gone = true
	ct.raw = nil
	ct.local = nil
	ct.remote = nil
	ct.dc = nil
	ct.ac = nil
	ct.cancel = nil
	if s.current == ct {
		s.current = nil
	}
	s.mu.Unlock()
	return reset
}

func (s *relaySession) networkChanged(affected func(local, remote net.Addr) bool) {
	if s.ctx.Err() != nil {
		return
	}

	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	ct := s.current
	if ct != nil && !ct.gone && !ct.reset {
		if ct.ac != nil && ct.ac.closed.Load() {
			s.mu.Unlock()
			return
		}
		if ct.raw == nil {
			// Dial is in progress before a socket exists: abort it and retry after delay.
			if ct.cancel == nil {
				s.mu.Unlock()
				return
			}
			ct.reset = true
			ct.gone = true
			s.current = nil
			s.backoffAtt = 0
			s.roamPending = true
			cancel := ct.cancel
			ct.cancel = nil
			s.mu.Unlock()
			cancel()
			return
		}

		raw, local, remote := ct.raw, ct.local, ct.remote
		s.mu.Unlock()

		// Never hold s.mu while invoking affected; it may take milliseconds.
		if !affected(local, remote) {
			return
		}

		s.mu.Lock()
		if s.current != ct || ct.raw != raw || ct.gone || ct.reset || s.ctx.Err() != nil {
			s.mu.Unlock()
			return
		}
		if ct.ac != nil && ct.ac.closed.Load() {
			s.mu.Unlock()
			return
		}
		ct.reset = true
		ct.gone = true
		ct.raw = nil
		ct.local = nil
		ct.remote = nil
		s.current = nil
		s.backoffAtt = 0
		s.roamPending = true
		cancel, dc, ac := ct.cancel, ct.dc, ct.ac
		ct.cancel = nil
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if ac != nil {
			// Never send CLOSE on a dead socket so NetworkChanged cannot block on I/O.
			ac.closeWithReason(relayproto.CloseReasonNormal, false)
		} else if dc != nil {
			dc.close()
		} else {
			_ = raw.Close()
		}
		return
	}

	// No live connection: shorten a normal reconnect back-off once, never refusals (AB-05).
	if s.waitingBackoff && !s.backoffRefusal && !s.roamPending {
		s.roamPending = true
		s.roamWake = true
		s.backoffAtt = 0
		s.mu.Unlock()
		s.signalWake()
		return
	}
	s.mu.Unlock()
}

func (s *relaySession) roamDelay() time.Duration {
	return max(time.Duration(0), min(networkChangeDelayMax, s.client.cfg.BackoffJitter(networkChangeDelayMax)))
}

func (s *relaySession) clearRoamPending() {
	s.mu.Lock()
	s.roamPending = false
	s.roamWake = false
	s.mu.Unlock()
}

func (s *relaySession) waitBackoff(delay time.Duration, refusal bool) error {
	s.mu.Lock()
	s.waitingBackoff = true
	s.backoffRefusal = refusal
	s.roamWake = false
	s.mu.Unlock()

	err := s.waitOrWake(delay)

	s.mu.Lock()
	s.waitingBackoff = false
	s.backoffRefusal = false
	s.roamWake = false
	roam := s.roamPending
	s.mu.Unlock()

	if err != nil || s.ctx.Err() != nil {
		s.clearRoamPending()
		return err
	}
	if !roam {
		return nil
	}
	if refusal {
		s.clearRoamPending()
		return nil
	}
	return s.waitRoamDelay()
}

func (s *relaySession) waitRoamDelay() error {
	delay := s.roamDelay()
	s.mu.Lock()
	s.waitingBackoff = true
	s.backoffRefusal = false
	s.roamPending = true
	s.roamWake = false
	s.backoffAtt = 0
	s.backoffAt = s.client.cfg.Now().Add(delay)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.waitingBackoff = false
		s.roamPending = false
		s.roamWake = false
		s.mu.Unlock()
	}()
	return s.waitOrWake(delay)
}
