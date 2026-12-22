package discovery

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/agent/wg"
)

const (
	// stunQueueSize caps buffered STUN responses forwarded to stunclient
	// (P2-01 section 07, initial value, Q-P201-9).
	stunQueueSize = 16
	// bindPollInterval is how often the receive pump re-checks the current bind
	// when no send or explicit notification occurred (initial value).
	bindPollInterval = time.Second
)

var (
	// ErrNoBind is returned when no bind is available or the bind is not open.
	ErrNoBind = errors.New("discovery: bind unavailable")
	// ErrSendFailed is a fixed error returned without raw socket details (AB-21).
	ErrSendFailed = errors.New("discovery: send failed")
	// ErrStopped is returned when a send is attempted after the adapter stopped.
	ErrStopped = errors.New("discovery: stopped")
	// ErrNoRelayMap is returned when a send is attempted without a valid relay map.
	ErrNoRelayMap = errors.New("discovery: relay map unavailable")
)

// STUNBind is the narrow subset of *wg.MuxBind required for STUN discovery.
type STUNBind interface {
	SendSTUN(dst netip.AddrPort, packet []byte) error
	STUNPackets() <-chan wg.STUNPacket
	Port() uint16
}

var (
	_ STUNBind             = (*wg.MuxBind)(nil)
	_ stunclient.Transport = (*BindAdapter)(nil)
)

// BindAdapter adapts a dynamic STUNBind getter to stunclient.Transport.
// When the bind is nil, typed-nil, or not open (Port == 0), sends fail with
// ErrNoBind without blocking or panicking.
type BindAdapter struct {
	getBind     func() STUNBind
	out         chan stunclient.Packet // capacity stunQueueSize; never closed
	bindChanged chan struct{}          // capacity 1; coalesced
	stopped     atomic.Bool
	dropped     atomic.Uint64
}

// NewBindAdapter constructs an adapter reading the active bind from getBind.
// A nil getter behaves as an absent bind.
func NewBindAdapter(getBind func() STUNBind) *BindAdapter {
	return &BindAdapter{
		getBind:     getBind,
		out:         make(chan stunclient.Packet, stunQueueSize),
		bindChanged: make(chan struct{}, 1),
	}
}

// Port returns the active bind's bound UDP port, or 0 when absent or closed.
func (a *BindAdapter) Port() uint16 {
	if a == nil {
		return 0
	}
	b := a.currentBind()
	if b == nil {
		return 0
	}
	return b.Port()
}

// SendSTUN forwards one STUN packet through the current open bind, returning a
// fixed error on absence or failure (AB-21).
func (a *BindAdapter) SendSTUN(dst netip.AddrPort, packet []byte) error {
	if a == nil {
		return ErrNoBind
	}
	if a.stopped.Load() {
		return ErrStopped
	}
	b := a.currentBind()
	if b == nil || b.Port() == 0 {
		return ErrNoBind
	}
	// Ensure the pump notices a newly attached or replaced bind before any reply arrives.
	a.NotifyBindChanged()
	if err := b.SendSTUN(dst, packet); err != nil {
		return ErrSendFailed
	}
	return nil
}

// STUNPackets returns the bounded queue of forwarded STUN responses.
// The channel is never closed; callers must also select on context cancellation.
func (a *BindAdapter) STUNPackets() <-chan stunclient.Packet {
	if a == nil {
		return nil
	}
	return a.out
}

// NotifyBindChanged wakes the receive pump to re-read the active bind.
func (a *BindAdapter) NotifyBindChanged() {
	if a == nil {
		return
	}
	select {
	case a.bindChanged <- struct{}{}:
	default:
	}
}

// String redacts socket and address details (AB-21).
func (*BindAdapter) String() string { return "bind-adapter" }

// LogValue redacts socket and address details (AB-21).
func (*BindAdapter) LogValue() slog.Value { return slog.StringValue("bind-adapter") }

func (a *BindAdapter) currentBind() STUNBind {
	if a.getBind == nil {
		return nil
	}
	b := a.getBind()
	if isNilValue(b) {
		return nil
	}
	return b
}

// runPump forwards STUN packets from the active bind to a.out until ctx ends.
// It tracks channel identity so closed channels never busy-spin and replaced
// binds are picked up without blocking or leaking goroutines.
func (a *BindAdapter) runPump(ctx context.Context, clk stunclient.Clock) error {
	var timer stunclient.Timer
	defer func() {
		a.stopped.Store(true)
		stopTimer(timer)
	}()

	var closedChan <-chan wg.STUNPacket
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		var in <-chan wg.STUNPacket
		if b := a.currentBind(); b != nil {
			ch := b.STUNPackets()
			if ch != closedChan {
				in = ch
			}
		}

		if timer == nil {
			timer = clk.NewTimer(bindPollInterval)
		} else {
			stopTimer(timer)
			timer.Reset(bindPollInterval)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.bindChanged:
		case <-timer.C():
		case pkt, ok := <-in:
			if !ok {
				closedChan = in
				continue
			}
			select {
			case a.out <- stunclient.Packet{From: pkt.From, Data: pkt.Data}:
			default:
				a.dropped.Add(1)
			}
		}
	}
}

func stopTimer(t stunclient.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C():
		default:
		}
	}
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Chan, reflect.Func, reflect.Map, reflect.Slice:
		return rv.IsNil()
	default:
		return false
	}
}
