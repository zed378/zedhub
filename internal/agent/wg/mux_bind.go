package wg

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/zed378/zedhub/internal/stun"
	"golang.zx2c4.com/wireguard/conn"
)

// stunQueueSize caps buffered STUN success responses (P2-01 section 07,
// initial value, Q-P201-9).
const stunQueueSize = 16

// ErrInvalidSTUNPacket reports a STUN datagram or destination refused by SendSTUN.
var ErrInvalidSTUNPacket = errors.New("wg: invalid STUN packet or destination")

// STUNPacket is an intercepted STUN Binding Success Response with its unmapped
// source address and an owned copy of the datagram bytes.
type STUNPacket struct {
	From netip.AddrPort
	Data []byte
}

type muxOpenState struct {
	closed atomic.Bool
}

// MuxBind wraps a wireguard-go conn.Bind so STUN traffic shares the WireGuard
// UDP socket(s) without blocking the WireGuard receive loop (P2-01 section 10,
// Q-P201-7). Linux does not use conn.PeekLookAtSocketFd or
// conn.BindSocketToInterface, so MuxBind intentionally does not forward them.
type MuxBind struct {
	inner conn.Bind

	// mu guards open and state. It is never held during inner.Send or a
	// receive: Close must be able to run in order to unblock both.
	mu    sync.RWMutex
	open  bool
	state *muxOpenState
	port  atomic.Uint32

	stunCh      chan STUNPacket // capacity stunQueueSize; never closed
	droppedSTUN atomic.Uint64
}

var _ conn.Bind = (*MuxBind)(nil)

// NewMuxBind wraps inner and allocates the bounded STUN receive queue.
func NewMuxBind(inner conn.Bind) *MuxBind {
	return &MuxBind{
		inner:  inner,
		stunCh: make(chan STUNPacket, stunQueueSize),
	}
}

// Open opens the inner bind, records the bound port, and wraps every returned
// ReceiveFunc to demultiplex STUN packets from WireGuard traffic.
func (b *MuxBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inner == nil {
		return nil, 0, net.ErrClosed
	}
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	state := &muxOpenState{}
	b.state = state
	b.open = true
	b.port.Store(uint32(actualPort))

	wrapped := make([]conn.ReceiveFunc, 0, len(fns))
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		wrapped = append(wrapped, b.wrapReceive(fn, state))
	}
	return wrapped, actualPort, nil
}

// Close closes the inner bind and marks active ReceiveFuncs closed so they
// return net.ErrClosed. Calling Close before Open or more than once is safe.
func (b *MuxBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inner == nil || !b.open {
		return nil
	}
	if b.state != nil {
		b.state.closed.Store(true)
		b.state = nil
	}
	b.open = false
	b.port.Store(0)
	return b.inner.Close()
}

// SetMark forwards fwmark updates to the inner bind unchanged.
func (b *MuxBind) SetMark(mark uint32) error {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.inner == nil {
		return net.ErrClosed
	}
	return b.inner.SetMark(mark)
}

// Send forwards WireGuard packets to the inner bind unchanged.
func (b *MuxBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if !b.isOpen() {
		return net.ErrClosed
	}
	return b.inner.Send(bufs, ep)
}

// isOpen reports whether sends may start. A Close that follows makes the inner
// send fail, which the inner bind supports.
func (b *MuxBind) isOpen() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.inner != nil && b.open
}

// ParseEndpoint forwards endpoint parsing to the inner bind so endpoints keep
// the concrete type expected by inner.Send.
func (b *MuxBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.inner == nil {
		return nil, net.ErrClosed
	}
	return b.inner.ParseEndpoint(s)
}

// BatchSize forwards the inner bind batch size unchanged.
func (b *MuxBind) BatchSize() int {
	if b.inner == nil {
		return 0
	}
	return b.inner.BatchSize()
}

// SendSTUN sends one validated STUN Binding Request through the shared
// WireGuard socket. Send errors return to the caller without closing the bind.
func (b *MuxBind) SendSTUN(dst netip.AddrPort, packet []byte) error {
	if err := validateSTUNSend(dst, packet); err != nil {
		return err
	}
	if !b.isOpen() {
		return net.ErrClosed
	}
	ep, err := b.inner.ParseEndpoint(dst.String())
	if err != nil {
		return err
	}
	bufs := [1][]byte{packet}
	return b.inner.Send(bufs[:], ep)
}

// STUNPackets returns the bounded queue of intercepted STUN Binding Success
// Responses. The channel has capacity 16 and is never closed; readers must
// also select on their context.
func (b *MuxBind) STUNPackets() <-chan STUNPacket {
	return b.stunCh
}

// Port returns the currently bound UDP port, or 0 while closed.
func (b *MuxBind) Port() uint16 {
	return uint16(b.port.Load()) // #nosec G115 -- always populated from uint16
}

// DroppedSTUN returns the number of STUN success responses dropped because the
// queue was full or the source endpoint could not be parsed.
func (b *MuxBind) DroppedSTUN() uint64 {
	return b.droppedSTUN.Load()
}

func (b *MuxBind) wrapReceive(fn conn.ReceiveFunc, state *muxOpenState) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if state.closed.Load() {
			return 0, net.ErrClosed
		}
		n, err := fn(packets, sizes, eps)
		if err != nil {
			if state.closed.Load() {
				return 0, net.ErrClosed
			}
			return n, err
		}
		if state.closed.Load() {
			return 0, net.ErrClosed
		}
		b.demux(packets, sizes, eps, n)
		return n, nil
	}
}

func (b *MuxBind) demux(packets [][]byte, sizes []int, eps []conn.Endpoint, n int) {
	limit := min(n, len(packets), len(sizes))
	for i := range limit {
		size := sizes[i]
		if size <= 0 || size > len(packets[i]) {
			continue
		}
		pkt := packets[i][:size]
		kind := stun.Classify(pkt)
		if kind == stun.KindNone {
			continue
		}
		// Remove every STUN packet from WireGuard's batch by zeroing its size.
		sizes[i] = 0
		if kind != stun.KindSuccess {
			continue
		}
		if i >= len(eps) {
			b.droppedSTUN.Add(1)
			continue
		}
		from, ok := endpointAddrPort(eps[i])
		if !ok {
			b.droppedSTUN.Add(1)
			continue
		}
		data := make([]byte, size)
		copy(data, pkt)
		select {
		case b.stunCh <- STUNPacket{From: from, Data: data}:
		default:
			// Never block the WireGuard receive loop when the queue is full.
			b.droppedSTUN.Add(1)
		}
	}
}

func endpointAddrPort(ep conn.Endpoint) (netip.AddrPort, bool) {
	if ep == nil {
		return netip.AddrPort{}, false
	}
	var ap netip.AddrPort
	if sep, ok := ep.(*conn.StdNetEndpoint); ok {
		if sep == nil {
			return netip.AddrPort{}, false
		}
		ap = sep.AddrPort
	} else {
		parsed, err := netip.ParseAddrPort(ep.DstToString())
		if err != nil {
			return netip.AddrPort{}, false
		}
		ap = parsed
	}
	if !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

func validateSTUNSend(dst netip.AddrPort, packet []byte) error {
	if len(packet) > stun.MaxMessageBytes || stun.Classify(packet) != stun.KindRequest {
		return ErrInvalidSTUNPacket
	}
	addr := dst.Addr()
	if !dst.IsValid() || dst.Port() == 0 ||
		addr.Is4In6() || addr.Zone() != "" ||
		addr.IsUnspecified() || addr.IsMulticast() ||
		addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return ErrInvalidSTUNPacket
	}
	return nil
}
