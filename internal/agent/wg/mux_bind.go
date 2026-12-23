package wg

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/disco"
	"github.com/zed378/zedhub/internal/stun"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	// stunQueueSize caps buffered STUN success responses (P2-01 section 07,
	// initial value, Q-P201-9).
	stunQueueSize = 16

	// discoQueueSize caps buffered disco v1 probe datagrams (P2-02 section 07,
	// initial value, SC-P202-7).
	discoQueueSize = 16

	// relayInQueueSize caps buffered inbound relayed WireGuard packets per Open
	// generation (initial value, P2-05 section 10.1 item 2).
	relayInQueueSize = 256
)

// ErrInvalidSTUNPacket reports a STUN datagram or destination refused by SendSTUN.
var ErrInvalidSTUNPacket = errors.New("wg: invalid STUN packet or destination")

// ErrInvalidDiscoPacket reports a disco datagram or destination refused by SendDisco.
var ErrInvalidDiscoPacket = errors.New("wg: invalid disco packet or destination")

// STUNPacket is an intercepted STUN Binding Success Response with its unmapped
// source address and an owned copy of the datagram bytes.
type STUNPacket struct {
	From netip.AddrPort
	Data []byte
}

// DiscoPacket is an intercepted 126-byte disco v1 datagram with its unmapped
// source address and an owned copy of the wire bytes (P2-02 section 10.1).
type DiscoPacket struct {
	From netip.AddrPort
	Data [disco.WireBytes]byte
}

type relayInPacket struct {
	ep   *RelayEndpoint
	data []byte
}

type muxOpenState struct {
	closed    atomic.Bool
	closeOnce sync.Once
	closeCh   chan struct{}
	relayCh   chan relayInPacket // capacity relayInQueueSize; never closed
}

func newMuxOpenState() *muxOpenState {
	return &muxOpenState{
		closeCh: make(chan struct{}),
		relayCh: make(chan relayInPacket, relayInQueueSize),
	}
}

func (s *muxOpenState) markClosed() {
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
}

// MuxBind wraps a wireguard-go conn.Bind so STUN traffic shares the WireGuard
// UDP socket(s) without blocking the WireGuard receive loop (P2-01 section 10,
// Q-P201-7) and registered peers select between direct UDP and relayed paths
// without endpoint roaming (P2-05 section 10.1 item 6, ADR-170). Linux does not
// use conn.PeekLookAtSocketFd or conn.BindSocketToInterface, so MuxBind
// intentionally does not forward them.
type MuxBind struct {
	inner conn.Bind

	// mu guards open and state. It is never held during inner.Send,
	// relaySender, or a receive: Close must be able to run to unblock them.
	mu       sync.RWMutex
	open     bool
	state    *muxOpenState
	statePtr atomic.Pointer[muxOpenState]
	port     atomic.Uint32

	// pathMu guards the peer path registry, which survives Close and Open.
	// It is never held during Send or inner.ParseEndpoint.
	pathMu   sync.RWMutex
	nextSlot uint64
	byKey    map[[KeySize]byte]*PathEndpoint
	byAddr   map[netip.AddrPort]*PathEndpoint

	relaySender    atomic.Pointer[RelaySender]
	droppedRelayIn atomic.Uint64

	stunCh      chan STUNPacket // capacity stunQueueSize; never closed
	droppedSTUN atomic.Uint64

	discoCh      chan DiscoPacket // capacity discoQueueSize; never closed
	droppedDisco atomic.Uint64
}

var _ conn.Bind = (*MuxBind)(nil)

// NewMuxBind wraps inner and allocates the bounded STUN and disco receive
// queues and peer path registry.
func NewMuxBind(inner conn.Bind) *MuxBind {
	return &MuxBind{
		inner:    inner,
		nextSlot: 1,
		byKey:    make(map[[KeySize]byte]*PathEndpoint),
		byAddr:   make(map[netip.AddrPort]*PathEndpoint),
		stunCh:   make(chan STUNPacket, stunQueueSize),
		discoCh:  make(chan DiscoPacket, discoQueueSize),
	}
}

// Open opens the inner bind, records the bound port, wraps every returned
// ReceiveFunc to demultiplex STUN packets from WireGuard traffic, and appends
// one fresh ReceiveFunc for the inbound relay queue of this Open generation.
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
	state := newMuxOpenState()
	b.state = state
	b.statePtr.Store(state)
	b.open = true
	b.port.Store(uint32(actualPort))

	wrapped := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		wrapped = append(wrapped, b.wrapReceive(fn, state))
	}
	wrapped = append(wrapped, b.relayReceive(state))
	return wrapped, actualPort, nil
}

// Close closes the inner bind and marks active ReceiveFuncs closed so they
// return net.ErrClosed. Calling Close before Open or more than once is safe.
// The peer path registry survives Close and Open.
func (b *MuxBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.inner == nil || !b.open {
		return nil
	}
	if b.state != nil {
		b.state.markClosed()
		b.state = nil
	}
	b.statePtr.Store(nil)
	b.open = false
	b.port.Store(0)
	return b.inner.Close()
}

// RegisterPeerPath registers peerKey in the path registry and returns its
// unique synthetic [100::n]:1 address. Re-registering an existing peer is
// idempotent and preserves its current PathChoice. Slots are never reused so a
// stale address cannot route packets to another peer (P2-05 section 10.1 item 6).
func (b *MuxBind) RegisterPeerPath(peerKey [KeySize]byte) (netip.AddrPort, error) {
	if peerKey == ([KeySize]byte{}) {
		return netip.AddrPort{}, ErrInvalidPathChoice
	}
	b.pathMu.Lock()
	defer b.pathMu.Unlock()
	if ep, exists := b.byKey[peerKey]; exists {
		return ep.synthetic, nil
	}
	if len(b.byKey) >= controlproto.MaxPeersPerView {
		return netip.AddrPort{}, ErrTooManyPeerPaths
	}
	if b.nextSlot == 0 || b.nextSlot == math.MaxUint64 {
		return netip.AddrPort{}, ErrTooManyPeerPaths
	}
	slot := b.nextSlot
	b.nextSlot++
	ap := syntheticAddrForSlot(slot)
	ep := newPathEndpoint(b, peerKey, ap)
	b.byKey[peerKey] = ep
	b.byAddr[ap] = ep
	return ap, nil
}

// UnregisterPeerPath removes peerKey from the path registry and resets its
// PathEndpoint to PathNone so any stale pointer held by wireguard-go fails
// closed. Unregistering an unknown peer is a no-op.
func (b *MuxBind) UnregisterPeerPath(peerKey [KeySize]byte) {
	b.pathMu.Lock()
	defer b.pathMu.Unlock()
	ep, exists := b.byKey[peerKey]
	if !exists {
		return
	}
	delete(b.byKey, peerKey)
	delete(b.byAddr, ep.synthetic)
	ep.current.Store(&resolvedPath{choice: PathChoice{Kind: PathNone}})
}

// SetPeerPath atomically updates the outbound transport choice for a registered
// peer. For PathDirect, the inner endpoint is parsed once here and cached so
// Send never parses per packet.
func (b *MuxBind) SetPeerPath(peerKey [KeySize]byte, choice PathChoice) error {
	if peerKey == ([KeySize]byte{}) {
		return ErrInvalidPathChoice
	}
	if err := validatePathChoice(choice); err != nil {
		return err
	}

	var directEP conn.Endpoint
	if choice.Kind == PathDirect {
		if b.inner == nil {
			return net.ErrClosed
		}
		// Parse outside pathMu so inner binds cannot deadlock with registry ops.
		ep, err := b.inner.ParseEndpoint(choice.Direct.String())
		if err != nil {
			return err
		}
		directEP = ep
	}

	b.pathMu.Lock()
	defer b.pathMu.Unlock()
	ep, exists := b.byKey[peerKey]
	if !exists {
		return ErrUnknownPeerPath
	}
	ep.current.Store(&resolvedPath{
		choice:   choice,
		directEP: directEP,
	})
	return nil
}

// PeerPath returns the current PathChoice for peerKey, or (zero, false) if
// peerKey is not registered.
func (b *MuxBind) PeerPath(peerKey [KeySize]byte) (PathChoice, bool) {
	b.pathMu.RLock()
	ep, exists := b.byKey[peerKey]
	b.pathMu.RUnlock()
	if !exists {
		return PathChoice{}, false
	}
	rp := ep.current.Load()
	if rp == nil {
		return PathChoice{Kind: PathNone}, true
	}
	return rp.choice, true
}

// SetRelaySender installs or clears (when fn is nil) the outbound relay send
// callback used by Send for PathRelay and RelayEndpoint destinations.
func (b *MuxBind) SetRelaySender(fn RelaySender) {
	if fn == nil {
		b.relaySender.Store(nil)
		return
	}
	f := fn
	b.relaySender.Store(&f)
}

// EnqueueRelayPacket copies a 32..1500-byte relayed WireGuard packet into the
// current Open generation's bounded queue (256 packets) without blocking.
// Invalid sizes, unknown peers, closed binds, or a full queue drop the newest
// packet and increment DroppedRelayIn.
func (b *MuxBind) EnqueueRelayPacket(relayID [RelayIDSize]byte, peerKey [KeySize]byte, packet []byte) {
	if relayID == ([RelayIDSize]byte{}) || peerKey == ([KeySize]byte{}) ||
		len(packet) < RelayMinPacketBytes || len(packet) > RelayMaxPacketBytes {
		b.droppedRelayIn.Add(1)
		return
	}
	state := b.statePtr.Load()
	if state == nil || state.closed.Load() {
		b.droppedRelayIn.Add(1)
		return
	}
	synthetic, ok := b.peerSyntheticAddr(peerKey)
	if !ok {
		b.droppedRelayIn.Add(1)
		return
	}
	// Fast-path check avoids allocating when the queue is already full; the
	// select/default below enforces non-blocking drop-newest under contention.
	if len(state.relayCh) >= relayInQueueSize {
		b.droppedRelayIn.Add(1)
		return
	}
	data := make([]byte, len(packet))
	copy(data, packet)
	ep := &RelayEndpoint{
		relayID:    relayID,
		peerPubKey: peerKey,
		synthetic:  synthetic,
	}
	select {
	case state.relayCh <- relayInPacket{ep: ep, data: data}:
	default:
		b.droppedRelayIn.Add(1)
	}
}

// DroppedRelayIn returns the number of inbound relayed packets dropped because
// the queue was full, the bind was closed, the peer was unregistered, or the
// packet failed size/ID checks.
func (b *MuxBind) DroppedRelayIn() uint64 {
	return b.droppedRelayIn.Load()
}

func (b *MuxBind) peerSyntheticAddr(peerKey [KeySize]byte) (netip.AddrPort, bool) {
	b.pathMu.RLock()
	ep, exists := b.byKey[peerKey]
	b.pathMu.RUnlock()
	if !exists {
		return netip.AddrPort{}, false
	}
	return ep.synthetic, true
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

// Send dispatches PathEndpoint packets according to the peer's current path
// choice, RelayEndpoint packets (for example cookie replies) to RelaySender,
// and all other endpoints to the inner bind. No lock is held while sending,
// and sends never fall back from one path to another (Hard rule 3).
func (b *MuxBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if !b.isOpen() {
		return net.ErrClosed
	}
	switch typed := ep.(type) {
	case *PathEndpoint:
		if typed == nil || typed.owner != b {
			return ErrUnknownPeerPath
		}
		rp := typed.current.Load()
		if rp == nil {
			return ErrNoPeerPath
		}
		switch rp.choice.Kind {
		case PathNone:
			return ErrNoPeerPath
		case PathDirect:
			if rp.directEP == nil || isSyntheticPathAddr(rp.choice.Direct.Addr()) {
				return ErrInvalidPathChoice
			}
			return b.inner.Send(bufs, rp.directEP)
		case PathRelay:
			return b.sendRelay(rp.choice.RelayID, typed.peerKey, bufs)
		default:
			return ErrInvalidPathChoice
		}
	case *RelayEndpoint:
		if typed == nil || typed.relayID == ([RelayIDSize]byte{}) || typed.peerPubKey == ([KeySize]byte{}) {
			return ErrInvalidRelayEndpoint
		}
		return b.sendRelay(typed.relayID, typed.peerPubKey, bufs)
	default:
		return b.inner.Send(bufs, ep)
	}
}

func (b *MuxBind) sendRelay(relayID [RelayIDSize]byte, peerKey [KeySize]byte, bufs [][]byte) error {
	senderPtr := b.relaySender.Load()
	if senderPtr == nil || *senderPtr == nil {
		return ErrNoRelaySender
	}
	sender := *senderPtr
	// A buffer that finds no room must not take the rest of the batch with it.
	var firstErr error
	for _, buf := range bufs {
		if err := sender(relayID, peerKey, buf); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// isOpen reports whether sends may start. A Close that follows makes the inner
// send fail, which the inner bind supports.
func (b *MuxBind) isOpen() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.inner != nil && b.open
}

// ParseEndpoint intercepts addresses in 100::/64 and returns only a previously
// registered *PathEndpoint, refusing unregistered addresses, zone suffixes,
// IPv4-mapped forms, or unexpected ports so they never reach the inner bind
// (SC-P205-08). Everything else delegates to the inner bind unchanged.
func (b *MuxBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.RLock()
	inner := b.inner
	b.mu.RUnlock()
	if inner == nil {
		return nil, net.ErrClosed
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if isSyntheticPathAddr(ap.Addr()) {
			if ap.Addr().Zone() != "" || ap.Addr().Is4In6() || ap.Port() != syntheticPathPort {
				return nil, ErrUnknownPeerPath
			}
			b.pathMu.RLock()
			ep, exists := b.byAddr[ap]
			b.pathMu.RUnlock()
			if !exists {
				return nil, ErrUnknownPeerPath
			}
			return ep, nil
		}
		return inner.ParseEndpoint(s)
	}
	if looksLikeSyntheticPathString(s) {
		return nil, ErrUnknownPeerPath
	}
	return inner.ParseEndpoint(s)
}

func looksLikeSyntheticPathString(s string) bool {
	raw := strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if base, _, hasZone := strings.Cut(raw, "%"); hasZone {
		raw = base
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	return isSyntheticPathAddr(addr)
}

func validatePathChoice(choice PathChoice) error {
	switch choice.Kind {
	case PathNone:
		if choice.Direct.IsValid() || choice.RelayID != ([RelayIDSize]byte{}) {
			return ErrInvalidPathChoice
		}
		return nil
	case PathDirect:
		if choice.RelayID != ([RelayIDSize]byte{}) {
			return ErrInvalidPathChoice
		}
		addr := choice.Direct.Addr()
		if !choice.Direct.IsValid() || choice.Direct.Port() == 0 ||
			addr.Is4In6() || addr.Zone() != "" ||
			addr.IsUnspecified() || addr.IsMulticast() ||
			addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) ||
			isSyntheticPathAddr(addr) {
			return ErrInvalidPathChoice
		}
		return nil
	case PathRelay:
		if choice.Direct.IsValid() || choice.RelayID == ([RelayIDSize]byte{}) {
			return ErrInvalidPathChoice
		}
		return nil
	default:
		return ErrInvalidPathChoice
	}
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

// SendDisco sends one validated 126-byte disco v1 datagram through the shared
// WireGuard socket. Send errors return to the caller without closing the bind.
func (b *MuxBind) SendDisco(dst netip.AddrPort, packet [disco.WireBytes]byte) error {
	if err := validateDiscoSend(dst, packet); err != nil {
		return err
	}
	if !b.isOpen() {
		return net.ErrClosed
	}
	ep, err := b.inner.ParseEndpoint(dst.String())
	if err != nil {
		return err
	}
	bufs := [1][]byte{packet[:]}
	return b.inner.Send(bufs[:], ep)
}

// DiscoPackets returns the bounded queue of intercepted disco v1 datagrams.
// The channel has capacity 16 and is never closed; readers must also select on
// their context.
func (b *MuxBind) DiscoPackets() <-chan DiscoPacket {
	return b.discoCh
}

// DroppedDisco returns the number of disco v1 datagrams dropped because the
// queue was full or the source endpoint could not be parsed.
func (b *MuxBind) DroppedDisco() uint64 {
	return b.droppedDisco.Load()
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

func (b *MuxBind) relayReceive(state *muxOpenState) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if state.closed.Load() {
			return 0, net.ErrClosed
		}
		limit := min(len(packets), len(sizes), len(eps))
		if limit == 0 {
			return 0, nil
		}
		var first relayInPacket
		select {
		case <-state.closeCh:
			return 0, net.ErrClosed
		case first = <-state.relayCh:
		}
		// Re-check closed after select because Go picks randomly when both
		// closeCh and relayCh are ready (packets from before Close must not leak).
		if state.closed.Load() {
			return 0, net.ErrClosed
		}
		n := 0
		writeItem := func(item relayInPacket) {
			sz := copy(packets[n], item.data)
			sizes[n] = sz
			eps[n] = item.ep
			n++
		}
		writeItem(first)
		for n < limit {
			select {
			case <-state.closeCh:
				return 0, net.ErrClosed
			case item := <-state.relayCh:
				writeItem(item)
			default:
				return n, nil
			}
		}
		if state.closed.Load() {
			return 0, net.ErrClosed
		}
		return n, nil
	}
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
		if kind != stun.KindNone {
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
			continue
		}
		dkind := disco.Classify(pkt)
		if dkind == disco.KindNone {
			continue
		}
		// Remove every ZHD1 packet (including KindMalformed) from WireGuard's batch (P2-02 section 10.1).
		sizes[i] = 0
		if dkind != disco.KindV1 {
			continue
		}
		if i >= len(eps) {
			b.droppedDisco.Add(1)
			continue
		}
		from, ok := endpointAddrPort(eps[i])
		if !ok {
			b.droppedDisco.Add(1)
			continue
		}
		var dp DiscoPacket
		dp.From = from
		copy(dp.Data[:], pkt)
		select {
		case b.discoCh <- dp:
		default:
			// Never block the WireGuard receive loop when the queue is full (SC-P202-7).
			b.droppedDisco.Add(1)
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

func isValidControlDst(dst netip.AddrPort) bool {
	addr := dst.Addr()
	if !dst.IsValid() || dst.Port() == 0 ||
		addr.Is4In6() || addr.Zone() != "" ||
		addr.IsUnspecified() || addr.IsMulticast() ||
		addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return true
}

func validateSTUNSend(dst netip.AddrPort, packet []byte) error {
	if len(packet) > stun.MaxMessageBytes || stun.Classify(packet) != stun.KindRequest {
		return ErrInvalidSTUNPacket
	}
	if !isValidControlDst(dst) {
		return ErrInvalidSTUNPacket
	}
	return nil
}

func validateDiscoSend(dst netip.AddrPort, packet [disco.WireBytes]byte) error {
	if disco.Classify(packet[:]) != disco.KindV1 {
		return ErrInvalidDiscoPacket
	}
	if !isValidControlDst(dst) {
		return ErrInvalidDiscoPacket
	}
	return nil
}
