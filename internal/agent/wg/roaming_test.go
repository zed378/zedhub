package wg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	memQueueSize = 256
	testWaitCap  = 5 * time.Second
)

type memEndpoint struct {
	ap netip.AddrPort
}

func (e memEndpoint) ClearSrc()           {}
func (e memEndpoint) SrcToString() string { return "" }
func (e memEndpoint) DstToString() string { return e.ap.String() }
func (e memEndpoint) DstToBytes() []byte {
	// Match StdNetEndpoint widths (6 B IPv4 / 18 B IPv6) so wireguard-go keeps
	// them disjoint from PathEndpoint (33 B) and RelayEndpoint (48 B).
	addr := e.ap.Addr().Unmap()
	out := make([]byte, 0, addr.BitLen()/8+2)
	out = append(out, addr.AsSlice()...)
	return binary.LittleEndian.AppendUint16(out, e.ap.Port())
}
func (e memEndpoint) DstIP() netip.Addr { return e.ap.Addr().Unmap() }
func (e memEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

type memDatagram struct {
	from memEndpoint
	data []byte
}

type memRouter struct {
	mu    sync.RWMutex
	binds map[netip.AddrPort]*memBind
}

func newMemRouter() *memRouter {
	return &memRouter{binds: make(map[netip.AddrPort]*memBind)}
}

func (r *memRouter) newBind(ap netip.AddrPort) *memBind {
	b := &memBind{
		router: r,
		local:  ap,
		sentTo: make(map[netip.AddrPort]uint64),
		wakeTx: make(chan struct{}, 1),
		wakeRx: make(chan struct{}, 1),
	}
	b.src.Store(&ap)
	r.mu.Lock()
	r.binds[ap] = b
	r.mu.Unlock()
	return b
}

func (r *memRouter) lookup(ap netip.AddrPort) *memBind {
	r.mu.RLock()
	b := r.binds[ap]
	r.mu.RUnlock()
	return b
}

type memBindState struct {
	rx     chan memDatagram
	closed chan struct{}
	done   atomic.Bool
}

type memBind struct {
	router *memRouter
	local  netip.AddrPort
	src    atomic.Pointer[netip.AddrPort]

	mu       sync.Mutex
	state    *memBindState
	open     bool
	sentTo   map[netip.AddrPort]uint64
	totalTx  uint64
	totalRx  uint64
	dropped  atomic.Uint64
	wakeTx   chan struct{}
	wakeRx   chan struct{}
	rxEvents atomic.Uint64
}

var _ conn.Bind = (*memBind)(nil)

func (b *memBind) setSource(ap netip.AddrPort) {
	cp := ap
	b.src.Store(&cp)
}

func (b *memBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	st := &memBindState{
		rx:     make(chan memDatagram, memQueueSize),
		closed: make(chan struct{}),
	}
	b.state = st
	b.open = true
	return []conn.ReceiveFunc{b.recvFunc(st)}, b.local.Port(), nil
}

func (b *memBind) recvFunc(st *memBindState) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		limit := min(len(packets), len(sizes), len(eps))
		if limit == 0 {
			return 0, nil
		}
		var first memDatagram
		select {
		case <-st.closed:
			return 0, net.ErrClosed
		case first = <-st.rx:
		}
		if st.done.Load() {
			return 0, net.ErrClosed
		}
		n := 0
		write := func(d memDatagram) {
			sizes[n] = copy(packets[n], d.data)
			eps[n] = d.from
			n++
		}
		write(first)
		for n < limit {
			select {
			case <-st.closed:
				return 0, net.ErrClosed
			case d := <-st.rx:
				write(d)
			default:
				b.rxEvents.Add(uint64(n))
				return n, nil
			}
		}
		b.rxEvents.Add(uint64(n))
		return n, nil
	}
}

func (b *memBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return nil
	}
	b.open = false
	b.state.done.Store(true)
	close(b.state.closed)
	b.state = nil
	return nil
}

func (b *memBind) SetMark(uint32) error { return nil }

func (b *memBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	me, ok := ep.(memEndpoint)
	if !ok {
		return ErrInvalidPathChoice
	}
	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return net.ErrClosed
	}
	for range bufs {
		b.sentTo[me.ap]++
		b.totalTx++
	}
	b.mu.Unlock()
	signal(b.wakeTx)

	src := *b.src.Load()
	dst := b.router.lookup(me.ap)
	if dst == nil {
		return nil
	}
	for _, buf := range bufs {
		dst.deliver(src, buf)
	}
	return nil
}

func (b *memBind) deliver(from netip.AddrPort, pkt []byte) {
	b.mu.Lock()
	st := b.state
	b.totalRx++
	b.mu.Unlock()
	signal(b.wakeRx)
	if st == nil || st.done.Load() {
		b.dropped.Add(1)
		return
	}
	cp := bytes.Clone(pkt)
	select {
	case st.rx <- memDatagram{from: memEndpoint{ap: from}, data: cp}:
	default:
		b.dropped.Add(1)
	}
}

func (b *memBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return memEndpoint{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

func (b *memBind) BatchSize() int { return 16 }

func (b *memBind) sentCount(dst netip.AddrPort) uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sentTo[dst]
}

func (b *memBind) totalSent() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalTx
}

func (b *memBind) totalRecv() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalRx
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// observingBind wraps *MuxBind so tests can confirm wireguard-go invoked Send
// and returned ErrNoPeerPath on PathNone without sleeping.
type observingBind struct {
	*MuxBind
	noPathErrs atomic.Uint64
	wakeNoPath chan struct{}
}

func newObservingBind(mux *MuxBind) *observingBind {
	return &observingBind{
		MuxBind:    mux,
		wakeNoPath: make(chan struct{}, 1),
	}
}

func (o *observingBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	err := o.MuxBind.Send(bufs, ep)
	if errors.Is(err, ErrNoPeerPath) {
		o.noPathErrs.Add(1)
		signal(o.wakeNoPath)
	}
	return err
}

func mustGenKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal("generate WireGuard key failed")
	}
	return k
}

func readIpcPeerAllowedIPs(t *testing.T, dev *device.Device, peerPub wgtypes.Key) []netip.Prefix {
	t.Helper()
	wantKey := string(hexKey(peerPub))
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatal("IpcGet failed")
	}
	var prefixes []netip.Prefix
	inPeer := false
	for line := range strings.SplitSeq(got, "\n") {
		if k, ok := strings.CutPrefix(line, "public_key="); ok {
			inPeer = (k == wantKey)
			continue
		}
		if !inPeer {
			continue
		}
		if raw, ok := strings.CutPrefix(line, "allowed_ip="); ok {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				t.Fatal("parse allowed_ip failed")
			}
			prefixes = append(prefixes, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()))
		}
	}
	slices.SortFunc(prefixes, comparePrefix)
	return prefixes
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func hexKey(k wgtypes.Key) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, len(k)*2)
	for i, b := range k {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return out
}

func waitNoPath(t *testing.T, obs *observingBind, before uint64) {
	t.Helper()
	if obs.noPathErrs.Load() > before {
		return
	}
	deadline := time.After(testWaitCap)
	for {
		select {
		case <-obs.wakeNoPath:
			if obs.noPathErrs.Load() > before {
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for PathNone send refusal")
		}
	}
}

func waitRelaySent(t *testing.T, counter *atomic.Int64, wake <-chan struct{}, before int64) {
	t.Helper()
	if counter.Load() > before {
		return
	}
	deadline := time.After(testWaitCap)
	for {
		select {
		case <-wake:
			if counter.Load() > before {
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for relay send")
		}
	}
}

func waitInnerSent(t *testing.T, b *memBind, dst netip.AddrPort, before uint64) {
	t.Helper()
	if b.sentCount(dst) > before {
		return
	}
	deadline := time.After(testWaitCap)
	for {
		select {
		case <-b.wakeTx:
			if b.sentCount(dst) > before {
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for direct send")
		}
	}
}

type roamingPair struct {
	router     *memRouter
	addrA      netip.AddrPort
	addrB      netip.AddrPort
	addrAlt    netip.AddrPort
	memA       *memBind
	memB       *memBind
	memAlt     *memBind
	muxA       *MuxBind
	muxB       *MuxBind
	obsA       *observingBind
	devA       *device.Device
	devB       *device.Device
	chA        *tuntest.ChannelTUN
	chB        *tuntest.ChannelTUN
	privA      wgtypes.Key
	privB      wgtypes.Key
	pubA       wgtypes.Key
	pubB       wgtypes.Key
	synA       netip.AddrPort
	synB       netip.AddrPort
	relayID    [RelayIDSize]byte
	relayAtoB  atomic.Int64
	relayBtoA  atomic.Int64
	wakeRelAB  chan struct{}
	wakeRelBA  chan struct{}
	pingAB     []byte
	pingBA     []byte
	tunnelAddr [2]netip.Addr
}

func newRoamingPair(t *testing.T) *roamingPair {
	t.Helper()
	p := &roamingPair{
		router:     newMemRouter(),
		addrA:      netip.MustParseAddrPort("192.0.2.1:51820"),
		addrB:      netip.MustParseAddrPort("198.51.100.2:51820"),
		addrAlt:    netip.MustParseAddrPort("203.0.113.9:44444"),
		privA:      mustGenKey(t),
		privB:      mustGenKey(t),
		relayID:    makeSyntheticRelayID(91),
		wakeRelAB:  make(chan struct{}, 1),
		wakeRelBA:  make(chan struct{}, 1),
		tunnelAddr: [2]netip.Addr{netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2")},
	}
	p.pubA = p.privA.PublicKey()
	p.pubB = p.privB.PublicKey()
	p.pingAB = tuntest.Ping(p.tunnelAddr[1], p.tunnelAddr[0])
	p.pingBA = tuntest.Ping(p.tunnelAddr[0], p.tunnelAddr[1])

	p.memA = p.router.newBind(p.addrA)
	p.memB = p.router.newBind(p.addrB)
	p.memAlt = p.router.newBind(p.addrAlt)
	// Open memAlt so any packet sent to the alternate address is counted.
	if _, _, err := p.memAlt.Open(0); err != nil {
		t.Fatal("open alternate bind failed")
	}
	t.Cleanup(func() { _ = p.memAlt.Close() })

	p.muxA = NewMuxBind(p.memA)
	p.muxB = NewMuxBind(p.memB)
	p.obsA = newObservingBind(p.muxA)

	var err error
	p.synB, err = p.muxA.RegisterPeerPath([KeySize]byte(p.pubB))
	if err != nil {
		t.Fatal("register peer B failed")
	}
	p.synA, err = p.muxB.RegisterPeerPath([KeySize]byte(p.pubA))
	if err != nil {
		t.Fatal("register peer A failed")
	}

	p.muxA.SetRelaySender(func(rid [RelayIDSize]byte, _ [KeySize]byte, pkt []byte) error {
		p.relayAtoB.Add(1)
		signal(p.wakeRelAB)
		p.muxB.EnqueueRelayPacket(rid, [KeySize]byte(p.pubA), pkt)
		return nil
	})
	p.muxB.SetRelaySender(func(rid [RelayIDSize]byte, _ [KeySize]byte, pkt []byte) error {
		p.relayBtoA.Add(1)
		signal(p.wakeRelBA)
		p.muxA.EnqueueRelayPacket(rid, [KeySize]byte(p.pubB), pkt)
		return nil
	})

	return p
}

func (p *roamingPair) start(t *testing.T, choiceA, choiceB PathChoice) {
	t.Helper()
	if err := p.muxA.SetPeerPath([KeySize]byte(p.pubB), choiceA); err != nil {
		t.Fatal("set initial path A failed")
	}
	if err := p.muxB.SetPeerPath([KeySize]byte(p.pubA), choiceB); err != nil {
		t.Fatal("set initial path B failed")
	}
	// Reuse the existing test helper, which mirrors device_linux.go's inline
	// DisableSomeRoamingForBrokenMobileSemantics() call.
	p.devA, p.chA = newTestWGDeviceWithSyntheticEndpoint(t, p.obsA, p.privA, p.pubB, p.tunnelAddr[1].String(), p.synB)
	p.devB, p.chB = newTestWGDeviceWithSyntheticEndpoint(t, p.muxB, p.privB, p.pubA, p.tunnelAddr[0].String(), p.synA)
}

func (p *roamingPair) assertSyntheticEndpoint(t *testing.T) {
	t.Helper()
	if got := readIpcPeerEndpoint(t, p.devA, p.pubB); got != p.synB.String() {
		t.Fatal("path-managed peer endpoint changed from synthetic address")
	}
}

func deterministicBytes(size int, seed byte) []byte {
	out := make([]byte, size)
	for i := range out {
		out[i] = byte(i*37+int(seed)*17+13) ^ 0x5a
	}
	return out
}

func makeIPv6Echo(dst, src netip.Addr, seq uint16) []byte {
	// RFC 8200 header (40 B) + RFC 4443 ICMPv6 echo request (8 B) + 4 B payload.
	const payloadLen = 12
	pkt := make([]byte, 40+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], payloadLen)
	pkt[6] = 58
	pkt[7] = 64
	copy(pkt[8:24], src.AsSlice())
	copy(pkt[24:40], dst.AsSlice())
	pkt[40] = 128
	binary.BigEndian.PutUint16(pkt[44:46], 1)
	binary.BigEndian.PutUint16(pkt[46:48], seq)
	copy(pkt[48:52], []byte("zhp2"))

	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	sum += payloadLen
	sum += 58
	for i := 40; i < len(pkt); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[42:44], ^uint16(sum))
	return pkt
}

func makeForgedHandshake(totalLen int, seed byte) []byte {
	pkt := deterministicBytes(totalLen, seed)
	if len(pkt) >= 4 {
		// WireGuard message type 1 (handshake initiation) with zero reserved bytes.
		pkt[0] = 1
		pkt[1] = 0
		pkt[2] = 0
		pkt[3] = 0
	}
	return pkt
}

// TestAB06_WG_PathManagedPeerNeverRoams proves that an authenticated packet
// from another source address never redirects outbound traffic for a
// path-managed peer on direct, relay, or none paths (AB-06, ADR-170, ADR-185).
func TestAB06_WG_PathManagedPeerNeverRoams(t *testing.T) {
	cases := []struct {
		name string
		kind PathKind
	}{
		{name: "direct", kind: PathDirect},
		{name: "relay", kind: PathRelay},
		{name: "none", kind: PathNone},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newRoamingPair(t)
			var initA, initB PathChoice
			switch tc.kind {
			case PathDirect, PathNone:
				initA = PathChoice{Kind: PathDirect, Direct: p.addrB}
				initB = PathChoice{Kind: PathDirect, Direct: p.addrA}
			case PathRelay:
				initA = PathChoice{Kind: PathRelay, RelayID: p.relayID}
				initB = PathChoice{Kind: PathRelay, RelayID: p.relayID}
			}
			p.start(t, initA, initB)

			// Complete handshake and confirm bidirectional delivery before testing roaming.
			p.chA.Outbound <- p.pingAB
			waitForPing(t, p.chB, p.pingAB, testWaitCap, "initial ping A to B")
			p.chB.Outbound <- p.pingBA
			waitForPing(t, p.chA, p.pingBA, testWaitCap, "initial ping B to A")

			if tc.kind == PathNone {
				if err := p.muxA.SetPeerPath([KeySize]byte(p.pubB), PathChoice{Kind: PathNone}); err != nil {
					t.Fatal("switch peer path to none failed")
				}
			}

			// Send an authenticated packet from B appearing to originate at addrAlt.
			if err := p.muxB.SetPeerPath([KeySize]byte(p.pubA), PathChoice{Kind: PathDirect, Direct: p.addrA}); err != nil {
				t.Fatal("switch B to direct for alternate-source send failed")
			}
			p.memB.setSource(p.addrAlt)
			p.chB.Outbound <- p.pingBA
			waitForPing(t, p.chA, p.pingBA, testWaitCap, "authenticated packet from alternate source")
			p.memB.setSource(p.addrB)

			// Restore B's chosen path for checking A's outbound traffic.
			if tc.kind == PathRelay {
				if err := p.muxB.SetPeerPath([KeySize]byte(p.pubA), initB); err != nil {
					t.Fatal("restore B to relay failed")
				}
			}

			directBefore := p.memA.sentCount(p.addrB)
			totalTxBefore := p.memA.totalSent()
			relayBefore := p.relayAtoB.Load()
			noPathBefore := p.obsA.noPathErrs.Load()

			p.chA.Outbound <- p.pingAB

			switch tc.kind {
			case PathDirect:
				waitForPing(t, p.chB, p.pingAB, testWaitCap, "post-roam ping A to B over direct")
				waitInnerSent(t, p.memA, p.addrB, directBefore)
				if p.relayAtoB.Load() != relayBefore {
					t.Fatal("direct peer leaked traffic to relay")
				}
			case PathRelay:
				waitForPing(t, p.chB, p.pingAB, testWaitCap, "post-roam ping A to B over relay")
				waitRelaySent(t, &p.relayAtoB, p.wakeRelAB, relayBefore)
				if p.memA.totalSent() != totalTxBefore {
					t.Fatal("relay peer sent direct UDP packet after alternate-source arrival")
				}
			case PathNone:
				waitNoPath(t, p.obsA, noPathBefore)
				if p.memA.totalSent() != totalTxBefore || p.relayAtoB.Load() != relayBefore {
					t.Fatal("PathNone peer emitted outbound packet after alternate-source arrival")
				}
			}

			if p.memA.sentCount(p.addrAlt) != 0 || p.memAlt.totalRecv() != 0 {
				t.Fatal("path-managed peer roamed to alternate source address")
			}
			gotChoice, ok := p.muxA.PeerPath([KeySize]byte(p.pubB))
			wantChoice := initA
			if tc.kind == PathNone {
				wantChoice = PathChoice{Kind: PathNone}
			}
			if !ok || gotChoice != wantChoice {
				t.Fatal("MuxBind peer path choice mutated after alternate-source arrival")
			}
			p.assertSyntheticEndpoint(t)
		})
	}

	t.Run("authenticated-handshake-initiation-from-alt-source", func(t *testing.T) {
		p := newRoamingPair(t)
		initA := PathChoice{Kind: PathDirect, Direct: p.addrB}
		initB := PathChoice{Kind: PathDirect, Direct: p.addrA}
		p.start(t, initA, initB)

		p.chA.Outbound <- p.pingAB
		waitForPing(t, p.chB, p.pingAB, testWaitCap, "initial handshake A to B")

		// Build a fresh device with B's private key bound at addrAlt so it sends
		// a real authenticated handshake initiation from another address.
		memSpoof := p.router.newBind(netip.MustParseAddrPort("203.0.113.10:45555"))
		memSpoof.setSource(p.addrAlt)
		muxSpoof := NewMuxBind(memSpoof)
		synASpoof, err := muxSpoof.RegisterPeerPath([KeySize]byte(p.pubA))
		if err != nil {
			t.Fatal("register spoofed peer A failed")
		}
		if err := muxSpoof.SetPeerPath([KeySize]byte(p.pubA), PathChoice{Kind: PathDirect, Direct: p.addrA}); err != nil {
			t.Fatal("set spoofed peer path failed")
		}
		_, chSpoof := newTestWGDeviceWithSyntheticEndpoint(t, muxSpoof, p.privB, p.pubA, p.tunnelAddr[0].String(), synASpoof)

		chosenBefore := p.memA.sentCount(p.addrB)
		altBefore := p.memAlt.totalRecv()
		chSpoof.Outbound <- p.pingBA

		// A must reply with its handshake response on the chosen path, not addrAlt.
		waitInnerSent(t, p.memA, p.addrB, chosenBefore)
		if p.memA.sentCount(p.addrAlt) != 0 || p.memAlt.totalRecv() != altBefore {
			t.Fatal("authenticated handshake initiation redirected response to alternate address")
		}
		p.assertSyntheticEndpoint(t)
	})
}

// TestAB06_WG_ForgedPacketDoesNotMovePath proves that random datagrams and
// truncated or forged handshake packets from another source address cannot
// redirect outbound traffic or alter a path-managed peer's endpoint (AB-06).
func TestAB06_WG_ForgedPacketDoesNotMovePath(t *testing.T) {
	cases := []struct {
		name string
		kind PathKind
	}{
		{name: "direct", kind: PathDirect},
		{name: "relay", kind: PathRelay},
		{name: "none", kind: PathNone},
	}

	forged := [][]byte{
		deterministicBytes(1, 1),
		deterministicBytes(32, 2),
		deterministicBytes(92, 3),
		deterministicBytes(148, 4),
		deterministicBytes(256, 5),
		makeForgedHandshake(1, 6),
		makeForgedHandshake(32, 7),
		makeForgedHandshake(64, 8),
		makeForgedHandshake(147, 9),
		makeForgedHandshake(148, 10),
		makeWGTestPacket(4, 64),
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newRoamingPair(t)
			var initA, initB PathChoice
			switch tc.kind {
			case PathDirect, PathNone:
				initA = PathChoice{Kind: PathDirect, Direct: p.addrB}
				initB = PathChoice{Kind: PathDirect, Direct: p.addrA}
			case PathRelay:
				initA = PathChoice{Kind: PathRelay, RelayID: p.relayID}
				initB = PathChoice{Kind: PathRelay, RelayID: p.relayID}
			}
			p.start(t, initA, initB)

			p.chA.Outbound <- p.pingAB
			waitForPing(t, p.chB, p.pingAB, testWaitCap, "initial ping A to B")

			if tc.kind == PathNone {
				if err := p.muxA.SetPeerPath([KeySize]byte(p.pubB), PathChoice{Kind: PathNone}); err != nil {
					t.Fatal("switch peer path to none failed")
				}
			}

			for _, pkt := range forged {
				p.memA.deliver(p.addrAlt, pkt)
			}
			// A subsequent valid packet on the same receive path confirms the forged
			// batch was drained without requiring sleeps.
			p.chB.Outbound <- p.pingBA
			waitForPing(t, p.chA, p.pingBA, testWaitCap, "post-forge valid ping B to A")

			directBefore := p.memA.sentCount(p.addrB)
			totalTxBefore := p.memA.totalSent()
			relayBefore := p.relayAtoB.Load()
			noPathBefore := p.obsA.noPathErrs.Load()

			p.chA.Outbound <- p.pingAB
			switch tc.kind {
			case PathDirect:
				waitForPing(t, p.chB, p.pingAB, testWaitCap, "post-forge ping A to B over direct")
				waitInnerSent(t, p.memA, p.addrB, directBefore)
				if p.relayAtoB.Load() != relayBefore {
					t.Fatal("forged packet diverted direct peer to relay")
				}
			case PathRelay:
				waitForPing(t, p.chB, p.pingAB, testWaitCap, "post-forge ping A to B over relay")
				waitRelaySent(t, &p.relayAtoB, p.wakeRelAB, relayBefore)
				if p.memA.totalSent() != totalTxBefore {
					t.Fatal("forged packet diverted relay peer to direct UDP")
				}
			case PathNone:
				waitNoPath(t, p.obsA, noPathBefore)
				if p.memA.totalSent() != totalTxBefore || p.relayAtoB.Load() != relayBefore {
					t.Fatal("forged packet caused PathNone peer to transmit")
				}
			}

			if p.memA.sentCount(p.addrAlt) != 0 || p.memAlt.totalRecv() != 0 {
				t.Fatal("forged packet moved peer path to attacker address")
			}
			gotChoice, ok := p.muxA.PeerPath([KeySize]byte(p.pubB))
			wantChoice := initA
			if tc.kind == PathNone {
				wantChoice = PathChoice{Kind: PathNone}
			}
			if !ok || gotChoice != wantChoice {
				t.Fatal("forged packet altered MuxBind path choice")
			}
			p.assertSyntheticEndpoint(t)
		})
	}
}

// TestAB03_PathSwitch_ExactAllowedIPs verifies that switching a path-managed
// peer across relay -> direct -> relay -> none keeps AllowedIPs exactly equal
// to its assigned /32 and /128 addresses and continues dropping packets with
// another member's or unassigned inner source IP (AB-03, FR-13).
func TestAB03_PathSwitch_ExactAllowedIPs(t *testing.T) {
	router := newMemRouter()
	addrA := netip.MustParseAddrPort("192.0.2.1:51820")
	addrB := netip.MustParseAddrPort("198.51.100.2:51820")
	memA := router.newBind(addrA)
	memB := router.newBind(addrB)
	muxA := NewMuxBind(memA)
	muxB := NewMuxBind(memB)
	obsA := newObservingBind(muxA)

	privA := mustGenKey(t)
	privB := mustGenKey(t)
	privC := mustGenKey(t)
	pubA := privA.PublicKey()
	pubB := privB.PublicKey()
	pubC := privC.PublicKey()
	relayID := makeSyntheticRelayID(93)

	synB, err := muxA.RegisterPeerPath([KeySize]byte(pubB))
	if err != nil {
		t.Fatal("register peer B failed")
	}
	synC, err := muxA.RegisterPeerPath([KeySize]byte(pubC))
	if err != nil {
		t.Fatal("register peer C failed")
	}
	synA, err := muxB.RegisterPeerPath([KeySize]byte(pubA))
	if err != nil {
		t.Fatal("register peer A failed")
	}

	var relayAtoB atomic.Int64
	wakeRelAB := make(chan struct{}, 1)
	muxA.SetRelaySender(func(rid [RelayIDSize]byte, pk [KeySize]byte, pkt []byte) error {
		if pk != [KeySize]byte(pubB) {
			return ErrUnknownPeerPath
		}
		relayAtoB.Add(1)
		signal(wakeRelAB)
		muxB.EnqueueRelayPacket(rid, [KeySize]byte(pubA), pkt)
		return nil
	})
	muxB.SetRelaySender(func(rid [RelayIDSize]byte, _ [KeySize]byte, pkt []byte) error {
		muxA.EnqueueRelayPacket(rid, [KeySize]byte(pubB), pkt)
		return nil
	})

	aV4 := netip.MustParseAddr("100.64.0.1")
	aV6 := netip.MustParseAddr("fd00::1")
	bV4 := netip.MustParseAddr("100.64.0.2")
	bV6 := netip.MustParseAddr("fd00::2")
	cV4 := netip.MustParseAddr("100.64.0.3")
	cV6 := netip.MustParseAddr("fd00::3")
	unassignedV4 := netip.MustParseAddr("100.64.0.99")

	wantAllowedB := []netip.Prefix{
		netip.PrefixFrom(bV4, 32),
		netip.PrefixFrom(bV6, 128),
	}
	slices.SortFunc(wantAllowedB, comparePrefix)

	chA := tuntest.NewChannelTUN()
	devA := device.NewDevice(chA.TUN(), obsA, device.NewLogger(device.LogLevelSilent, ""))
	devA.DisableSomeRoamingForBrokenMobileSemantics()
	t.Cleanup(devA.Close)
	var cfgA strings.Builder
	cfgA.WriteString("private_key=" + string(hexKey(privA)) + "\n")
	cfgA.WriteString("listen_port=0\nreplace_peers=true\n")
	cfgA.WriteString("public_key=" + string(hexKey(pubB)) + "\n")
	cfgA.WriteString("allowed_ip=" + bV4.String() + "/32\n")
	cfgA.WriteString("allowed_ip=" + bV6.String() + "/128\n")
	cfgA.WriteString("endpoint=" + synB.String() + "\n")
	// Peer C owns cV4/cV6 so B spoofing C tests cross-peer ownership enforcement.
	cfgA.WriteString("public_key=" + string(hexKey(pubC)) + "\n")
	cfgA.WriteString("allowed_ip=" + cV4.String() + "/32\n")
	cfgA.WriteString("allowed_ip=" + cV6.String() + "/128\n")
	cfgA.WriteString("endpoint=" + synC.String() + "\n")
	if err := devA.IpcSet(cfgA.String()); err != nil {
		t.Fatal("IpcSet A failed")
	}

	chB := tuntest.NewChannelTUN()
	devB := device.NewDevice(chB.TUN(), muxB, device.NewLogger(device.LogLevelSilent, ""))
	devB.DisableSomeRoamingForBrokenMobileSemantics()
	t.Cleanup(devB.Close)
	var cfgB strings.Builder
	cfgB.WriteString("private_key=" + string(hexKey(privB)) + "\n")
	cfgB.WriteString("listen_port=0\nreplace_peers=true\n")
	cfgB.WriteString("public_key=" + string(hexKey(pubA)) + "\n")
	cfgB.WriteString("allowed_ip=" + aV4.String() + "/32\n")
	cfgB.WriteString("allowed_ip=" + aV6.String() + "/128\n")
	cfgB.WriteString("endpoint=" + synA.String() + "\n")
	if err := devB.IpcSet(cfgB.String()); err != nil {
		t.Fatal("IpcSet B failed")
	}

	relayChoiceA := PathChoice{Kind: PathRelay, RelayID: relayID}
	relayChoiceB := PathChoice{Kind: PathRelay, RelayID: relayID}
	directChoiceA := PathChoice{Kind: PathDirect, Direct: addrB}
	directChoiceB := PathChoice{Kind: PathDirect, Direct: addrA}
	if err := muxA.SetPeerPath([KeySize]byte(pubB), relayChoiceA); err != nil {
		t.Fatal("set initial relay path A failed")
	}
	if err := muxB.SetPeerPath([KeySize]byte(pubA), relayChoiceB); err != nil {
		t.Fatal("set initial relay path B failed")
	}
	if err := devA.Up(); err != nil {
		t.Fatal("devA up failed")
	}
	if err := devB.Up(); err != nil {
		t.Fatal("devB up failed")
	}

	spoofCV4 := tuntest.Ping(aV4, cV4)
	spoofCV6 := makeIPv6Echo(aV6, cV6, 1)
	spoofUnassigned := tuntest.Ping(aV4, unassignedV4)
	validV4 := tuntest.Ping(aV4, bV4)
	validV6 := makeIPv6Echo(aV6, bV6, 2)
	pingAB := tuntest.Ping(bV4, aV4)

	stages := []struct {
		name    string
		choiceA PathChoice
		choiceB PathChoice
	}{
		{name: "relay-initial", choiceA: relayChoiceA, choiceB: relayChoiceB},
		{name: "direct", choiceA: directChoiceA, choiceB: directChoiceB},
		{name: "relay-again", choiceA: relayChoiceA, choiceB: relayChoiceB},
		{name: "none", choiceA: PathChoice{Kind: PathNone}, choiceB: relayChoiceB},
	}

	for _, st := range stages {
		t.Run(st.name, func(t *testing.T) {
			if err := muxA.SetPeerPath([KeySize]byte(pubB), st.choiceA); err != nil {
				t.Fatal("switch peer path A failed")
			}
			if err := muxB.SetPeerPath([KeySize]byte(pubA), st.choiceB); err != nil {
				t.Fatal("switch peer path B failed")
			}

			gotAllowed := readIpcPeerAllowedIPs(t, devA, pubB)
			if !slices.Equal(gotAllowed, wantAllowedB) {
				t.Fatal("peer AllowedIPs changed after path switch")
			}
			if got := readIpcPeerEndpoint(t, devA, pubB); got != synB.String() {
				t.Fatal("peer synthetic endpoint changed after path switch")
			}

			// Send spoofed inner sources before valid markers; wireguard-go's
			// sequential receiver processes them in counter order, so seeing both
			// valid packets proves the spoofed packets were dropped.
			chB.Outbound <- spoofCV4
			chB.Outbound <- spoofCV6
			chB.Outbound <- spoofUnassigned
			chB.Outbound <- validV4
			chB.Outbound <- validV6

			gotV4, gotV6 := false, false
			deadline := time.After(testWaitCap)
			for !gotV4 || !gotV6 {
				select {
				case pkt := <-chA.Inbound:
					switch {
					case bytes.Equal(pkt, spoofCV4), bytes.Equal(pkt, spoofCV6), bytes.Equal(pkt, spoofUnassigned):
						t.Fatal("spoofed inner source packet passed AllowedIPs after path switch")
					case bytes.Equal(pkt, validV4):
						gotV4 = true
					case bytes.Equal(pkt, validV6):
						gotV6 = true
					default:
						t.Fatal("unexpected inner packet delivered after path switch")
					}
				case <-deadline:
					t.Fatalf("timed out waiting for valid marker packets after path switch (gotV4=%v gotV6=%v)", gotV4, gotV6)
				}
			}

			// Verify outbound still obeys the switched path.
			switch st.choiceA.Kind {
			case PathRelay:
				before := relayAtoB.Load()
				chA.Outbound <- pingAB
				waitForPing(t, chB, pingAB, testWaitCap, "outbound relay ping")
				waitRelaySent(t, &relayAtoB, wakeRelAB, before)
			case PathDirect:
				before := memA.sentCount(addrB)
				chA.Outbound <- pingAB
				waitForPing(t, chB, pingAB, testWaitCap, "outbound direct ping")
				waitInnerSent(t, memA, addrB, before)
			case PathNone:
				beforeNoPath := obsA.noPathErrs.Load()
				beforeTx := memA.totalSent()
				beforeRel := relayAtoB.Load()
				chA.Outbound <- pingAB
				waitNoPath(t, obsA, beforeNoPath)
				if memA.totalSent() != beforeTx || relayAtoB.Load() != beforeRel {
					t.Fatal("PathNone leaked outbound packet after switch")
				}
			}
		})
	}
}

// A relay that changes ciphertext can only lose packets (AB-09). Data packets of
// a session are delivered in order, so the untouched packet at the end proves
// that none of the changed ones came through.
func TestAB09_WG_ChangedRelayPacketIsDropped(t *testing.T) {
	p := newRoamingPair(t)
	const transportData = 4
	var change atomic.Int64 // byte to change in each data packet, -1 for none
	change.Store(-1)
	p.muxA.SetRelaySender(func(rid [RelayIDSize]byte, _ [KeySize]byte, pkt []byte) error {
		out := bytes.Clone(pkt)
		if i := int(change.Load()); i >= 0 && out[0] == transportData {
			out[i%len(out)] ^= 1
		}
		p.muxB.EnqueueRelayPacket(rid, [KeySize]byte(p.pubA), out)
		p.relayAtoB.Add(1)
		signal(p.wakeRelAB)
		return nil
	})
	relayed := PathChoice{Kind: PathRelay, RelayID: p.relayID}
	p.start(t, relayed, relayed)
	p.chA.Outbound <- p.pingAB
	waitForPing(t, p.chB, p.pingAB, testWaitCap, "first ping")

	// Type, receiver, first ciphertext byte, and a byte of the tag.
	for _, i := range []int64{0, 4, 16, int64(len(p.pingAB)) + 20} {
		change.Store(i)
		before := p.relayAtoB.Load()
		p.chA.Outbound <- p.pingAB
		waitRelaySent(t, &p.relayAtoB, p.wakeRelAB, before)
	}
	change.Store(-1)
	last := bytes.Clone(p.pingAB)
	last[len(last)-1] ^= 1
	p.chA.Outbound <- last
	select {
	case got := <-p.chB.Inbound:
		if !bytes.Equal(got, last) {
			t.Fatal("a packet that the relay changed was delivered")
		}
	case <-time.After(testWaitCap):
		t.Fatal("the untouched packet did not arrive")
	}
}
