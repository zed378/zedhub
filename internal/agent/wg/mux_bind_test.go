package wg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/stun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeEndpoint struct {
	raw string
}

func (e fakeEndpoint) ClearSrc()           {}
func (e fakeEndpoint) SrcToString() string { return "" }
func (e fakeEndpoint) DstToString() string { return e.raw }
func (e fakeEndpoint) DstToBytes() []byte  { return []byte(e.raw) }
func (e fakeEndpoint) DstIP() netip.Addr {
	ap, err := netip.ParseAddrPort(e.raw)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr()
}
func (e fakeEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

type fakeBatch struct {
	packets [][]byte
	eps     []conn.Endpoint
	err     error
}

type fakeBind struct {
	mu          sync.Mutex
	open        bool
	port        uint16
	mark        uint32
	batchSize   int
	sendErr     error
	openErr     error
	closeErr    error
	openCount   int
	closeCount  int
	sent        [][]byte
	sentEps     []conn.Endpoint
	batches     chan fakeBatch
	closed      chan struct{}
	closeRecvOn bool
}

func newFakeBind(port uint16, batchSize int) *fakeBind {
	return &fakeBind{
		port:      port,
		batchSize: batchSize,
		batches:   make(chan fakeBatch, 64),
		closed:    make(chan struct{}),
	}
}

func (f *fakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.openErr != nil {
		return nil, 0, f.openErr
	}
	if f.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	f.open = true
	f.openCount++
	if port != 0 {
		f.port = port
	} else if f.port == 0 {
		f.port = 51820
	}
	f.closed = make(chan struct{})
	closedCh := f.closed
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-closedCh:
			if f.closeRecvOn {
				return 0, errors.New("fake underlying close")
			}
			return 0, net.ErrClosed
		case batch := <-f.batches:
			if batch.err != nil {
				return 0, batch.err
			}
			n := min(len(batch.packets), len(packets), len(sizes))
			for i := range n {
				sz := copy(packets[i], batch.packets[i])
				sizes[i] = sz
				if i < len(batch.eps) && i < len(eps) {
					eps[i] = batch.eps[i]
				}
			}
			return n, nil
		}
	}
	return []conn.ReceiveFunc{fn}, f.port, nil
}

func (f *fakeBind) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closeCount++
	if !f.open {
		return nil
	}
	f.open = false
	close(f.closed)
	return f.closeErr
}

func (f *fakeBind) SetMark(mark uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mark = mark
	return nil
}

func (f *fakeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.open {
		return net.ErrClosed
	}
	if f.sendErr != nil {
		return f.sendErr
	}
	for _, b := range bufs {
		f.sent = append(f.sent, bytes.Clone(b))
		f.sentEps = append(f.sentEps, ep)
	}
	return nil
}

func (f *fakeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if _, err := netip.ParseAddrPort(s); err != nil {
		return nil, err
	}
	return fakeEndpoint{raw: s}, nil
}

func (f *fakeBind) BatchSize() int {
	return f.batchSize
}

func makeWGTestPacket(msgType byte, totalLen int) []byte {
	pkt := make([]byte, totalLen)
	pkt[0] = msgType
	// Reserved bytes 1..3 remain 0.
	return pkt
}

func mustSTUNRequest(t *testing.T, fp bool) ([]byte, stun.TransactionID) {
	t.Helper()
	id, err := stun.NewTransactionID()
	if err != nil {
		t.Fatalf("NewTransactionID: %v", err)
	}
	return stun.AppendRequest(nil, id, fp), id
}

func mustSTUNResponse(t *testing.T, id stun.TransactionID, mapped string, fp bool) []byte {
	t.Helper()
	raw, err := stun.AppendResponse(nil, id, netip.MustParseAddrPort(mapped), fp)
	if err != nil {
		t.Fatalf("AppendResponse: %v", err)
	}
	return raw
}

func makeSTUNError(id stun.TransactionID) []byte {
	b := make([]byte, stun.HeaderBytes)
	b[0], b[1] = 0x01, 0x11
	b[4], b[5], b[6], b[7] = 0x21, 0x12, 0xa4, 0x42
	copy(b[8:], id[:])
	return b
}

func newTestWGDevice(t *testing.T, bind conn.Bind, priv, peerPub wgtypes.Key, peerIP string, peerPort uint16) (*device.Device, *tuntest.ChannelTUN) {
	t.Helper()
	ch := tuntest.NewChannelTUN()
	dev := device.NewDevice(ch.TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(priv[:]))
	fmt.Fprintf(&b, "listen_port=0\n")
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(peerPub[:]))
	fmt.Fprintf(&b, "allowed_ip=%s/32\n", peerIP)
	if peerPort != 0 {
		fmt.Fprintf(&b, "endpoint=127.0.0.1:%d\n", peerPort)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("dev.Up: %v", err)
	}
	return dev, ch
}

func readIpcListenPort(t *testing.T, dev *device.Device) uint16 {
	t.Helper()
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	for _, line := range strings.Split(got, "\n") {
		if after, ok := strings.CutPrefix(line, "listen_port="); ok {
			var p uint16
			if _, err := fmt.Sscanf(after, "%d", &p); err != nil {
				t.Fatalf("parse listen_port=%q: %v", after, err)
			}
			return p
		}
	}
	t.Fatalf("listen_port not found in IpcGet output")
	return 0
}

// TestMuxBindSharedSocketSTUNAndWireGuard verifies section 21: STUN request
// and response share the exact UDP port bound by wireguard-go, and WireGuard
// traffic flows over the tuntest device pair unchanged.
func TestMuxBindSharedSocketSTUNAndWireGuard(t *testing.T) {
	privA, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	muxA := NewMuxBind(conn.NewDefaultBind())
	muxB := NewMuxBind(conn.NewDefaultBind())

	devA, chA := newTestWGDevice(t, muxA, privA, privB.PublicKey(), "100.64.0.2", 0)
	portA := muxA.Port()
	if portA == 0 {
		t.Fatal("muxA.Port() == 0 while device is up")
	}
	if ipcPort := readIpcListenPort(t, devA); ipcPort != portA {
		t.Fatalf("muxA.Port() = %d, device listen_port = %d", portA, ipcPort)
	}

	devB, chB := newTestWGDevice(t, muxB, privB, privA.PublicKey(), "100.64.0.1", portA)
	portB := muxB.Port()
	if portB == 0 {
		t.Fatal("muxB.Port() == 0 while device is up")
	}
	if ipcPort := readIpcListenPort(t, devB); ipcPort != portB {
		t.Fatalf("muxB.Port() = %d, device listen_port = %d", portB, ipcPort)
	}

	// Start a local UDP responder mimicking a STUN Binding server.
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = srvConn.Close() })
	srvAddr := netip.MustParseAddrPort(srvConn.LocalAddr().String())

	reqBytes, txID := mustSTUNRequest(t, true)
	if err := muxA.SendSTUN(srvAddr, reqBytes); err != nil {
		t.Fatalf("SendSTUN: %v", err)
	}

	if err := srvConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, stun.MaxMessageBytes+1)
	n, from, err := srvConn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("server read STUN request: %v", err)
	}
	if from.Port() != portA {
		t.Fatalf("STUN request left from port %d, want WireGuard port %d", from.Port(), portA)
	}
	req, err := stun.ParseRequest(buf[:n])
	if err != nil || req.ID != txID || !req.Fingerprint {
		t.Fatalf("ParseRequest = %+v, %v", req, err)
	}

	respBytes := mustSTUNResponse(t, req.ID, from.Addr().Unmap().String()+fmt.Sprintf(":%d", from.Port()), true)
	if err := srvConn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := srvConn.WriteToUDPAddrPort(respBytes, from); err != nil {
		t.Fatalf("server write STUN response: %v", err)
	}

	select {
	case got := <-muxA.STUNPackets():
		if got.From != srvAddr {
			t.Fatalf("STUN packet From = %v, want %v", got.From, srvAddr)
		}
		if !bytes.Equal(got.Data, respBytes) {
			t.Fatalf("STUN packet Data mismatch: got %x want %x", got.Data, respBytes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for STUN response on muxA")
	}

	// Verify WireGuard traffic traverses the same shared sockets unchanged.
	// In tuntest.ChannelTUN, Outbound feeds the device and Inbound receives decrypted packets.
	// tuntest.Ping takes (dst, src).
	pingPkt := tuntest.Ping(netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2"))
	chB.Outbound <- pingPkt

	select {
	case got := <-chA.Inbound:
		if !bytes.Equal(got, pingPkt) {
			t.Fatalf("WireGuard payload mismatch: got %d bytes, want %d", len(got), len(pingPkt))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for WireGuard packet on devA")
	}
}

func TestMuxBindMixedBatchAndZeroAlloc(t *testing.T) {
	inner := newFakeBind(51820, 16)
	mux := NewMuxBind(inner)
	fns, port, err := mux.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if port != 51820 || mux.Port() != 51820 {
		t.Fatalf("port = %d / %d, want 51820", port, mux.Port())
	}
	t.Cleanup(func() { _ = mux.Close() })

	wg1 := makeWGTestPacket(1, 148)
	wg2 := makeWGTestPacket(2, 92)
	wg3 := makeWGTestPacket(3, 64)
	wg4 := makeWGTestPacket(4, 32)
	stunReq, reqID := mustSTUNRequest(t, false)
	stunSucc := mustSTUNResponse(t, reqID, "198.51.100.1:41000", false)
	stunErr := makeSTUNError(reqID)
	// Oversized packet with STUN header must not be classified as STUN (stun.Classify cap).
	oversized := make([]byte, stun.MaxMessageBytes+1)
	copy(oversized, stunSucc)
	// Truncated 19-byte STUN prefix must pass through unchanged.
	truncated := bytes.Clone(stunSucc[:stun.HeaderBytes-1])
	// STUN success with unparseable endpoint is dropped from WG and counted.
	stunBadEp := mustSTUNResponse(t, reqID, "198.51.100.2:41001", false)
	// STUN success with IPv4-mapped IPv6 endpoint is unmapped.
	stunMapped := mustSTUNResponse(t, reqID, "198.51.100.3:41002", false)

	batch := fakeBatch{
		packets: [][]byte{wg1, stunReq, wg2, stunSucc, wg3, stunErr, wg4, oversized, truncated, stunBadEp, stunMapped},
		eps: []conn.Endpoint{
			fakeEndpoint{raw: "192.0.2.1:51820"},
			fakeEndpoint{raw: "192.0.2.2:3478"},
			fakeEndpoint{raw: "192.0.2.1:51820"},
			fakeEndpoint{raw: "192.0.2.3:3478"},
			fakeEndpoint{raw: "192.0.2.1:51820"},
			fakeEndpoint{raw: "192.0.2.4:3478"},
			fakeEndpoint{raw: "192.0.2.1:51820"},
			fakeEndpoint{raw: "192.0.2.5:3478"},
			fakeEndpoint{raw: "192.0.2.6:3478"},
			fakeEndpoint{raw: "not-an-addrport"},
			fakeEndpoint{raw: "[::ffff:192.0.2.7]:3478"},
		},
	}
	inner.batches <- batch

	bufs := make([][]byte, 16)
	sizes := make([]int, 16)
	eps := make([]conn.Endpoint, 16)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	n, err := fns[0](bufs, sizes, eps)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if n != len(batch.packets) {
		t.Fatalf("n = %d, want %d", n, len(batch.packets))
	}

	wantSizes := []int{len(wg1), 0, len(wg2), 0, len(wg3), 0, len(wg4), len(oversized), len(truncated), 0, 0}
	for i, want := range wantSizes {
		if sizes[i] != want {
			t.Errorf("sizes[%d] = %d, want %d", i, sizes[i], want)
		}
		if want > 0 && !bytes.Equal(bufs[i][:sizes[i]], batch.packets[i]) {
			t.Errorf("packet %d mutated", i)
		}
	}

	// Mutate caller packet buffers to ensure queued STUN packets do not alias them.
	clear(bufs[3])
	clear(bufs[10])

	p1 := <-mux.STUNPackets()
	if p1.From != netip.MustParseAddrPort("192.0.2.3:3478") || !bytes.Equal(p1.Data, stunSucc) {
		t.Fatalf("first queued STUN packet = %+v", p1)
	}
	p2 := <-mux.STUNPackets()
	if p2.From != netip.MustParseAddrPort("192.0.2.7:3478") || !bytes.Equal(p2.Data, stunMapped) {
		t.Fatalf("second queued STUN packet = %+v (want unmapped 192.0.2.7:3478)", p2)
	}
	if len(mux.STUNPackets()) != 0 {
		t.Fatalf("unexpected extra STUN packets: %d", len(mux.STUNPackets()))
	}
	if got := mux.DroppedSTUN(); got != 1 {
		t.Fatalf("DroppedSTUN() = %d, want 1 (bad endpoint)", got)
	}

	// Verify demux does not allocate for WireGuard packets.
	wgOnly := [][]byte{wg1, wg2, wg3, wg4}
	wgSizes := []int{len(wg1), len(wg2), len(wg3), len(wg4)}
	wgEps := []conn.Endpoint{
		fakeEndpoint{raw: "192.0.2.1:51820"},
		fakeEndpoint{raw: "192.0.2.1:51820"},
		fakeEndpoint{raw: "192.0.2.1:51820"},
		fakeEndpoint{raw: "192.0.2.1:51820"},
	}
	allocs := testing.AllocsPerRun(100, func() {
		mux.demux(wgOnly, wgSizes, wgEps, len(wgOnly))
	})
	if allocs != 0 {
		t.Fatalf("demux allocated %v times per WireGuard batch, want 0", allocs)
	}
}

// TestMuxBindFullSTUNQueueDoesNotBlockWireGuard verifies section 21.
func TestMuxBindFullSTUNQueueDoesNotBlockWireGuard(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	if cap(mux.STUNPackets()) != 16 {
		t.Fatalf("cap(STUNPackets()) = %d, want 16", cap(mux.STUNPackets()))
	}
	fns, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	bufs := make([][]byte, 8)
	sizes := make([]int, 8)
	eps := make([]conn.Endpoint, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}

	// Fill all 16 queue slots.
	for i := range 16 {
		_, id := mustSTUNRequest(t, false)
		resp := mustSTUNResponse(t, id, fmt.Sprintf("198.51.100.%d:42000", i+1), false)
		inner.batches <- fakeBatch{
			packets: [][]byte{resp},
			eps:     []conn.Endpoint{fakeEndpoint{raw: "192.0.2.10:3478"}},
		}
		n, err := fns[0](bufs, sizes, eps)
		if err != nil || n != 1 || sizes[0] != 0 {
			t.Fatalf("fill %d: n=%d size=%d err=%v", i, n, sizes[0], err)
		}
	}
	if len(mux.STUNPackets()) != 16 || mux.DroppedSTUN() != 0 {
		t.Fatalf("len=%d dropped=%d, want 16 and 0", len(mux.STUNPackets()), mux.DroppedSTUN())
	}

	// Overflow with one more STUN response alongside a WireGuard packet.
	_, id := mustSTUNRequest(t, false)
	extraResp := mustSTUNResponse(t, id, "198.51.100.200:42000", false)
	wgPkt := makeWGTestPacket(4, 64)
	inner.batches <- fakeBatch{
		packets: [][]byte{extraResp, wgPkt},
		eps: []conn.Endpoint{
			fakeEndpoint{raw: "192.0.2.10:3478"},
			fakeEndpoint{raw: "192.0.2.11:51820"},
		},
	}

	done := make(chan struct{})
	var n int
	go func() {
		defer close(done)
		n, err = fns[0](bufs, sizes, eps)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("receive blocked on full STUN queue")
	}
	if err != nil || n != 2 {
		t.Fatalf("overflow recv: n=%d err=%v", n, err)
	}
	if sizes[0] != 0 {
		t.Fatalf("overflow STUN packet leaked to WireGuard: sizes[0]=%d", sizes[0])
	}
	if sizes[1] != len(wgPkt) || !bytes.Equal(bufs[1][:sizes[1]], wgPkt) {
		t.Fatalf("WireGuard packet affected by full STUN queue")
	}
	if got := mux.DroppedSTUN(); got != 1 {
		t.Fatalf("DroppedSTUN() = %d, want 1", got)
	}
}

// TestMuxBindPreservesPhase1Invariants covers non-root bind pass-throughs,
// port-zero allocation (U233), and peerConfig endpoint/AllowedIPs invariants.
func TestMuxBindPreservesPhase1Invariants(t *testing.T) {
	inner := newFakeBind(41234, 32)
	mux := NewMuxBind(inner)

	if mux.BatchSize() != 32 {
		t.Fatalf("BatchSize = %d, want 32", mux.BatchSize())
	}
	if err := mux.SetMark(0x55); err != nil {
		t.Fatalf("SetMark: %v", err)
	}
	if inner.mark != 0x55 {
		t.Fatalf("inner mark = %#x, want 0x55", inner.mark)
	}

	// U233: port 0 delegates dynamic allocation to the inner bind.
	_, port, err := mux.Open(0)
	if err != nil || port != 41234 || mux.Port() != 41234 {
		t.Fatalf("Open(0): port=%d mux.Port=%d err=%v", port, mux.Port(), err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	ep, err := mux.ParseEndpoint("192.0.2.5:51820")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	wgPkt := makeWGTestPacket(4, 48)
	if err := mux.Send([][]byte{wgPkt}, ep); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(inner.sent) != 1 || !bytes.Equal(inner.sent[0], wgPkt) {
		t.Fatalf("Send did not pass WireGuard packet unchanged")
	}
	if inner.sentEps[0] != ep {
		t.Fatalf("Send modified endpoint: got %v want %v", inner.sentEps[0], ep)
	}

	// Verify pinned endpoint clearing still produces remove+re-add in peerConfig.
	key := [KeySize]byte{9}
	pinned := netip.MustParseAddrPort("192.0.2.5:51820")
	actual := []wgtypes.Peer{{
		PublicKey:  wgtypes.Key(key),
		Endpoint:   net.UDPAddrFromAddrPort(pinned),
		AllowedIPs: []net.IPNet{{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)}},
	}}
	// Using peerConfig directly checks Phase 1 pinnedEndpoints behavior is intact.
	s := testSpec(t)
	s.Peers[0].PublicKey = key
	s.Peers[0].Endpoint = nil
	s.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	cfg := peerConfig(actual, s.Peers, map[wgtypes.Key]bool{wgtypes.Key(key): true})
	if len(cfg.Peers) != 2 || !cfg.Peers[0].Remove || cfg.Peers[1].Endpoint != nil {
		t.Fatalf("pinned endpoint clearing broken: %+v", cfg.Peers)
	}
}

func TestMuxBindSendSTUNRefusals(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	req, id := mustSTUNRequest(t, false)
	validDst := netip.MustParseAddrPort("192.0.2.1:3478")

	// Closed bind refuses.
	if err := mux.SendSTUN(validDst, req); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed SendSTUN err = %v, want net.ErrClosed", err)
	}

	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	oversized := make([]byte, stun.MaxMessageBytes+1)
	copy(oversized, req)
	badPackets := map[string][]byte{
		"nil":       nil,
		"truncated": req[:19],
		"oversized": oversized,
		"success":   mustSTUNResponse(t, id, "198.51.100.1:41000", false),
		"error":     makeSTUNError(id),
		"wireguard": makeWGTestPacket(1, 32),
	}
	for name, pkt := range badPackets {
		if err := mux.SendSTUN(validDst, pkt); !errors.Is(err, ErrInvalidSTUNPacket) {
			t.Errorf("bad packet %s: err = %v, want ErrInvalidSTUNPacket", name, err)
		}
	}

	badDsts := map[string]netip.AddrPort{
		"invalid":   {},
		"port zero": netip.MustParseAddrPort("192.0.2.1:0"),
		"v4 mapped": netip.MustParseAddrPort("[::ffff:192.0.2.1]:3478"),
		"zone":      netip.MustParseAddrPort("[fe80::1%eth0]:3478"),
		"unspec v4": netip.MustParseAddrPort("0.0.0.0:3478"),
		"unspec v6": netip.MustParseAddrPort("[::]:3478"),
		"mcast v4":  netip.MustParseAddrPort("224.0.0.1:3478"),
		"mcast v6":  netip.MustParseAddrPort("[ff02::1]:3478"),
		"broadcast": netip.MustParseAddrPort("255.255.255.255:3478"),
	}
	for name, dst := range badDsts {
		if err := mux.SendSTUN(dst, req); !errors.Is(err, ErrInvalidSTUNPacket) {
			t.Errorf("bad dst %s (%v): err = %v, want ErrInvalidSTUNPacket", name, dst, err)
		}
	}
	if len(inner.sent) != 0 {
		t.Fatalf("refused SendSTUN calls leaked %d packets", len(inner.sent))
	}

	// Inner send error returns to caller without closing the bind.
	wantErr := errors.New("temporary send failure")
	inner.sendErr = wantErr
	if err := mux.SendSTUN(validDst, req); !errors.Is(err, wantErr) {
		t.Fatalf("inner error = %v, want %v", err, wantErr)
	}
	if mux.Port() != 51820 {
		t.Fatalf("SendSTUN error closed bind: Port() = %d", mux.Port())
	}
	inner.sendErr = nil
	if err := mux.SendSTUN(validDst, req); err != nil {
		t.Fatalf("valid SendSTUN after error failed: %v", err)
	}
}

func TestMuxBindCloseAndReopen(t *testing.T) {
	inner := newFakeBind(51820, 8)
	inner.closeRecvOn = true
	mux := NewMuxBind(inner)

	if mux.Port() != 0 {
		t.Fatalf("initial Port() = %d, want 0", mux.Port())
	}
	// Close before Open and repeated Close are safe no-ops.
	if err := mux.Close(); err != nil {
		t.Fatalf("Close before Open: %v", err)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("second Close before Open: %v", err)
	}

	fns1, p1, err := mux.Open(40001)
	if err != nil || p1 != 40001 || mux.Port() != 40001 {
		t.Fatalf("Open1: port=%d mux=%d err=%v", p1, mux.Port(), err)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Close1: %v", err)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Close1 repeat: %v", err)
	}
	if mux.Port() != 0 {
		t.Fatalf("Port() after Close = %d, want 0", mux.Port())
	}

	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	eps := []conn.Endpoint{nil}
	if _, err := fns1[0](bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old recv after Close err = %v, want net.ErrClosed", err)
	}

	ep, _ := mux.ParseEndpoint("192.0.2.1:51820")
	if err := mux.Send([][]byte{makeWGTestPacket(4, 32)}, ep); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send after Close err = %v, want net.ErrClosed", err)
	}
	req, _ := mustSTUNRequest(t, false)
	if err := mux.SendSTUN(netip.MustParseAddrPort("192.0.2.1:3478"), req); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SendSTUN after Close err = %v, want net.ErrClosed", err)
	}

	// Reopen on a new port works; old ReceiveFunc stays closed.
	fns2, p2, err := mux.Open(40002)
	if err != nil || p2 != 40002 || mux.Port() != 40002 {
		t.Fatalf("Open2: port=%d mux=%d err=%v", p2, mux.Port(), err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	if _, err := fns1[0](bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old recv after reopen err = %v, want net.ErrClosed", err)
	}

	wgPkt := makeWGTestPacket(4, 64)
	inner.batches <- fakeBatch{
		packets: [][]byte{wgPkt},
		eps:     []conn.Endpoint{fakeEndpoint{raw: "192.0.2.9:51820"}},
	}
	n, err := fns2[0](bufs, sizes, eps)
	if err != nil || n != 1 || sizes[0] != len(wgPkt) {
		t.Fatalf("reopened recv: n=%d size=%d err=%v", n, sizes[0], err)
	}
}

func TestMuxBindConcurrentCloseAndSend(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	ep, err := mux.ParseEndpoint("192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("192.0.2.1:3478")
	req, _ := mustSTUNRequest(t, false)
	wgPkt := makeWGTestPacket(4, 48)

	var stop atomic.Bool
	var wg sync.WaitGroup

	// Senders run concurrently with Open/Close cycles.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = mux.Send([][]byte{wgPkt}, ep)
				_ = mux.SendSTUN(dst, req)
				_ = mux.Port()
			}
		}()
	}

	for range 200 {
		_, _, _ = mux.Open(0)
		_ = mux.Close()
		_ = mux.Close()
	}
	stop.Store(true)
	wg.Wait()

	if mux.Port() != 0 {
		t.Fatalf("final Port() = %d, want 0", mux.Port())
	}
}

// blockingSendBind holds every Send until Close runs, like a full socket buffer.
type blockingSendBind struct {
	*fakeBind
	entered chan struct{}
}

func (b *blockingSendBind) Send([][]byte, conn.Endpoint) error {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	b.entered <- struct{}{}
	<-closed
	return net.ErrClosed
}

func TestMuxBindCloseUnblocksPendingSend(t *testing.T) {
	inner := &blockingSendBind{fakeBind: newFakeBind(51820, 8), entered: make(chan struct{}, 2)}
	mux := NewMuxBind(inner)
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	ep, err := mux.ParseEndpoint("192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := mustSTUNRequest(t, false)
	done := make(chan error, 3)
	go func() { done <- mux.Send([][]byte{makeWGTestPacket(4, 48)}, ep) }()
	go func() { done <- mux.SendSTUN(netip.MustParseAddrPort("192.0.2.1:3478"), req) }()
	<-inner.entered
	<-inner.entered
	go func() { _ = mux.Close(); done <- net.ErrClosed }()
	for range 3 {
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("send returned %v, want net.ErrClosed", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Close waits for a blocked send")
		}
	}
}

func TestMuxBindNilInner(t *testing.T) {
	mux := NewMuxBind(nil)
	if mux.Port() != 0 || mux.BatchSize() != 0 {
		t.Fatalf("unexpected non-zero state on nil inner")
	}
	if _, _, err := mux.Open(0); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Open(nil): %v", err)
	}
	if err := mux.Close(); err != nil {
		t.Fatalf("Close(nil): %v", err)
	}
	if err := mux.SetMark(1); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetMark(nil): %v", err)
	}
	if _, err := mux.ParseEndpoint("192.0.2.1:51820"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ParseEndpoint(nil): %v", err)
	}
	if err := mux.Send(nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send(nil): %v", err)
	}
	req, _ := mustSTUNRequest(t, false)
	if err := mux.SendSTUN(netip.MustParseAddrPort("192.0.2.1:3478"), req); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SendSTUN(nil): %v", err)
	}
}
