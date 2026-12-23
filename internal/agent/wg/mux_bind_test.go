package wg

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/disco"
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
	parseCount  atomic.Int64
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
	f.parseCount.Add(1)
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

func makeSyntheticPeerKey(n byte) [KeySize]byte {
	var k [KeySize]byte
	k[0] = n
	k[KeySize-1] = 0x5a
	return k
}

func makeSyntheticRelayID(n byte) [RelayIDSize]byte {
	var id [RelayIDSize]byte
	id[0] = n
	id[RelayIDSize-1] = 0xa5
	return id
}

func TestMuxBindPeerPathRegistryLimitsAndLifetime(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	// Zero peer key is refused.
	if _, err := mux.RegisterPeerPath([KeySize]byte{}); !errors.Is(err, ErrInvalidPathChoice) {
		t.Fatalf("zero peer key err = %v, want ErrInvalidPathChoice", err)
	}

	seen := make(map[netip.AddrPort]bool, controlproto.MaxPeersPerView)
	var firstPeer [KeySize]byte
	var firstAddr netip.AddrPort
	prefix := netip.MustParsePrefix("100::/64")

	for i := range controlproto.MaxPeersPerView {
		pk := makeSyntheticPeerKey(byte(i + 1))
		ap, err := mux.RegisterPeerPath(pk)
		if err != nil {
			t.Fatalf("RegisterPeerPath(%d): %v", i+1, err)
		}
		if !prefix.Contains(ap.Addr()) || ap.Port() != 1 || ap.Addr().Zone() != "" {
			t.Fatalf("slot %d gave invalid synthetic addr %v", i+1, ap)
		}
		if seen[ap] {
			t.Fatalf("duplicate synthetic addr %v at slot %d", ap, i+1)
		}
		seen[ap] = true
		if i == 0 {
			firstPeer = pk
			firstAddr = ap
		}
	}

	// Idempotent re-registration returns the same address without changing choice.
	relayID := makeSyntheticRelayID(1)
	if err := mux.SetPeerPath(firstPeer, PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatalf("SetPeerPath(firstPeer): %v", err)
	}
	again, err := mux.RegisterPeerPath(firstPeer)
	if err != nil || again != firstAddr {
		t.Fatalf("idempotent RegisterPeerPath = (%v, %v), want (%v, nil)", again, err, firstAddr)
	}
	ch, ok := mux.PeerPath(firstPeer)
	if !ok || ch.Kind != PathRelay || ch.RelayID != relayID {
		t.Fatalf("idempotent RegisterPeerPath altered choice: (%+v, %v)", ch, ok)
	}

	// 50th active peer is refused.
	extraPeer := makeSyntheticPeerKey(byte(controlproto.MaxPeersPerView + 1))
	if _, err := mux.RegisterPeerPath(extraPeer); !errors.Is(err, ErrTooManyPeerPaths) {
		t.Fatalf("50th peer err = %v, want ErrTooManyPeerPaths", err)
	}

	// Unregistering while open frees active count but MUST NOT reuse the slot address.
	mux.UnregisterPeerPath(firstPeer)
	mux.UnregisterPeerPath(firstPeer) // idempotent
	if _, ok := mux.PeerPath(firstPeer); ok {
		t.Fatal("unregistered peer still present in PeerPath")
	}
	newAddr, err := mux.RegisterPeerPath(extraPeer)
	if err != nil {
		t.Fatalf("RegisterPeerPath(extraPeer) after unregister: %v", err)
	}
	if newAddr == firstAddr || seen[newAddr] {
		t.Fatalf("slot reused while open: got %v, previously used %v", newAddr, firstAddr)
	}

	// Stale address of unregistered peer must never resolve.
	if _, err := mux.ParseEndpoint(firstAddr.String()); !errors.Is(err, ErrUnknownPeerPath) {
		t.Fatalf("stale ParseEndpoint(%v) = %v, want ErrUnknownPeerPath", firstAddr, err)
	}

	// Registry survives Close and Open.
	if err := mux.SetPeerPath(extraPeer, PathChoice{Kind: PathDirect, Direct: netip.MustParseAddrPort("198.51.100.10:51820")}); err != nil {
		t.Fatalf("SetPeerPath(extraPeer): %v", err)
	}
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	gotChoice, ok := mux.PeerPath(extraPeer)
	if !ok || gotChoice.Kind != PathDirect || gotChoice.Direct != netip.MustParseAddrPort("198.51.100.10:51820") {
		t.Fatalf("PeerPath did not survive Close/Open: (%+v, %v)", gotChoice, ok)
	}
	ep, err := mux.ParseEndpoint(newAddr.String())
	if err != nil {
		t.Fatalf("ParseEndpoint after reopen: %v", err)
	}
	if _, ok := ep.(*PathEndpoint); !ok {
		t.Fatalf("ParseEndpoint after reopen returned %T, want *PathEndpoint", ep)
	}
}

func TestMuxBindParseEndpointRejectsSyntheticAndBypasses(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	peer := makeSyntheticPeerKey(7)
	ap, err := mux.RegisterPeerPath(peer)
	if err != nil {
		t.Fatal(err)
	}

	beforeParse := inner.parseCount.Load()
	ep, err := mux.ParseEndpoint(ap.String())
	if err != nil {
		t.Fatalf("registered ParseEndpoint(%v): %v", ap, err)
	}
	if _, ok := ep.(*PathEndpoint); !ok {
		t.Fatalf("ParseEndpoint returned %T, want *PathEndpoint", ep)
	}
	if inner.parseCount.Load() != beforeParse {
		t.Fatal("registered synthetic address reached inner.ParseEndpoint")
	}

	// All unregistered addresses or altered zone/form/port forms inside 100::/64
	// must fail and never reach the inner bind (SC-P205-08).
	blocked := []string{
		"[100::99]:1",
		"[100::1]:2",
		"[100::1]:0",
		"[100::1]:51820",
		"[100::1%eth0]:1",
		"[100::1%25eth0]:1",
		"[100::ffff:192.0.2.1]:1",
		"[0100:0000:0000:0000:0000:0000:0000:0099]:1",
		"[0100::0001]:2",
		"[100::]:1",
		"100::1",
	}
	for _, s := range blocked {
		got, err := mux.ParseEndpoint(s)
		if got != nil || !errors.Is(err, ErrUnknownPeerPath) {
			t.Errorf("ParseEndpoint(%q) = (%v, %v), want (nil, ErrUnknownPeerPath)", s, got, err)
		}
	}
	if inner.parseCount.Load() != beforeParse {
		t.Fatalf("blocked synthetic addresses reached inner.ParseEndpoint (%d calls)", inner.parseCount.Load()-beforeParse)
	}

	// Non-synthetic addresses still pass straight through to inner.ParseEndpoint.
	normal, err := mux.ParseEndpoint("192.0.2.5:51820")
	if err != nil {
		t.Fatalf("normal ParseEndpoint: %v", err)
	}
	if _, ok := normal.(*PathEndpoint); ok {
		t.Fatal("normal UDP address returned *PathEndpoint")
	}
	if inner.parseCount.Load() != beforeParse+1 {
		t.Fatalf("normal ParseEndpoint did not delegate to inner bind")
	}
}

func TestMuxBindSendPathChoiceCachingAndNoFallback(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	peer := makeSyntheticPeerKey(11)
	relayID := makeSyntheticRelayID(22)
	ap, err := mux.RegisterPeerPath(peer)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := mux.ParseEndpoint(ap.String())
	if err != nil {
		t.Fatal(err)
	}

	// Default PathNone fails closed with fixed sentinel error.
	pkt := makeWGTestPacket(4, 64)
	if err := mux.Send([][]byte{pkt}, ep); !errors.Is(err, ErrNoPeerPath) {
		t.Fatalf("PathNone Send err = %v, want ErrNoPeerPath", err)
	}
	if len(inner.sent) != 0 {
		t.Fatal("PathNone fell back to inner.Send")
	}

	// Direct choice refuses 100::/64, zone, 4-in-6, unspecified, multicast, broadcast, port 0.
	badChoices := map[string]PathChoice{
		"synthetic":       {Kind: PathDirect, Direct: netip.MustParseAddrPort("[100::2]:1")},
		"synthetic other": {Kind: PathDirect, Direct: netip.MustParseAddrPort("[100::99]:51820")},
		"synthetic zone":  {Kind: PathDirect, Direct: netip.MustParseAddrPort("[100::1%eth0]:51820")},
		"v4 mapped":       {Kind: PathDirect, Direct: netip.MustParseAddrPort("[::ffff:192.0.2.1]:51820")},
		"zone":            {Kind: PathDirect, Direct: netip.MustParseAddrPort("[fe80::1%eth0]:51820")},
		"port zero":       {Kind: PathDirect, Direct: netip.MustParseAddrPort("192.0.2.1:0")},
		"unspecified":     {Kind: PathDirect, Direct: netip.MustParseAddrPort("0.0.0.0:51820")},
		"multicast":       {Kind: PathDirect, Direct: netip.MustParseAddrPort("224.0.0.1:51820")},
		"broadcast":       {Kind: PathDirect, Direct: netip.MustParseAddrPort("255.255.255.255:51820")},
		"relay zero id":   {Kind: PathRelay},
		"relay + direct":  {Kind: PathRelay, RelayID: relayID, Direct: netip.MustParseAddrPort("192.0.2.1:51820")},
		"none + direct":   {Kind: PathNone, Direct: netip.MustParseAddrPort("192.0.2.1:51820")},
		"none + relay":    {Kind: PathNone, RelayID: relayID},
		"unknown kind":    {Kind: PathKind(99)},
	}
	for name, ch := range badChoices {
		if err := mux.SetPeerPath(peer, ch); !errors.Is(err, ErrInvalidPathChoice) {
			t.Errorf("SetPeerPath(%s) err = %v, want ErrInvalidPathChoice", name, err)
		}
	}

	// Valid direct choice parses inner endpoint ONCE per choice, not per packet.
	directAddr := netip.MustParseAddrPort("198.51.100.42:51820")
	beforeParse := inner.parseCount.Load()
	if err := mux.SetPeerPath(peer, PathChoice{Kind: PathDirect, Direct: directAddr}); err != nil {
		t.Fatalf("SetPeerPath(direct): %v", err)
	}
	if got := inner.parseCount.Load() - beforeParse; got != 1 {
		t.Fatalf("SetPeerPath(direct) called inner.ParseEndpoint %d times, want 1", got)
	}
	for range 10 {
		if err := mux.Send([][]byte{pkt}, ep); err != nil {
			t.Fatalf("direct Send: %v", err)
		}
	}
	if got := inner.parseCount.Load() - beforeParse; got != 1 {
		t.Fatalf("Send re-parsed direct endpoint: total parse calls = %d, want 1", got)
	}
	if len(inner.sent) != 10 {
		t.Fatalf("inner.sent len = %d, want 10", len(inner.sent))
	}

	// Direct send error never falls back to relay sender.
	var relayCalls atomic.Int64
	mux.SetRelaySender(func([RelayIDSize]byte, [KeySize]byte, []byte) error {
		relayCalls.Add(1)
		return nil
	})
	wantErr := errors.New("direct send failed")
	inner.sendErr = wantErr
	if err := mux.Send([][]byte{pkt}, ep); !errors.Is(err, wantErr) {
		t.Fatalf("direct error = %v, want %v", err, wantErr)
	}
	if relayCalls.Load() != 0 {
		t.Fatal("direct send failure fell back to RelaySender")
	}
	inner.sendErr = nil

	// Switch to relay with NO sender -> ErrNoRelaySender, never falls back to inner.
	mux.SetRelaySender(nil)
	if err := mux.SetPeerPath(peer, PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatalf("SetPeerPath(relay): %v", err)
	}
	innerBefore := len(inner.sent)
	if err := mux.Send([][]byte{pkt}, ep); !errors.Is(err, ErrNoRelaySender) {
		t.Fatalf("relay Send without sender = %v, want ErrNoRelaySender", err)
	}
	if len(inner.sent) != innerBefore {
		t.Fatal("relay send without sender fell back to inner.Send")
	}

	// Relay sender called once per buffer; relay error never falls back to inner.
	var gotBufs [][]byte
	mux.SetRelaySender(func(rid [RelayIDSize]byte, pk [KeySize]byte, p []byte) error {
		if rid != relayID || pk != peer {
			t.Errorf("RelaySender got (%x, %x), want (%x, %x)", rid, pk, relayID, peer)
		}
		gotBufs = append(gotBufs, bytes.Clone(p))
		return nil
	})
	pkt2 := makeWGTestPacket(4, 96)
	if err := mux.Send([][]byte{pkt, pkt2}, ep); err != nil {
		t.Fatalf("relay Send batch: %v", err)
	}
	if len(gotBufs) != 2 || !bytes.Equal(gotBufs[0], pkt) || !bytes.Equal(gotBufs[1], pkt2) {
		t.Fatalf("RelaySender received unexpected buffers: %d", len(gotBufs))
	}
	if len(inner.sent) != innerBefore {
		t.Fatal("relay send leaked to inner.Send")
	}

	relayErr := errors.New("relay queue full")
	attempts := 0
	mux.SetRelaySender(func([RelayIDSize]byte, [KeySize]byte, []byte) error {
		attempts++
		if attempts == 1 {
			return relayErr
		}
		return nil
	})
	if err := mux.Send([][]byte{pkt, pkt2}, ep); !errors.Is(err, relayErr) {
		t.Fatalf("relay error = %v, want %v", err, relayErr)
	}
	if attempts != 2 {
		t.Fatalf("one refused buffer stopped the batch after %d attempts, want 2", attempts)
	}
	if len(inner.sent) != innerBefore {
		t.Fatal("relay error fell back to inner.Send")
	}

	// Direct *RelayEndpoint send (e.g. cookie reply) uses RelaySender and never falls back.
	rep, err := NewRelayEndpoint(relayID, peer, ap)
	if err != nil {
		t.Fatal(err)
	}
	mux.SetRelaySender(nil)
	if err := mux.Send([][]byte{pkt}, rep); !errors.Is(err, ErrNoRelaySender) {
		t.Fatalf("RelayEndpoint Send without sender = %v, want ErrNoRelaySender", err)
	}
	if len(inner.sent) != innerBefore {
		t.Fatal("RelayEndpoint send fell back to inner.Send")
	}

	// Unregistering a peer causes any stale *PathEndpoint pointer to fail closed.
	mux.UnregisterPeerPath(peer)
	if err := mux.Send([][]byte{pkt}, ep); !errors.Is(err, ErrNoPeerPath) {
		t.Fatalf("stale PathEndpoint Send = %v, want ErrNoPeerPath", err)
	}
}

func TestMuxBindRelayQueueBoundsDropNewestAndReopen(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	relayID := makeSyntheticRelayID(5)
	peer := makeSyntheticPeerKey(6)
	unregistered := makeSyntheticPeerKey(99)

	if _, err := mux.RegisterPeerPath(peer); err != nil {
		t.Fatal(err)
	}

	// Enqueue while closed is dropped and counted.
	mux.EnqueueRelayPacket(relayID, peer, makeWGTestPacket(4, 64))
	if mux.DroppedRelayIn() != 1 {
		t.Fatalf("closed EnqueueRelayPacket dropped = %d, want 1", mux.DroppedRelayIn())
	}

	fns1, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(fns1) != 2 {
		t.Fatalf("Open returned %d ReceiveFuncs, want 2 (inner + relay)", len(fns1))
	}
	relayFn1 := fns1[1]

	// Invalid sizes and unregistered peers are dropped and counted.
	mux.EnqueueRelayPacket(relayID, peer, makeWGTestPacket(4, 31))
	mux.EnqueueRelayPacket(relayID, peer, makeWGTestPacket(4, 1501))
	mux.EnqueueRelayPacket([RelayIDSize]byte{}, peer, makeWGTestPacket(4, 64))
	mux.EnqueueRelayPacket(relayID, unregistered, makeWGTestPacket(4, 64))
	if mux.DroppedRelayIn() != 5 {
		t.Fatalf("invalid/unregistered dropped = %d, want 5", mux.DroppedRelayIn())
	}

	// Fill all 256 slots; mutate caller buffer to prove copy semantics.
	caller := makeWGTestPacket(4, 64)
	for i := range 256 {
		caller[63] = byte(i)
		mux.EnqueueRelayPacket(relayID, peer, caller)
	}
	if mux.DroppedRelayIn() != 5 {
		t.Fatalf("unexpected drop while filling 256 slots: %d", mux.DroppedRelayIn())
	}
	// 257th packet must drop newest without blocking.
	caller[63] = 0xee
	done := make(chan struct{})
	go func() {
		defer close(done)
		mux.EnqueueRelayPacket(relayID, peer, caller)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("EnqueueRelayPacket blocked on full queue")
	}
	if mux.DroppedRelayIn() != 6 {
		t.Fatalf("overflow drop count = %d, want 6", mux.DroppedRelayIn())
	}

	// Batch read drains all 256 in order with *RelayEndpoint and no mutation aliasing.
	clear(caller)
	bufs := make([][]byte, 16)
	sizes := make([]int, 16)
	eps := make([]conn.Endpoint, 16)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	seen := 0
	for seen < 256 {
		n, err := relayFn1(bufs, sizes, eps)
		if err != nil {
			t.Fatalf("relayFn1: %v", err)
		}
		if n == 0 {
			t.Fatal("relayFn1 returned 0 without error")
		}
		for i := range n {
			if sizes[i] != 64 {
				t.Fatalf("sizes[%d] = %d, want 64", i, sizes[i])
			}
			if bufs[i][63] != byte(seen) {
				t.Fatalf("packet %d marker = %d, want %d (drop-newest violated)", seen, bufs[i][63], seen)
			}
			rep, ok := eps[i].(*RelayEndpoint)
			if !ok || rep.RelayID() != relayID || rep.PeerPubKey() != peer {
				t.Fatalf("unexpected endpoint %T %v", eps[i], eps[i])
			}
			seen++
		}
	}

	// Close during a blocked relay receive returns net.ErrClosed.
	recvErr := make(chan error, 1)
	go func() {
		_, err := relayFn1(bufs, sizes, eps)
		recvErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-recvErr:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("blocked relayFn1 returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock relayFn1")
	}

	// Packets queued before Close must NOT be delivered after the next Open.
	fns2, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	stale := makeWGTestPacket(4, 64)
	stale[63] = 0xaa
	mux.EnqueueRelayPacket(relayID, peer, stale)
	if err := mux.Close(); err != nil {
		t.Fatal(err)
	}
	fns3, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })
	relayFn3 := fns3[1]

	// Old ReceiveFunc stays closed after reopen.
	if _, err := fns2[1](bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old relayFn2 after reopen = %v, want net.ErrClosed", err)
	}

	// Fresh packet arrives; stale packet does not.
	fresh := makeWGTestPacket(4, 64)
	fresh[63] = 0xbb
	mux.EnqueueRelayPacket(relayID, peer, fresh)
	n, err := relayFn3(bufs, sizes, eps)
	if err != nil || n != 1 || sizes[0] != 64 || bufs[0][63] != 0xbb {
		t.Fatalf("after reopen got n=%d size=%d marker=%#x err=%v, want 1/64/0xbb/nil", n, sizes[0], bufs[0][63], err)
	}
}

func TestMuxBindConcurrentSendSetPeerPathAndClose(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	peer := makeSyntheticPeerKey(33)
	relayID := makeSyntheticRelayID(44)
	ap, err := mux.RegisterPeerPath(peer)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := mux.ParseEndpoint(ap.String())
	if err != nil {
		t.Fatal(err)
	}
	directAddr := netip.MustParseAddrPort("198.51.100.7:51820")
	pkt := makeWGTestPacket(4, 48)

	// Verify Send does not hold a lock while RelaySender blocks.
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	mux.SetRelaySender(func([RelayIDSize]byte, [KeySize]byte, []byte) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return nil
	})
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := mux.SetPeerPath(peer, PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatal(err)
	}
	sendDone := make(chan error, 1)
	go func() { sendDone <- mux.Send([][]byte{pkt}, ep) }()
	<-entered
	switchDone := make(chan error, 1)
	go func() {
		switchDone <- mux.SetPeerPath(peer, PathChoice{Kind: PathDirect, Direct: directAddr})
	}()
	select {
	case err := <-switchDone:
		if err != nil {
			t.Fatalf("SetPeerPath during blocked relay Send: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("SetPeerPath blocked behind RelaySender")
	}
	if err := mux.Close(); err != nil {
		close(release)
		t.Fatalf("Close during blocked relay Send: %v", err)
	}
	close(release)
	if err := <-sendDone; err != nil {
		t.Fatalf("blocked relay Send returned %v", err)
	}

	// Stress concurrent Send, SetPeerPath, EnqueueRelayPacket, Open, and Close.
	mux.SetRelaySender(func([RelayIDSize]byte, [KeySize]byte, []byte) error { return nil })
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = mux.Send([][]byte{pkt}, ep)
				mux.EnqueueRelayPacket(relayID, peer, pkt)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		choices := []PathChoice{
			{Kind: PathNone},
			{Kind: PathDirect, Direct: directAddr},
			{Kind: PathRelay, RelayID: relayID},
		}
		for i := 0; !stop.Load(); i++ {
			_ = mux.SetPeerPath(peer, choices[i%len(choices)])
			_, _ = mux.PeerPath(peer)
		}
	}()
	for range 100 {
		_, _, _ = mux.Open(0)
		_ = mux.Close()
	}
	stop.Store(true)
	wg.Wait()
}

func newTestWGDeviceWithSyntheticEndpoint(t *testing.T, bind conn.Bind, priv, peerPub wgtypes.Key, peerIP string, synEp netip.AddrPort) (*device.Device, *tuntest.ChannelTUN) {
	t.Helper()
	ch := tuntest.NewChannelTUN()
	dev := device.NewDevice(ch.TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	t.Cleanup(dev.Close)

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", hex.EncodeToString(priv[:]))
	fmt.Fprintf(&b, "listen_port=0\n")
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(peerPub[:]))
	fmt.Fprintf(&b, "allowed_ip=%s/32\n", peerIP)
	fmt.Fprintf(&b, "endpoint=%s\n", synEp.String())
	if err := dev.IpcSet(b.String()); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("dev.Up: %v", err)
	}
	return dev, ch
}

func readIpcPeerEndpoint(t *testing.T, dev *device.Device, peerPub wgtypes.Key) string {
	t.Helper()
	wantKey := hex.EncodeToString(peerPub[:])
	got, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	inPeer := false
	for _, line := range strings.Split(got, "\n") {
		if k, ok := strings.CutPrefix(line, "public_key="); ok {
			inPeer = (k == wantKey)
			continue
		}
		if inPeer {
			if ep, ok := strings.CutPrefix(line, "endpoint="); ok {
				return ep
			}
		}
	}
	t.Fatalf("endpoint not found in IpcGet for peer %s", wantKey)
	return ""
}

func waitForPing(t *testing.T, ch *tuntest.ChannelTUN, want []byte, timeout time.Duration, label string) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case got := <-ch.Inbound:
			if bytes.Equal(got, want) {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %s", label)
		}
	}
}

// TestMuxBindRealDevicePairRelayDirectAndNoRoaming exercises P2-05 section 10.1
// item 6 with two real wireguard-go devices over tuntest.ChannelTUN.
func TestMuxBindRealDevicePairRelayDirectAndNoRoaming(t *testing.T) {
	privA, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pubA := privA.PublicKey()
	pubB := privB.PublicKey()
	relayID := makeSyntheticRelayID(77)

	muxA := NewMuxBind(conn.NewDefaultBind())
	muxB := NewMuxBind(conn.NewDefaultBind())

	synB, err := muxA.RegisterPeerPath([KeySize]byte(pubB))
	if err != nil {
		t.Fatal(err)
	}
	synA, err := muxB.RegisterPeerPath([KeySize]byte(pubA))
	if err != nil {
		t.Fatal(err)
	}

	// Wire fake relay senders that copy packets immediately without retaining buffers.
	var relayAtoB, relayBtoA atomic.Int64
	muxA.SetRelaySender(func(rid [RelayIDSize]byte, pk [KeySize]byte, pkt []byte) error {
		relayAtoB.Add(1)
		muxB.EnqueueRelayPacket(rid, [KeySize]byte(pubA), pkt)
		return nil
	})
	muxB.SetRelaySender(func(rid [RelayIDSize]byte, pk [KeySize]byte, pkt []byte) error {
		relayBtoA.Add(1)
		muxA.EnqueueRelayPacket(rid, [KeySize]byte(pubB), pkt)
		return nil
	})

	if err := muxA.SetPeerPath([KeySize]byte(pubB), PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatal(err)
	}
	if err := muxB.SetPeerPath([KeySize]byte(pubA), PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatal(err)
	}

	devA, chA := newTestWGDeviceWithSyntheticEndpoint(t, muxA, privA, pubB, "100.64.0.2", synB)
	devB, chB := newTestWGDeviceWithSyntheticEndpoint(t, muxB, privB, pubA, "100.64.0.1", synA)

	portA := muxA.Port()
	portB := muxB.Port()
	if portA == 0 || portB == 0 {
		t.Fatalf("unexpected zero port: A=%d B=%d", portA, portB)
	}

	// UAPI get returns the synthetic endpoint in wgctrl's parser format.
	uapiEp := readIpcPeerEndpoint(t, devA, pubB)
	if uapiEp != synB.String() {
		t.Fatalf("IpcGet endpoint = %q, want %q", uapiEp, synB.String())
	}
	host, portStr, err := net.SplitHostPort(uapiEp)
	if err != nil {
		t.Fatalf("wgctrl SplitHostPort(%q): %v", uapiEp, err)
	}
	ip := net.ParseIP(host)
	pNum, err := strconv.Atoi(portStr)
	if ip == nil || err != nil || pNum != 1 {
		t.Fatalf("wgctrl parse failed for %q: ip=%v port=%q err=%v", uapiEp, ip, portStr, err)
	}
	if _, err := net.ResolveUDPAddr("udp", uapiEp); err != nil {
		t.Fatalf("ResolveUDPAddr(%q): %v", uapiEp, err)
	}

	// Phase 1: exchange encrypted packets over the fake relay only.
	pingAB := tuntest.Ping(netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("100.64.0.1"))
	pingBA := tuntest.Ping(netip.MustParseAddr("100.64.0.1"), netip.MustParseAddr("100.64.0.2"))
	chA.Outbound <- pingAB
	waitForPing(t, chB, pingAB, 5*time.Second, "ping A->B over relay")
	chB.Outbound <- pingBA
	waitForPing(t, chA, pingBA, 5*time.Second, "ping B->A over relay")
	if relayAtoB.Load() == 0 || relayBtoA.Load() == 0 {
		t.Fatalf("expected relay traffic in both directions: A->B=%d B->A=%d", relayAtoB.Load(), relayBtoA.Load())
	}

	// Phase 2: while A stays on relay, send packets arriving over direct UDP
	// directly to A's UDP port (simulated via a temporarily direct B).
	// A's chosen path and UAPI synthetic endpoint must NOT change!
	directAddrA := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), portA)
	directAddrB := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), portB)
	if err := muxB.SetPeerPath([KeySize]byte(pubA), PathChoice{Kind: PathDirect, Direct: directAddrA}); err != nil {
		t.Fatal(err)
	}
	// Send from B over direct UDP AND from A over relay at the same time.
	relayABBefore := relayAtoB.Load()
	chB.Outbound <- pingBA
	waitForPing(t, chA, pingBA, 5*time.Second, "ping B->A over direct while A on relay")
	chA.Outbound <- pingAB
	waitForPing(t, chB, pingAB, 5*time.Second, "ping A->B staying on relay")
	if relayAtoB.Load() <= relayABBefore {
		t.Fatalf("A stopped using relay after receiving direct UDP packet")
	}
	if chAState, ok := muxA.PeerPath([KeySize]byte(pubB)); !ok || chAState.Kind != PathRelay {
		t.Fatalf("muxA path choice changed on direct arrival: (%+v, %v)", chAState, ok)
	}
	if got := readIpcPeerEndpoint(t, devA, pubB); got != synB.String() {
		t.Fatalf("devA UAPI endpoint roamed to %q, want %q", got, synB.String())
	}

	// Phase 3: switch A to direct while B sends back over relay.
	// Traffic moves without removing/re-adding peers, and A stays on direct!
	if err := muxA.SetPeerPath([KeySize]byte(pubB), PathChoice{Kind: PathDirect, Direct: directAddrB}); err != nil {
		t.Fatal(err)
	}
	if err := muxB.SetPeerPath([KeySize]byte(pubA), PathChoice{Kind: PathRelay, RelayID: relayID}); err != nil {
		t.Fatal(err)
	}
	relayABAfterSwitch := relayAtoB.Load()
	relayBABefore := relayBtoA.Load()
	chB.Outbound <- pingBA
	waitForPing(t, chA, pingBA, 5*time.Second, "ping B->A over relay while A on direct")
	chA.Outbound <- pingAB
	waitForPing(t, chB, pingAB, 5*time.Second, "ping A->B over direct")
	if relayAtoB.Load() != relayABAfterSwitch {
		t.Fatalf("muxA used relay after switching to direct: before=%d after=%d", relayABAfterSwitch, relayAtoB.Load())
	}
	if relayBtoA.Load() <= relayBABefore {
		t.Fatalf("muxB stopped using relay after receiving direct packet")
	}
	if got := readIpcPeerEndpoint(t, devA, pubB); got != synB.String() {
		t.Fatalf("devA UAPI endpoint roamed after direct switch: %q", got)
	}
	if got := readIpcPeerEndpoint(t, devB, pubA); got != synA.String() {
		t.Fatalf("devB UAPI endpoint roamed after relay arrival: %q", got)
	}

	// Phase 4: PathNone fails closed (no packets sent over either path).
	if err := muxA.SetPeerPath([KeySize]byte(pubB), PathChoice{Kind: PathNone}); err != nil {
		t.Fatal(err)
	}
	epB, err := muxA.ParseEndpoint(synB.String())
	if err != nil {
		t.Fatal(err)
	}
	relayBeforeNone := relayAtoB.Load()
	if err := muxA.Send([][]byte{makeWGTestPacket(4, 64)}, epB); !errors.Is(err, ErrNoPeerPath) {
		t.Fatalf("PathNone Send err = %v, want ErrNoPeerPath", err)
	}
	if relayAtoB.Load() != relayBeforeNone {
		t.Fatal("PathNone leaked packet to relay")
	}
}

func makeTestDiscoPacket(marker byte) [disco.WireBytes]byte {
	var pkt [disco.WireBytes]byte
	copy(pkt[:disco.MagicBytes], disco.Magic[:])
	pkt[4] = disco.Version
	pkt[5] = disco.Flags
	pkt[6] = marker
	if marker == 0 {
		pkt[6] = 0x09
	}
	pkt[disco.HeaderBytes] = marker
	pkt[disco.WireBytes-1] = marker ^ 0x5a
	return pkt
}

func TestMuxBind_DiscoDemuxAndFullQueueNoBlock(t *testing.T) {
	inner := newFakeBind(51820, 16)
	mux := NewMuxBind(inner)
	if cap(mux.DiscoPackets()) != 16 {
		t.Fatalf("cap(DiscoPackets()) = %d, want 16", cap(mux.DiscoPackets()))
	}
	fns, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	wg1 := makeWGTestPacket(1, 148)
	wg2 := makeWGTestPacket(4, 64)
	validDisco := makeTestDiscoPacket(1)
	validMapped := makeTestDiscoPacket(2)
	validBadEp := makeTestDiscoPacket(3)

	// Malformed ZHD1 variants must be dropped from WireGuard and NOT queued.
	shortDisco := bytes.Clone(validDisco[:disco.WireBytes-1])
	longDisco := append(bytes.Clone(validDisco[:]), 0x00)
	badVer := validDisco
	badVer[4] = 0x02
	badFlags := validDisco
	badFlags[5] = 0x01
	tinyMagic := []byte{'Z', 'H', 'D', '1'}

	batch := fakeBatch{
		packets: [][]byte{
			wg1,
			validDisco[:],
			shortDisco,
			longDisco,
			badVer[:],
			badFlags[:],
			tinyMagic,
			validBadEp[:],
			validMapped[:],
			wg2,
		},
		eps: []conn.Endpoint{
			fakeEndpoint{raw: "192.0.2.1:51820"},
			fakeEndpoint{raw: "192.0.2.2:41000"},
			fakeEndpoint{raw: "192.0.2.3:41000"},
			fakeEndpoint{raw: "192.0.2.4:41000"},
			fakeEndpoint{raw: "192.0.2.5:41000"},
			fakeEndpoint{raw: "192.0.2.6:41000"},
			fakeEndpoint{raw: "192.0.2.7:41000"},
			fakeEndpoint{raw: "not-an-addrport"},
			fakeEndpoint{raw: "[::ffff:192.0.2.8]:41001"},
			fakeEndpoint{raw: "192.0.2.9:51820"},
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
	if err != nil || n != len(batch.packets) {
		t.Fatalf("recv: n=%d err=%v, want %d/nil", n, err, len(batch.packets))
	}
	wantSizes := []int{len(wg1), 0, 0, 0, 0, 0, 0, 0, 0, len(wg2)}
	for i, want := range wantSizes {
		if sizes[i] != want {
			t.Errorf("sizes[%d] = %d, want %d", i, sizes[i], want)
		}
	}

	// Mutate caller buffers to confirm queued disco packets are independent copies.
	clear(bufs[1])
	clear(bufs[8])

	p1 := <-mux.DiscoPackets()
	if p1.From != netip.MustParseAddrPort("192.0.2.2:41000") || p1.Data != validDisco {
		t.Fatalf("first disco packet mismatch: from=%v", p1.From)
	}
	p2 := <-mux.DiscoPackets()
	if p2.From != netip.MustParseAddrPort("192.0.2.8:41001") || p2.Data != validMapped {
		t.Fatalf("second disco packet mismatch: from=%v (want unmapped 192.0.2.8:41001)", p2.From)
	}
	if len(mux.DiscoPackets()) != 0 {
		t.Fatalf("unexpected queued disco packets: %d", len(mux.DiscoPackets()))
	}
	if got := mux.DroppedDisco(); got != 1 {
		t.Fatalf("DroppedDisco() = %d, want 1 (bad endpoint)", got)
	}

	// Fill all 16 slots and verify the 17th drops newest without blocking WG.
	for i := range 16 {
		pkt := makeTestDiscoPacket(byte(i + 10))
		inner.batches <- fakeBatch{
			packets: [][]byte{pkt[:]},
			eps:     []conn.Endpoint{fakeEndpoint{raw: "192.0.2.10:41000"}},
		}
		n, err := fns[0](bufs, sizes, eps)
		if err != nil || n != 1 || sizes[0] != 0 {
			t.Fatalf("fill %d: n=%d size=%d err=%v", i, n, sizes[0], err)
		}
	}
	if len(mux.DiscoPackets()) != 16 || mux.DroppedDisco() != 1 {
		t.Fatalf("after fill: len=%d dropped=%d, want 16/1", len(mux.DiscoPackets()), mux.DroppedDisco())
	}

	extra := makeTestDiscoPacket(0xee)
	wgPkt := makeWGTestPacket(4, 64)
	inner.batches <- fakeBatch{
		packets: [][]byte{extra[:], wgPkt},
		eps: []conn.Endpoint{
			fakeEndpoint{raw: "192.0.2.10:41000"},
			fakeEndpoint{raw: "192.0.2.11:51820"},
		},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		n, err = fns[0](bufs, sizes, eps)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("receive blocked on full disco queue")
	}
	if err != nil || n != 2 || sizes[0] != 0 || sizes[1] != len(wgPkt) {
		t.Fatalf("overflow recv: n=%d sizes=%v err=%v", n, sizes[:2], err)
	}
	if got := mux.DroppedDisco(); got != 2 {
		t.Fatalf("DroppedDisco() = %d, want 2", got)
	}
	for i := range 16 {
		got := <-mux.DiscoPackets()
		want := makeTestDiscoPacket(byte(i + 10))
		if got.Data != want {
			t.Fatalf("queue slot %d mismatch (drop-newest violated)", i)
		}
	}

	// Zero heap allocations on WireGuard-only batches.
	wgOnly := [][]byte{wg1, wg2}
	wgSizes := []int{len(wg1), len(wg2)}
	wgEps := []conn.Endpoint{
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

func TestMuxBind_SendDiscoRefusalsAndPassThrough(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	pkt := makeTestDiscoPacket(7)
	validDst := netip.MustParseAddrPort("192.0.2.1:41000")

	if err := mux.SendDisco(validDst, pkt); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed SendDisco err = %v, want net.ErrClosed", err)
	}
	if _, _, err := mux.Open(0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	var badMagic [disco.WireBytes]byte
	copy(badMagic[:], makeWGTestPacket(1, disco.WireBytes))
	badVer := pkt
	badVer[4] = 0x02
	badFlags := pkt
	badFlags[5] = 0x01
	for name, bad := range map[string][disco.WireBytes]byte{
		"magic": badMagic,
		"ver":   badVer,
		"flags": badFlags,
	} {
		if err := mux.SendDisco(validDst, bad); !errors.Is(err, ErrInvalidDiscoPacket) {
			t.Errorf("bad packet %s: err = %v, want ErrInvalidDiscoPacket", name, err)
		}
	}

	badDsts := map[string]netip.AddrPort{
		"invalid":   {},
		"port zero": netip.MustParseAddrPort("192.0.2.1:0"),
		"v4 mapped": netip.MustParseAddrPort("[::ffff:192.0.2.1]:41000"),
		"zone":      netip.MustParseAddrPort("[fe80::1%eth0]:41000"),
		"unspec v4": netip.MustParseAddrPort("0.0.0.0:41000"),
		"unspec v6": netip.MustParseAddrPort("[::]:41000"),
		"mcast v4":  netip.MustParseAddrPort("224.0.0.1:41000"),
		"mcast v6":  netip.MustParseAddrPort("[ff02::1]:41000"),
		"broadcast": netip.MustParseAddrPort("255.255.255.255:41000"),
	}
	for name, dst := range badDsts {
		if err := mux.SendDisco(dst, pkt); !errors.Is(err, ErrInvalidDiscoPacket) {
			t.Errorf("bad dst %s: err = %v, want ErrInvalidDiscoPacket", name, err)
		}
	}
	if len(inner.sent) != 0 {
		t.Fatalf("refused SendDisco leaked %d packets", len(inner.sent))
	}

	wantErr := errors.New("temporary send failure")
	inner.sendErr = wantErr
	if err := mux.SendDisco(validDst, pkt); !errors.Is(err, wantErr) {
		t.Fatalf("inner error = %v, want %v", err, wantErr)
	}
	inner.sendErr = nil
	if err := mux.SendDisco(validDst, pkt); err != nil {
		t.Fatalf("valid SendDisco failed: %v", err)
	}
	if len(inner.sent) != 1 || !bytes.Equal(inner.sent[0], pkt[:]) {
		t.Fatalf("SendDisco did not forward exact 126-byte packet")
	}
}

func TestMuxBind_RelayPacketsNeverTreatedAsDisco(t *testing.T) {
	inner := newFakeBind(51820, 8)
	mux := NewMuxBind(inner)
	peer := makeSyntheticPeerKey(42)
	relayID := makeSyntheticRelayID(43)
	if _, err := mux.RegisterPeerPath(peer); err != nil {
		t.Fatal(err)
	}
	fns, _, err := mux.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })

	pkt := makeTestDiscoPacket(9)
	mux.EnqueueRelayPacket(relayID, peer, pkt[:])

	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	eps := []conn.Endpoint{nil}
	n, err := fns[1](bufs, sizes, eps)
	if err != nil || n != 1 || sizes[0] != disco.WireBytes {
		t.Fatalf("relay recv: n=%d size=%d err=%v, want 1/%d/nil", n, sizes[0], err, disco.WireBytes)
	}
	if !bytes.Equal(bufs[0][:sizes[0]], pkt[:]) {
		t.Fatal("relay packet mutated")
	}
	if len(mux.DiscoPackets()) != 0 {
		t.Fatalf("relay packet entered disco queue: %d", len(mux.DiscoPackets()))
	}
}
