//go:build linux

package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	"golang.org/x/sys/unix"
)

func trafficPeer(key byte, rx, tx uint64) []byte {
	k := make([]byte, KeySize)
	k[0] = key
	rxBuf := make([]byte, 8)
	txBuf := make([]byte, 8)
	binary.NativeEndian.PutUint64(rxBuf, rx)
	binary.NativeEndian.PutUint64(txBuf, tx)
	out := appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, k)
	out = appendAttr(out, unix.WGPEER_A_RX_BYTES, rxBuf)
	return appendAttr(out, unix.WGPEER_A_TX_BYTES, txBuf)
}

func trafficMsg(peer []byte) parsedNLMsg {
	return parsedNLMsg{data: append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, appendNestedAttr(nil, 1, peer))...)}
}

func TestAB21_KernelTrafficProjection(t *testing.T) {
	peer := trafficPeer(7, 123, 456)
	peer = appendAttr(peer, unix.WGPEER_A_PRESHARED_KEY, []byte("synthetic-secret"))
	got, err := parseTrafficNetlink([]parsedNLMsg{trafficMsg(peer)})
	var key [KeySize]byte
	key[0] = 7
	if err != nil || len(got) != 1 || got[key] != (PeerTraffic{Received: 123, Sent: 456}) {
		t.Fatalf("projection: got=%v err=%v", got, err)
	}
}

func TestAB21_KernelTrafficRejectsMalformed(t *testing.T) {
	negRx := trafficPeer(7, uint64(math.MaxInt64)+1, 0)
	negTx := trafficPeer(7, 0, uint64(math.MaxInt64)+1)
	shortCounter := appendAttr(appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, append([]byte{7}, make([]byte, KeySize-1)...)), unix.WGPEER_A_RX_BYTES, make([]byte, 4))
	zeroKey := make([]byte, KeySize)
	rxBuf := make([]byte, 8)
	dupRx := appendAttr(trafficPeer(7, 1, 2), unix.WGPEER_A_RX_BYTES, rxBuf)
	for name, peer := range map[string][]byte{
		"short-key":     appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, []byte{1}),
		"zero-key":      appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, zeroKey),
		"negative-rx":   negRx,
		"negative-tx":   negTx,
		"short-counter": shortCounter,
		"dup-rx":        dupRx,
		"no-key":        appendAttr(nil, unix.WGPEER_A_RX_BYTES, rxBuf),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := parseTrafficNetlink([]parsedNLMsg{trafficMsg(peer)}); err == nil || got != nil {
				t.Fatalf("malformed traffic accepted: got=%v err=%v", got, err)
			}
		})
	}
}

func TestAB04_KernelTrafficPeerBoundary(t *testing.T) {
	limit := controlproto.MaxPeersPerView
	for _, count := range []int{limit, limit + 1} {
		var peers []byte
		for n := 1; n <= count; n++ {
			peers = appendNestedAttr(peers, uint16(n), trafficPeer(byte(n), uint64(n), uint64(n*2)))
		}
		body := append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, peers)...)
		got, err := parseTrafficNetlink([]parsedNLMsg{{data: body}})
		if count == limit {
			if err != nil || len(got) != limit {
				t.Fatalf("exact peer limit: count=%d err=%v", len(got), err)
			}
		} else if !errors.Is(err, errTooManyTrafficPeers) || got != nil {
			t.Fatalf("peer over limit: got=%v err=%v", got, err)
		}
	}
}

func TestKernelTrafficMultipart(t *testing.T) {
	key := make([]byte, KeySize)
	key[0] = 7
	var pub [KeySize]byte
	pub[0] = 7

	first := trafficMsg(trafficPeer(7, 123, 456))
	continuation := trafficMsg(appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, key))
	got, err := parseTrafficNetlink([]parsedNLMsg{first, continuation})
	if err != nil || got[pub] != (PeerTraffic{Received: 123, Sent: 456}) {
		t.Fatalf("lost multipart counters: got=%v err=%v", got, err)
	}

	// Zero counters explicitly sent in the first message must not be overwritten.
	zeroFirst := trafficMsg(trafficPeer(7, 0, 0))
	if got, err := parseTrafficNetlink([]parsedNLMsg{zeroFirst, trafficMsg(trafficPeer(7, 1, 0))}); err == nil || got != nil {
		t.Fatalf("conflicting multipart zero counter accepted: got=%v err=%v", got, err)
	}

	// A continuation may fill in counters absent from the first message.
	if got, err := parseTrafficNetlink([]parsedNLMsg{continuation, first}); err != nil || got[pub] != (PeerTraffic{Received: 123, Sent: 456}) {
		t.Fatalf("continuation did not populate counters: got=%v err=%v", got, err)
	}
}

func TestAB05_TrafficNetlinkDumpByteBoundary(t *testing.T) {
	data := append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendAttr(nil, 0, make([]byte, 65528))...)
	messages := []parsedNLMsg{{data: data}, {data: data}, {data: data}, {data: data}}
	if got, err := parseTrafficNetlink(messages); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("exact byte ceiling rejected: err=%v", err)
	}
	messages[3].data = append(append([]byte(nil), data...), 0)
	if got, err := parseTrafficNetlink(messages); err == nil || got != nil {
		t.Fatalf("one byte over did not fail closed: err=%v", err)
	}
}

func TestTrafficNoDevice(t *testing.T) {
	var nilMgr *Manager
	if got, err := nilMgr.Traffic(context.Background()); got != nil || !errors.Is(err, ErrOwnershipCollision) {
		t.Fatalf("nil manager: got=%v err=%v", got, err)
	}
	unowned := &Manager{backend: BackendUserspace}
	if got, err := unowned.Traffic(context.Background()); got != nil || !errors.Is(err, ErrOwnershipCollision) {
		t.Fatalf("unowned manager: got=%v err=%v", got, err)
	}
	noListener := &Manager{backend: BackendUserspace, owned: true}
	if got, err := noListener.Traffic(context.Background()); got != nil || !errors.Is(err, errTrafficRead) {
		t.Fatalf("missing listener: got=%v err=%v", got, err)
	}
	badBackend := &Manager{backend: Backend(99), owned: true}
	if got, err := badBackend.Traffic(context.Background()); got != nil || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid backend: got=%v err=%v", got, err)
	}
}

func TestTrafficReadCancellation(t *testing.T) {
	for _, backend := range []Backend{BackendKernel, BackendUserspace} {
		m := &Manager{backend: backend, owned: true, ifname: "zhlab-wg"}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got, err := m.Traffic(ctx); !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("cancellation: got=%v err=%v", got, err)
		}
		if err := m.mu.lock(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
		_, err := m.Traffic(ctx)
		cancel()
		m.mu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("queued read: %v", err)
		}
	}
}

func TestTrafficLiveUserspaceDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("requires /dev/net/tun")
	}
	m, err := NewManager(ManagerConfig{InterfaceName: "zhlab-trf", Backend: BackendUserspace})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.EnsureDevice(ctx, false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Teardown(context.Background()) }()
	got, err := m.Traffic(ctx)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty device traffic: got=%v err=%v", got, err)
	}
}

func FuzzTrafficNetlink(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0})
	f.Fuzz(func(_ *testing.T, raw []byte) { _, _ = parseTrafficNetlink([]parsedNLMsg{{data: raw}}) })
}
