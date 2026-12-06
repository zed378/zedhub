//go:build linux

package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func handshakePeer(key byte, sec, nsec uint64) []byte {
	k := make([]byte, KeySize)
	k[0] = key
	stamp := make([]byte, 16)
	binary.NativeEndian.PutUint64(stamp, sec)
	binary.NativeEndian.PutUint64(stamp[8:], nsec)
	return appendAttr(appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, k), unix.WGPEER_A_LAST_HANDSHAKE_TIME, stamp)
}

func TestAB21_KernelHandshakeProjection(t *testing.T) {
	peer := handshakePeer(7, 123, 456)
	peer = appendAttr(peer, unix.WGPEER_A_PRESHARED_KEY, []byte("synthetic-secret"))
	body := append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, appendNestedAttr(nil, 1, peer))...)
	got, err := parseHandshakeNetlink([]parsedNLMsg{{data: body}})
	var key [KeySize]byte
	key[0] = 7
	if err != nil || len(got) != 1 || !got[key].Equal(time.Unix(123, 456)) {
		t.Fatalf("projection: %v", err)
	}
}

func TestAB21_KernelHandshakeRejectsMalformed(t *testing.T) {
	for _, peer := range [][]byte{
		appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, []byte{1}),
		handshakePeer(7, 1, 1000000000),
		handshakePeer(7, ^uint64(0), 0),
		appendAttr(nil, unix.WGPEER_A_LAST_HANDSHAKE_TIME, make([]byte, 16)),
	} {
		body := append([]byte{0, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, appendNestedAttr(nil, 1, peer))...)
		if got, err := parseHandshakeNetlink([]parsedNLMsg{{data: body}}); err == nil || got != nil {
			t.Fatal("malformed handshake accepted")
		}
	}
}

func TestHandshakeReadCancellation(t *testing.T) {
	for _, backend := range []Backend{BackendKernel, BackendUserspace} {
		m := &Manager{backend: backend, owned: true, ifname: "zhlab-wg"}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got, err := m.PeerHandshakes(ctx); !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("cancellation: %v", err)
		}
		if err := m.mu.lock(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel = context.WithTimeout(context.Background(), time.Millisecond)
		_, err := m.PeerHandshakes(ctx)
		cancel()
		m.mu.Unlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("queued read: %v", err)
		}
	}
}

func FuzzHandshakeNetlink(f *testing.F) {
	f.Add([]byte{0, 1, 0, 0})
	f.Fuzz(func(_ *testing.T, raw []byte) { _, _ = parseHandshakeNetlink([]parsedNLMsg{{data: raw}}) })
}

func TestAB21_HandshakeSocketRead(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		request := make([]byte, 7)
		if _, err := io.ReadFull(server, request); err != nil {
			return
		}
		if string(request) != "get=1\n\n" {
			return
		}
		_, _ = io.WriteString(server, "private_key=synthetic-secret\npublic_key="+strings.Repeat("01", KeySize)+"\nlast_handshake_time_sec=2\nlast_handshake_time_nsec=3\nerrno=0\n\n")
	}()
	got, err := readHandshakeSocket(context.Background(), client)
	_ = client.Close()
	<-done
	if err != nil || len(got) != 1 {
		t.Fatalf("socket read: %v", err)
	}
}

func TestHandshakeSocketCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	got, err := readHandshakeSocket(ctx, client)
	_ = client.Close()
	if got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked I/O: %v", err)
	}
}

func TestAB21_HandshakeSocketSizeLimit(t *testing.T) {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		request := make([]byte, 7)
		if _, err := io.ReadFull(server, request); err != nil {
			return
		}
		_, _ = io.WriteString(server, strings.Repeat("x", handshakeMaxBytes+1))
	}()
	got, err := readHandshakeSocket(context.Background(), client)
	_ = client.Close()
	<-done
	if got != nil || err == nil {
		t.Fatal("oversized socket response accepted")
	}
}

func TestKernelHandshakeMultipart(t *testing.T) {
	message := func(peer []byte) parsedNLMsg {
		return parsedNLMsg{data: append([]byte{0, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, appendNestedAttr(nil, 1, peer))...)}
	}
	first := message(handshakePeer(7, 123, 456))
	key := make([]byte, KeySize)
	key[0] = 7
	continuation := message(appendAttr(nil, unix.WGPEER_A_PUBLIC_KEY, key))
	got, err := parseHandshakeNetlink([]parsedNLMsg{first, continuation})
	var pub [KeySize]byte
	pub[0] = 7
	if err != nil || !got[pub].Equal(time.Unix(123, 456)) {
		t.Fatalf("lost multipart handshake: %v", err)
	}
	if got, err := parseHandshakeNetlink([]parsedNLMsg{first, message(handshakePeer(7, 124, 0))}); err == nil || got != nil {
		t.Fatal("conflicting multipart handshake accepted")
	}
	if got, err := parseHandshakeNetlink([]parsedNLMsg{{data: make([]byte, (256<<10)+1)}}); err == nil || got != nil {
		t.Fatal("oversized netlink projection accepted")
	}
}

func TestAB05_HandshakeNetlinkDumpByteBoundary(t *testing.T) {
	// ADR-120, PG-35: unknown attributes consume the dump budget too.
	data := append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendAttr(nil, 0, make([]byte, 65528))...)
	messages := []parsedNLMsg{{data: data}, {data: data}, {data: data}, {data: data}}
	if got, err := parseHandshakeNetlink(messages); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("exact byte ceiling rejected: %v", err)
	}
	messages[3].data = append(append([]byte(nil), data...), 0)
	if got, err := parseHandshakeNetlink(messages); err == nil || got != nil {
		t.Fatalf("one byte over did not fail closed: %v", err)
	}
}

func TestHandshakeFamily(t *testing.T) {
	body := append([]byte{unix.CTRL_CMD_NEWFAMILY, 2, 0, 0}, appendAttr(nil, unix.CTRL_ATTR_FAMILY_ID, []byte{42, 0})...)
	// The family ID is native-endian, including on non-little-endian Linux.
	binary.NativeEndian.PutUint16(body[8:], 42)
	got, err := parseHandshakeFamily(body)
	if err != nil || got != 42 {
		t.Fatalf("family resolution: %v", err)
	}
}

func FuzzHandshakeFamily(f *testing.F) {
	f.Add([]byte{1, 2, 0, 0})
	f.Fuzz(func(_ *testing.T, raw []byte) { _, _ = parseHandshakeFamily(raw) })
}
