package portmap

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// udpRouter answers each datagram with the datagrams that answer returns.
type udpRouter struct {
	port uint16
	conn *net.UDPConn
	mu   sync.Mutex
	got  []string
}

func newUDPRouter(t *testing.T, answer func(n int, req []byte) [][]byte) *udpRouter {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	r := &udpRouter{conn: conn, port: conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for n := 0; ; n++ {
			size, from, err := conn.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue // Windows reports an ICMP error of an earlier answer
			}
			r.mu.Lock()
			r.got = append(r.got, hex.EncodeToString(buf[:size]))
			r.mu.Unlock()
			for _, a := range answer(n, slices.Clone(buf[:size])) {
				_, _ = conn.WriteToUDPAddrPort(a, from)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return r
}

func (r *udpRouter) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

func testRequest() Request {
	return Request{Gateway: loopback, Source: loopback, Port: 51820, Nonce: [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}}
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUDP_SilenceIsBounded(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(uint16) Client{"pcp": NewPCP, "natpmp": NewNATPMP} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newUDPRouter(t, func(int, []byte) [][]byte { return nil })
			t0 := time.Now()
			if _, err := mk(r.port).Map(t.Context(), testRequest()); !errors.Is(err, ErrNotOffered) {
				t.Fatalf("err = %v", err)
			}
			if d := time.Since(t0); d < 1700*time.Millisecond || d > 4*time.Second {
				t.Fatalf("took %v", d)
			}
			if n := len(r.requests()); n != 3 {
				t.Fatalf("%d datagrams, want 3", n)
			}
		})
	}
}

func TestUDP_ClosedPortEndsEarly(t *testing.T) {
	t.Parallel()
	r := newUDPRouter(t, nil)
	_ = r.conn.Close()
	t0 := time.Now()
	if _, err := NewPCP(r.port).Map(t.Context(), testRequest()); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("err = %v", err)
	}
	// Go does not report ICMP errors of UDP sockets on Windows.
	if d := time.Since(t0); d > time.Second && runtime.GOOS != "windows" {
		t.Fatalf("took %v although the port is closed", d)
	}
}

func TestUDP_Cancellation(t *testing.T) {
	t.Parallel()
	for name, mk := range map[string]func(uint16) Client{"pcp": NewPCP, "natpmp": NewNATPMP} {
		ctx, cancel := context.WithCancel(t.Context())
		r := newUDPRouter(t, func(int, []byte) [][]byte { cancel(); return nil })
		if _, err := mk(r.port).Map(ctx, testRequest()); !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: err = %v", name, err)
		}
		cancel()
	}
}

// AB-07: another device cannot answer for the router.
func TestUDP_OtherSenderIsIgnored(t *testing.T) {
	t.Parallel()
	var stranger *net.UDPConn
	stranger, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stranger.Close() }()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	go func() {
		buf := make([]byte, 100)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = stranger.WriteToUDPAddrPort(pcpGrant(buf[:n], 0, 3600, "8.8.4.4", 47000), from)
		}
	}()
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if _, err := NewPCP(port).Map(t.Context(), testRequest()); !errors.Is(err, ErrNotOffered) {
		t.Fatalf("err = %v", err)
	}
}

func TestUDP_InvalidRequestSendsNothing(t *testing.T) {
	r := newUDPRouter(t, func(int, []byte) [][]byte { return nil })
	for _, change := range []func(*Request){
		func(q *Request) { q.Port = 0 },
		func(q *Request) { q.Gateway = netip.Addr{} },
		func(q *Request) { q.Source = netip.MustParseAddr("::1") },
	} {
		q := testRequest()
		change(&q)
		for _, c := range []Client{NewPCP(r.port), NewNATPMP(r.port)} {
			_, err := c.Map(t.Context(), q)
			if !errors.Is(err, ErrNotOffered) || !errors.Is(c.Unmap(t.Context(), q), ErrNotOffered) {
				t.Fatalf("err = %v", err)
			}
		}
	}
	if len(r.requests()) != 0 {
		t.Fatal("a datagram was sent")
	}
}
