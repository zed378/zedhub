package stunserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/stun"
)

func TestRelaySTUNListenerLifecycleAndShutdown(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		testLoopbackLifecycle(t, "udp4", netip.MustParseAddrPort("127.0.0.1:0"), 32, 40)
	})
	t.Run("ipv6", func(t *testing.T) {
		probe, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[::1]:0")))
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probe.Close()
		testLoopbackLifecycle(t, "udp6", netip.MustParseAddrPort("[::1]:0"), 44, 52)
	})
}

func testLoopbackLifecycle(t *testing.T, network string, listenAddr netip.AddrPort, wantBare, wantFP int) {
	t.Helper()
	baseGoroutines := runtime.NumGoroutine()

	srv, err := open(Config{Addrs: []netip.AddrPort{listenAddr}}, true)
	if err != nil {
		t.Fatalf("open(%s) error = %v", listenAddr, err)
	}
	addrs := srv.ListenAddrs()
	if len(addrs) != 1 || addrs[0].Port() == 0 {
		t.Fatalf("unexpected listen addrs: %v", addrs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()

	client, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(addrs[0]))
	if err != nil {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("Run: %v", err)
		}
		t.Fatalf("DialUDP error = %v", err)
	}
	defer func() { _ = client.Close() }()

	localAP := client.LocalAddr().(*net.UDPAddr).AddrPort()
	localAP = netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port())

	for _, tc := range []struct {
		name string
		fp   bool
		want int
	}{
		{"bare", false, wantBare},
		{"fingerprint", true, wantFP},
	} {
		txID, err := stun.NewTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		req := stun.AppendRequest(nil, txID, tc.fp)
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
		var buf [stun.MaxMessageBytes]byte
		if err := client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		n, err := client.Read(buf[:])
		if err != nil {
			t.Fatalf("%s read error = %v", tc.name, err)
		}
		if n != tc.want {
			t.Fatalf("%s response size = %d, want %d", tc.name, n, tc.want)
		}
		resp, err := stun.ParseResponse(buf[:n])
		if err != nil {
			t.Fatalf("%s ParseResponse error = %v", tc.name, err)
		}
		if resp.ID != txID || resp.Mapped != localAP {
			t.Fatalf("%s response = %+v, want id=%x mapped=%v", tc.name, resp, txID, localAP)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() returned unexpected error on clean cancel: %v", err)
		}
	case <-time.After(ShutdownTimeout):
		t.Fatal("Run() did not stop within ShutdownTimeout")
	}

	// Workers have exited, so outcome counters reflect every completed write.
	if stats := srv.Stats(); stats.Served != 2 {
		t.Fatalf("Stats().Served = %d, want 2", stats.Served)
	}

	// Allow runtime scheduler a short window to reap exited worker frames.
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines {
		t.Fatalf("goroutines leaked: before=%d after=%d", baseGoroutines, got)
	}
}

func TestOpenValidationAndWorkerDistribution(t *testing.T) {
	if srv, err := Open(Config{Addrs: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}}); err == nil || srv != nil {
		t.Fatal("Open accepted port 0")
	}
	if srv, err := Open(Config{Addrs: []netip.AddrPort{netip.MustParseAddrPort("[::ffff:127.0.0.1]:3478")}}); err == nil || srv != nil {
		t.Fatal("Open accepted IPv4-mapped IPv6")
	}
	if srv, err := Open(Config{Addrs: []netip.AddrPort{netip.MustParseAddrPort("[fe80::1%eth0]:3478")}}); err == nil || srv != nil {
		t.Fatal("Open accepted zoned IPv6")
	}
	if srv, err := Open(Config{
		Addrs: []netip.AddrPort{
			netip.MustParseAddrPort("127.0.0.1:3478"),
			netip.MustParseAddrPort("192.0.2.1:3478"),
		},
	}); err == nil || srv != nil {
		t.Fatal("Open accepted duplicate IPv4 family")
	}
	if srv, err := Open(Config{
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:3478")},
		Workers: DefaultWorkers + 1,
	}); err == nil || srv != nil {
		t.Fatal("Open accepted more than DefaultWorkers")
	}

	if got := splitWorkers(1, DefaultWorkers); len(got) != 1 || got[0] != 4 {
		t.Fatalf("splitWorkers(1, 4) = %v, want [4]", got)
	}
	if got := splitWorkers(2, DefaultWorkers); len(got) != 2 || got[0] != 2 || got[1] != 2 {
		t.Fatalf("splitWorkers(2, 4) = %v, want [2 2]", got)
	}
}

type tempNetError struct{}

func (tempNetError) Error() string   { return "synthetic temporary read error" }
func (tempNetError) Timeout() bool   { return true }
func (tempNetError) Temporary() bool { return true }

type fakePacket struct {
	data []byte
	src  netip.AddrPort
	err  error
}

type fakeSocket struct {
	local  netip.AddrPort
	closed atomic.Bool
	ch     chan fakePacket
	reads  atomic.Int64

	mu     sync.Mutex
	writes [][]byte
}

func newFakeSocket(local string) *fakeSocket {
	return &fakeSocket{
		local: netip.MustParseAddrPort(local),
		ch:    make(chan fakePacket, 16),
	}
}

func (f *fakeSocket) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	f.reads.Add(1)
	pkt, ok := <-f.ch
	if !ok {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	if pkt.err != nil {
		return 0, pkt.src, pkt.err
	}
	n := copy(b, pkt.data)
	return n, pkt.src, nil
}

func (f *fakeSocket) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	f.mu.Lock()
	f.writes = append(f.writes, append([]byte(nil), b...))
	f.mu.Unlock()
	return len(b), nil
}

func (f *fakeSocket) SetWriteDeadline(time.Time) error { return nil }

func (f *fakeSocket) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.ch)
	}
	return nil
}

func (f *fakeSocket) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(f.local)
}

func (f *fakeSocket) writeCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

func TestTemporaryReadErrorBacksOffAndKeepsServing(t *testing.T) {
	sock := newFakeSocket("127.0.0.1:3478")
	srv := newServer([]udpSocket{sock}, Config{Workers: 1})

	// Queue 3 temporary errors followed by 1 valid request.
	for range 3 {
		sock.ch <- fakePacket{err: tempNetError{}}
	}
	txID, err := stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	sock.ch <- fakePacket{
		data: stun.AppendRequest(nil, txID, false),
		src:  netip.MustParseAddrPort("192.0.2.99:40000"),
	}

	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()

	deadline := time.Now().Add(200 * time.Millisecond)
	for sock.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	elapsed := time.Since(start)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if sock.writeCount() != 1 {
		t.Fatalf("writes = %d, want 1", sock.writeCount())
	}
	stats := srv.Stats()
	if stats.ReadError != 3 || stats.Served != 1 {
		t.Fatalf("stats = %+v, want ReadError=3 Served=1", stats)
	}
	// Backoff for 3 temp errors (5ms + 10ms + 20ms = 35ms) proves we didn't spin.
	if elapsed < 15*time.Millisecond {
		t.Fatalf("temporary errors returned too fast (%v); expected backoff", elapsed)
	}
}

func TestClosedSocketEndsServer(t *testing.T) {
	sock := newFakeSocket("127.0.0.1:3478")
	srv := newServer([]udpSocket{sock}, Config{Workers: 1})
	done := make(chan error, 1)
	go func() { done <- srv.Run(context.Background()) }()

	// Close the underlying socket without canceling ctx.
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() on closed socket returned %v, want nil", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Run() did not exit when socket closed")
	}
}

func TestPermanentReadErrorReturnsSanitizedError(t *testing.T) {
	sock := newFakeSocket("127.0.0.1:3478")
	srv := newServer([]udpSocket{sock}, Config{Workers: 1})
	canary := "synth" + "-" + "sock" + "-" + "err" + "-4d2e"
	sock.ch <- fakePacket{err: errors.New(canary)}
	err := srv.Run(context.Background())
	if !errors.Is(err, ErrServe) {
		t.Fatalf("Run() error = %v, want ErrServe", err)
	}
	if err.Error() != ErrServe.Error() {
		t.Fatalf("Run() leaked raw error text: %v", err)
	}
}

func TestInvalidSourcesSilentlyRefusedBeforeRateLimit(t *testing.T) {
	sock := newFakeSocket("127.0.0.1:3478")
	clk := newFakeClock()
	srv := newServer([]udpSocket{sock}, Config{Workers: 1, Now: clk.Now})
	txID, err := stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	req := stun.AppendRequest(nil, txID, false)

	invalid := []netip.AddrPort{
		{},
		netip.MustParseAddrPort("192.0.2.1:0"),
		netip.MustParseAddrPort("0.0.0.0:12345"),
		netip.MustParseAddrPort("[::]:12345"),
		netip.MustParseAddrPort("224.0.0.1:12345"),
		netip.MustParseAddrPort("[ff02::1]:12345"),
		netip.MustParseAddrPort("255.255.255.255:12345"),
		netip.MustParseAddrPort("[fe80::1%eth0]:12345"),
	}
	for _, src := range invalid {
		sock.ch <- fakePacket{data: req, src: src}
	}
	// Follow with one valid packet to prove server stayed alive and limiter wasn't polluted.
	sock.ch <- fakePacket{data: req, src: netip.MustParseAddrPort("192.0.2.5:12345")}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()

	deadline := time.Now().Add(200 * time.Millisecond)
	for sock.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	stats := srv.Stats()
	if stats.InvalidSource != uint64(len(invalid)) || stats.Served != 1 || stats.RateLimitSource != 0 || stats.RateLimitGlobal != 0 {
		t.Fatalf("stats = %+v, want InvalidSource=%d Served=1", stats, len(invalid))
	}
	if srv.limiter.Len() != 1 {
		t.Fatalf("rate limiter polluted by invalid sources: len=%d, want 1", srv.limiter.Len())
	}
}
