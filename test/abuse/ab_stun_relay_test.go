package abuse_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/stun"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func startLoopbackSTUNServer(t *testing.T, network, addr string, now func() time.Time) (*stunserver.Server, netip.AddrPort, func()) {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		if network == "udp6" {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		t.Fatalf("ListenUDP(%s, %s) error = %v", network, addr, err)
	}
	bound := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	srv, err := stunserver.FromConns([]*net.UDPConn{conn}, stunserver.Config{Now: now})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("FromConns error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server Run() error = %v", err)
			}
		case <-time.After(stunserver.ShutdownTimeout):
			t.Error("server Run() did not stop within ShutdownTimeout")
		}
	}
	return srv, bound, stop
}

func stunAttr(typ uint16, value ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func stunMessage(typ uint16, id stun.TransactionID, attrs ...[]byte) []byte {
	body := bytes.Join(attrs, nil)
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	b = append(b, 0x21, 0x12, 0xa4, 0x42)
	b = append(b, id[:]...)
	return append(b, body...)
}

func formatStats(s stunserver.Stats) string {
	return "served=" + strconv.FormatUint(s.Served, 10) +
		" invalidSource=" + strconv.FormatUint(s.InvalidSource, 10) +
		" rateSource=" + strconv.FormatUint(s.RateLimitSource, 10) +
		" rateGlobal=" + strconv.FormatUint(s.RateLimitGlobal, 10) +
		" invalidMsg=" + strconv.FormatUint(s.InvalidMessage, 10) +
		" writeErr=" + strconv.FormatUint(s.WriteError, 10) +
		" readErr=" + strconv.FormatUint(s.ReadError, 10)
}

func waitUntil(fn func() bool) bool {
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

func waitCounter(t *testing.T, fn func() bool, msg string) {
	t.Helper()
	if !waitUntil(fn) {
		t.Fatal(msg)
	}
}

// TestAB07_STUN_ReflectionBoundAndSilentRefusal verifies fixed bounded STUN
// responses and zero-byte silent drops for invalid, non-Binding, RFC 3489,
// unknown comprehension-required, and oversized datagrams (AB-07, Q-P201-2, Q-P201-3).
func TestAB07_STUN_ReflectionBoundAndSilentRefusal(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		runReflectionAndRefusal(t, "udp4", "127.0.0.1:0", 32, 40)
	})
	t.Run("ipv6", func(t *testing.T) {
		runReflectionAndRefusal(t, "udp6", "[::1]:0", 44, 52)
	})
}

func runReflectionAndRefusal(t *testing.T, network, listenAddr string, wantBare, wantFP int) {
	t.Helper()
	clk := newFakeClock()
	srv, bound, stop := startLoopbackSTUNServer(t, network, listenAddr, clk.Now)
	defer stop()

	client, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	localAP := client.LocalAddr().(*net.UDPAddr).AddrPort()
	localAP = netip.AddrPortFrom(localAP.Addr().Unmap(), localAP.Port())

	// Valid bare request (20 B) -> exact 32 B (IPv4) or 44 B (IPv6).
	txID, err := stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(stun.AppendRequest(nil, txID, false)); err != nil {
		t.Fatal(err)
	}
	var buf [stun.MaxMessageBytes]byte
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err := client.Read(buf[:])
	if err != nil || n != wantBare {
		t.Fatalf("bare response: n=%d err=%v, want %d", n, err, wantBare)
	}
	resp, err := stun.ParseResponse(buf[:n])
	if err != nil || resp.ID != txID || resp.Mapped != localAP {
		t.Fatalf("bare ParseResponse = %+v err=%v", resp, err)
	}

	// Valid request with FINGERPRINT (28 B) -> exact 40 B (IPv4) or 52 B (IPv6).
	txID, err = stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(stun.AppendRequest(nil, txID, true)); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(buf[:])
	if err != nil || n != wantFP {
		t.Fatalf("fp response: n=%d err=%v, want %d", n, err, wantFP)
	}

	// Comprehension-optional attribute is ignored and never echoed back.
	txID, err = stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	optPayload := bytes.Repeat([]byte("A"), 40)
	optReq := stunMessage(0x0001, txID, stunAttr(0x8022, optPayload...))
	if _, err := client.Write(optReq); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(buf[:])
	if err != nil || n != wantBare {
		t.Fatalf("optional attr response: n=%d err=%v, want %d", n, err, wantBare)
	}
	if bytes.Contains(buf[:n], []byte("AAAA")) {
		t.Fatal("response echoed comprehension-optional request payload")
	}

	// All invalid / non-Binding / unknown-required / oversized inputs are dropped silently.
	badFP := stun.AppendRequest(nil, txID, true)
	badFP[len(badFP)-1] ^= 0xff
	fpAttr := stun.AppendRequest(nil, txID, true)[20:]
	topBits := stun.AppendRequest(nil, txID, false)
	topBits[0] = 0x40
	wrongCookie := stun.AppendRequest(nil, txID, false)
	wrongCookie[4] = 0x00
	unaligned := append(stun.AppendRequest(nil, txID, false), 0)
	unaligned[3] = 1
	trailing := append(stun.AppendRequest(nil, txID, false), 0, 0, 0, 0)

	refused := [][]byte{
		stun.AppendRequest(nil, txID, false)[:19],
		append(stun.AppendRequest(nil, txID, false), make([]byte, stun.MaxMessageBytes+1-stun.HeaderBytes)...), // exact 129 B
		stunMessage(0x0001, txID, stunAttr(0x8022, make([]byte, stun.MaxMessageBytes-20)...)),                  // valid framing, 132 B (> 128)
		bytes.Repeat([]byte{0x01}, 200),                                                                        // > receive buffer
		topBits,
		stunMessage(0x0003, txID), // TURN Allocate
		stunMessage(0x0011, txID), // Binding Indication
		stunMessage(0x0101, txID), // Binding Success Response
		stunMessage(0x0111, txID), // Binding Error Response
		wrongCookie,
		unaligned,
		trailing,
		stunMessage(0x0001, txID, stunAttr(0x0003, 0, 0, 0, 0)), // CHANGE-REQUEST
		stunMessage(0x0001, txID, stunAttr(0x0006, 'u', 's', 'e', 'r')),
		stunMessage(0x0001, txID, stunAttr(0x0008, make([]byte, 20)...)),
		stunMessage(0x0001, txID, stunAttr(0x0019, 17, 0, 0, 0)),
		badFP,
		stunMessage(0x0001, txID, fpAttr, fpAttr),
		stunMessage(0x0001, txID, fpAttr, stunAttr(0x8022, 'x')),
		stunMessage(0x0001, txID, stunAttr(0x8028, 1, 2, 3, 4, 5, 6, 7, 8)),
	}
	for i, pkt := range refused {
		// Refill the per-source bucket on the fake clock so refusals hit parsing, not rate limiting.
		clk.Advance(time.Second)
		if _, err := client.Write(pkt); err != nil {
			t.Fatalf("write refused[%d] error = %v", i, err)
		}
	}
	if !waitUntil(func() bool {
		st := srv.Stats()
		return st.Served == 3 && st.InvalidMessage == uint64(len(refused))
	}) {
		t.Fatalf("%s", formatStats(srv.Stats()))
	}

	if err := client.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	n, err = client.Read(buf[:])
	if err == nil {
		t.Fatalf("expected silent refusal (0 bytes), got %d bytes", n)
	}
	if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected timeout on silent refusal, got %v", err)
	}
	if st := srv.Stats(); st.Served != 3 || st.InvalidMessage != uint64(len(refused)) {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

// TestAB07_STUN_RateLimitAndBoundedState verifies per-source and global rate
// limiting, IPv6 /64 bucketing, and bounded LRU eviction (AB-07, SG-03, Q-P201-5).
func TestAB07_STUN_RateLimitAndBoundedState(t *testing.T) {
	clk := newFakeClock()
	srv, bound, stop := startLoopbackSTUNServer(t, "udp4", "127.0.0.1:0", clk.Now)
	defer stop()

	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	txID, err := stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	req := stun.AppendRequest(nil, txID, false)
	var buf [stun.MaxMessageBytes]byte

	// Exhaust the per-source burst of 20.
	for i := range int(stunserver.PerSourceBurst) {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
		if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if n, err := client.Read(buf[:]); err != nil || n != 32 {
			t.Fatalf("burst packet %d: n=%d err=%v", i, n, err)
		}
	}
	// Excess packets from the same source are silently dropped.
	const excess = 10
	for range excess {
		if _, err := client.Write(req); err != nil {
			t.Fatal(err)
		}
	}
	waitCounter(t, func() bool {
		return srv.Stats().RateLimitSource == excess
	}, "excess packets were not rate limited")
	if err := client.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(buf[:]); err == nil {
		t.Fatalf("expected silent drop when rate limited, got %d bytes", n)
	}

	// Advance fake clock 100 ms -> 1 token refilled (10 req/s).
	clk.Advance(100 * time.Millisecond)
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(buf[:]); err != nil || n != 32 {
		t.Fatalf("refilled packet: n=%d err=%v", n, err)
	}

	// Verify noisy source never drains global budget and state stays capped at 4096.
	limClk := newFakeClock()
	lim := stunserver.NewRateLimiter(limClk.Now)
	noisy := netip.MustParseAddr("203.0.113.1")
	for range int(stunserver.PerSourceBurst) {
		if lim.Allow(noisy) != stunserver.AllowOK {
			t.Fatal("noisy burst failed")
		}
	}
	for range 3000 {
		if lim.Allow(noisy) != stunserver.AllowSourceLimited {
			t.Fatal("expected AllowSourceLimited for noisy source")
		}
	}
	for i := range int(stunserver.GlobalBurst - stunserver.PerSourceBurst) {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		if lim.Allow(ip) != stunserver.AllowOK {
			t.Fatalf("global budget was drained by noisy source at i=%d", i)
		}
	}
	limClk.Advance(5 * time.Second)
	for i := range stunserver.MaxRateLimitEntries + 904 {
		if i%500 == 0 {
			limClk.Advance(time.Second)
		}
		ip := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})
		_ = lim.Allow(ip)
	}
	if got := lim.Len(); got != stunserver.MaxRateLimitEntries {
		t.Fatalf("rate limiter entries = %d, want %d", got, stunserver.MaxRateLimitEntries)
	}
	if lim.Evictions() == 0 {
		t.Fatal("expected evictions when exceeding MaxRateLimitEntries")
	}

	// IPv6 /64 rotation shares one bucket.
	v6Clk := newFakeClock()
	v6Lim := stunserver.NewRateLimiter(v6Clk.Now)
	for i := range int(stunserver.PerSourceBurst) {
		addr := netip.MustParseAddr("2001:db8:abcd:0001::" + strconv.FormatInt(int64(i+1), 16))
		if v6Lim.Allow(addr) != stunserver.AllowOK {
			t.Fatalf("v6 burst packet %d denied", i)
		}
	}
	if got := v6Lim.Allow(netip.MustParseAddr("2001:db8:abcd:0001:ffff:eeee:dddd:1234")); got != stunserver.AllowSourceLimited {
		t.Fatalf("IPv6 /64 rotation escaped rate limit: %v", got)
	}
}

// TestAB21_STUN_NoPerClientLogsOrSecrets verifies lifecycle logs and config
// errors never record client addresses, ports, transaction IDs, mapped
// addresses, or synthetic secret sentinels (AB-09, AB-21, ADR-125).
func TestAB21_STUN_NoPerClientLogsOrSecrets(t *testing.T) {
	sentinel := "synth" + "-" + "stun" + "-" + "canary" + "-9f3a"
	var logBuf bytes.Buffer
	events := stunserver.NewEventLogger(&logBuf)

	clk := newFakeClock()
	srv, bound, stop := startLoopbackSTUNServer(t, "udp4", "127.0.0.1:0", clk.Now)
	events.Listen("none", false)
	events.Start("none", false)

	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		stop()
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	txID, err := stun.NewTransactionID()
	if err != nil {
		stop()
		t.Fatal(err)
	}
	if _, err := client.Write(stun.AppendRequest(nil, txID, false)); err != nil {
		stop()
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		stop()
		t.Fatal(err)
	}
	var buf [stun.MaxMessageBytes]byte
	if n, err := client.Read(buf[:]); err != nil || n != 32 {
		stop()
		t.Fatalf("valid request failed: n=%d err=%v", n, err)
	}
	// Send malformed request carrying synthetic secret sentinel.
	if _, err := client.Write([]byte(sentinel)); err != nil {
		stop()
		t.Fatal(err)
	}
	waitCounter(t, func() bool {
		return srv.Stats().InvalidMessage == 1
	}, "malformed request not counted")

	stop()
	events.Shutdown(nil)

	logs := logBuf.String()
	for _, want := range []string{"event=listen", "event=start", "event=shutdown", "outcome=success"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing lifecycle field %q: %s", want, logs)
		}
	}
	clientPort := strconv.Itoa(client.LocalAddr().(*net.UDPAddr).Port)
	for _, forbidden := range []string{"127.0.0.1", clientPort, hex.EncodeToString(txID[:]), sentinel, bound.String()} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("logs leaked %q: %s", forbidden, logs)
		}
	}
	// Config parser errors must also never echo input values or secrets.
	if _, err := config.Parse([]byte(`{"stunListen":["` + sentinel + `:3478"]}`)); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatalf("config.Parse leaked sentinel or accepted invalid config: %v", err)
	}
}
