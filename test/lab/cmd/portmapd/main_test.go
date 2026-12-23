package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/diag"
)

func TestParseArgsValidation(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	valid := []string{"-mode", "pcp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev}
	cfg, err := parseArgs(valid)
	if err != nil {
		t.Fatalf("parseArgs valid: %v", err)
	}
	if cfg.mode != "pcp" || cfg.lease != 3600 || cfg.externalPort != 47000 || cfg.httpPort != 5000 {
		t.Fatalf("unexpected defaults: mode=%q lease=%d ext=%d http=%d", cfg.mode, cfg.lease, cfg.externalPort, cfg.httpPort)
	}

	cases := []struct {
		name string
		args []string
	}{
		{"missing mode", []string{"-listen", "127.0.0.1", "-external", "127.0.0.2", "-events", ev}},
		{"bad mode", []string{"-mode", "igmp", "-listen", "127.0.0.1", "-external", "127.0.0.2", "-events", ev}},
		{"missing events", []string{"-mode", "silent", "-listen", "127.0.0.1", "-external", "127.0.0.2"}},
		{"extra arg", append(append([]string(nil), valid...), "extra")},
		{"public listen", []string{"-mode", "pcp", "-listen", "8.8.8.8", "-external", "198.18.0.1", "-events", ev}},
		{"rfc1918 192.168", []string{"-mode", "pcp", "-listen", "192.168.1.1", "-external", "198.18.0.1", "-events", ev}},
		{"rfc1918 172.16", []string{"-mode", "pcp", "-listen", "172.16.0.1", "-external", "198.18.0.1", "-events", ev}},
		{"outside benchmark", []string{"-mode", "pcp", "-listen", "10.0.0.1", "-external", "198.20.0.1", "-events", ev}},
		{"ipv6", []string{"-mode", "pcp", "-listen", "::1", "-external", "198.18.0.1", "-events", ev}},
		{"ipv4 mapped ipv6", []string{"-mode", "pcp", "-listen", "::ffff:127.0.0.1", "-external", "198.18.0.1", "-events", ev}},
		{"hostname", []string{"-mode", "pcp", "-listen", "localhost", "-external", "198.18.0.1", "-events", ev}},
		{"zero lease", []string{"-mode", "pcp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-lease", "0"}},
		{"negative lease", []string{"-mode", "pcp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-lease", "-1"}},
		{"zero ext port", []string{"-mode", "pcp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-external-port", "0"}},
		{"huge ext port", []string{"-mode", "pcp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-external-port", "65536"}},
		{"zero http port", []string{"-mode", "upnp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-http-port", "0"}},
		{"huge http port", []string{"-mode", "upnp", "-listen", "127.0.0.1", "-external", "198.18.0.1", "-events", ev, "-http-port", "70000"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseArgs(tc.args); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	for _, addr := range []string{"10.0.0.1", "10.255.255.254", "198.18.0.1", "198.19.255.254", "127.0.0.1", "127.0.0.2"} {
		if _, err := parseAllowedIPv4(addr); err != nil {
			t.Fatalf("expected %s to be allowed: %v", addr, err)
		}
	}
}

func TestRedaction(t *testing.T) {
	cfg := config{
		mode:         "pcp",
		listen:       netip.MustParseAddr("127.0.0.1"),
		external:     netip.MustParseAddr("198.18.0.1"),
		eventsPath:   "/tmp/secret-events",
		lease:        3600,
		externalPort: 47000,
		httpPort:     5000,
	}
	m := mapping{
		extPort:      47000,
		internalIP:   netip.MustParseAddr("10.0.0.2"),
		internalPort: 51820,
		nonce:        [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		lease:        3600,
	}
	for name, v := range map[string]interface {
		fmt.Stringer
		fmt.GoStringer
		fmt.Formatter
		slog.LogValuer
	}{"config": cfg, "mapping": m} {
		for _, got := range []string{
			v.String(),
			v.GoString(),
			fmt.Sprintf("%s", v),
			fmt.Sprintf("%v", v),
			fmt.Sprintf("%+v", v),
			fmt.Sprintf("%#v", v),
			v.LogValue().String(),
		} {
			if got != diag.Redacted {
				t.Fatalf("%s formatted as %q, want %q", name, got, diag.Redacted)
			}
		}
	}
}

func TestSilentMode(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := startServer(ctx, testConfig("silent", ev), testOptions(newFakeClock()))
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	if srv.udpAddr().IsValid() || srv.httpAddr().IsValid() {
		t.Fatalf("silent mode must not open sockets")
	}
	cancel()
	if err := srv.wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
	lines := readEvents(t, ev)
	assertLines(t, lines, []string{"ready silent"})
}

func TestRefuseMode(t *testing.T) {
	ev := filepath.Join(t.TempDir(), "events")
	clock := newFakeClock()
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := startServer(ctx, testConfig("refuse", ev), testOptions(clock))
	if err != nil {
		t.Fatalf("startServer: %v", err)
	}
	defer func() {
		cancel()
		if err := srv.wait(); err != nil {
			t.Errorf("wait: %v", err)
		}
	}()

	conn := dialLoopbackUDP(t, srv.udpAddr())
	localIP := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	nonce := [12]byte{0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac}
	req := buildPCPMapRequest(3600, localIP, nonce, 17, 51820, 47000, netip.MustParseAddr("198.18.0.9"))

	clock.advance(42 * time.Second)
	resp := sendRecvUDP(t, conn, req)
	want := make([]byte, 60)
	want[0] = 2
	want[1] = 0x81
	want[2] = 0
	want[3] = 2 // NOT_AUTHORIZED
	putUint32(want[4:8], 0)
	putUint32(want[8:12], 42)
	copy(want[24:60], req[24:60])
	assertBytes(t, "refuse response", resp, want)

	// Non-v2 and non-MAP packets produce nothing in refuse mode.
	assertNoReply(t, conn, []byte{0, 0})
	other := buildPCPMapRequest(3600, localIP, nonce, 17, 51820, 47000, netip.Addr{})
	other[1] = 2 // PEER opcode
	assertNoReply(t, conn, other)

	assertLines(t, readEvents(t, ev), []string{"ready refuse", "deny"})
}

// --- shared deterministic test helpers ---

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func testConfig(mode, eventsPath string) config {
	return config{
		mode:         mode,
		listen:       netip.MustParseAddr("127.0.0.1"),
		external:     netip.MustParseAddr("198.18.0.10"),
		eventsPath:   eventsPath,
		lease:        3600,
		externalPort: 47000,
		httpPort:     0,
	}
}

func testOptions(clock *fakeClock) options {
	return options{
		pcpPort:          0,
		disableMulticast: true,
		now:              clock.Now,
	}
}

func dialLoopbackUDP(t *testing.T, target netip.AddrPort) *net.UDPConn {
	t.Helper()
	laddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0))
	raddr := net.UDPAddrFromAddrPort(target)
	c, err := net.DialUDP("udp4", laddr, raddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func sendRecvUDP(t *testing.T, c *net.UDPConn, payload []byte) []byte {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, maxDatagram+64)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return buf[:n]
}

func assertNoReply(t *testing.T, c *net.UDPConn, payload []byte) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(60 * time.Millisecond)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err == nil {
		t.Fatalf("expected no reply, got %d bytes", n)
	}
	ne, ok := err.(net.Error)
	if !ok || !ne.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
}

func readEvents(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	s := strings.TrimSuffix(string(data), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func assertLines(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("events len=%d want=%d\ngot:  %v\nwant: %v", len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event[%d]=%q want=%q\nall got:  %v\nall want: %v", i, got[i], want[i], got, want)
		}
	}
}

func assertBytes(t *testing.T, label string, got, want []byte) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: len=%d want=%d\ngot:  %x\nwant: %x", label, len(got), len(want), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s: byte %d got=0x%02x want=0x%02x\ngot:  %x\nwant: %x", label, i, got[i], want[i], got, want)
		}
	}
}

func putUint16(b []byte, v uint16) {
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func putUint32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

func mappedIPv4Bytes(a netip.Addr) [16]byte {
	var b [16]byte
	if !a.IsValid() {
		return b
	}
	b[10], b[11] = 0xff, 0xff
	v4 := a.As4()
	copy(b[12:16], v4[:])
	return b
}
