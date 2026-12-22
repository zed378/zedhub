package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/stunclient"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/stun"
	"golang.zx2c4.com/wireguard/conn"
)

func startLoopbackSTUNServer(t *testing.T) netip.AddrPort {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	bound := udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
	// Single worker + one readiness round-trip ensures the server's worker
	// goroutine is already running before callers snapshot runtime.NumGoroutine().
	srv, err := stunserver.FromConns([]*net.UDPConn{udpConn}, stunserver.Config{Workers: 1})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("FromConns: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("stunserver Run: %v", err)
			}
		case <-time.After(stunserver.ShutdownTimeout):
			t.Error("stunserver did not shut down within timeout")
		}
	})
	ready, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		t.Fatalf("readiness DialUDP: %v", err)
	}
	defer func() { _ = ready.Close() }()
	txID, err := stun.NewTransactionID()
	if err != nil {
		t.Fatalf("NewTransactionID: %v", err)
	}
	if _, err := ready.Write(stun.AppendRequest(nil, txID, false)); err != nil {
		t.Fatalf("readiness Write: %v", err)
	}
	if err := ready.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("readiness SetReadDeadline: %v", err)
	}
	var buf [stun.MaxMessageBytes]byte
	if _, err := ready.Read(buf[:]); err != nil {
		t.Fatalf("readiness Read: %v", err)
	}
	return bound
}

func startSilentSocket(t *testing.T) netip.AddrPort {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })
	return udpConn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestParseArgsValidation(t *testing.T) {
	canary := "synth" + "-" + "flag" + "-" + "canary" + "-9f3a"
	valid := []struct {
		name      string
		args      []string
		wantPort  uint16
		wantCount int
		wantTO    time.Duration
	}{
		{
			name:      "single server defaults",
			args:      []string{"-servers=198.18.1.1:7001"},
			wantPort:  0,
			wantCount: 1,
			wantTO:    defaultTimeout,
		},
		{
			name:      "two servers with port and timeout",
			args:      []string{"-local-port=40000", "-servers=198.18.1.1:7001,198.18.1.1:7002", "-timeout=15s"},
			wantPort:  40000,
			wantCount: 2,
			wantTO:    15 * time.Second,
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseArgs(tc.args)
			if err != nil {
				t.Fatalf("parseArgs(%v) error = %v", tc.args, err)
			}
			if cfg.localPort != tc.wantPort || len(cfg.servers) != tc.wantCount || cfg.timeout != tc.wantTO {
				t.Fatalf("got cfg=%+v", cfg)
			}
		})
	}

	invalid := map[string][]string{
		"missing servers":    {},
		"empty servers":      {"-servers="},
		"three servers":      {"-servers=198.18.1.1:7001,198.18.1.1:7002,198.18.1.1:7003"},
		"duplicate servers":  {"-servers=198.18.1.1:7001,198.18.1.1:7001"},
		"hostname":           {"-servers=relay.example:3478"},
		"ipv6":               {"-servers=[::1]:3478"},
		"v4 mapped":          {"-servers=[::ffff:198.18.1.1]:7001"},
		"port zero server":   {"-servers=198.18.1.1:0"},
		"unspecified server": {"-servers=0.0.0.0:7001"},
		"multicast server":   {"-servers=224.0.0.1:7001"},
		"broadcast server":   {"-servers=255.255.255.255:7001"},
		"negative port":      {"-local-port=-1", "-servers=198.18.1.1:7001"},
		"overflow port":      {"-local-port=65536", "-servers=198.18.1.1:7001"},
		"zero timeout":       {"-timeout=0s", "-servers=198.18.1.1:7001"},
		"excessive timeout":  {"-timeout=61s", "-servers=198.18.1.1:7001"},
		"positional arg":     {"-servers=198.18.1.1:7001", "extra"},
		"unknown flag":       {"-" + canary},
	}
	for name, args := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := parseArgs(args); err == nil {
				t.Fatalf("parseArgs(%v) succeeded, want error", args)
			}
			var out bytes.Buffer
			err := run(context.Background(), args, &out)
			if err == nil {
				t.Fatalf("run(%v) succeeded, want error", args)
			}
			if out.Len() != 0 {
				t.Fatalf("run(%v) wrote stdout on error: %q", args, out.String())
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaked canary: %v", err)
			}
		})
	}
}

func TestProbeTwoLoopbackSTUNServers(t *testing.T) {
	s1 := startLoopbackSTUNServer(t)
	s2 := startLoopbackSTUNServer(t)
	baseGoroutines := runtime.NumGoroutine()

	res, err := probe(
		context.Background(),
		config{localPort: 0, servers: []netip.AddrPort{s1, s2}, timeout: 5 * time.Second},
		withAllowLoopbackMappedForTest(),
	)
	if err != nil {
		t.Fatalf("probe error = %v", err)
	}
	if res.LocalPort == 0 {
		t.Fatal("LocalPort == 0")
	}
	if res.Answered != 2 || res.TimedOut != 0 || res.SendErrors != 0 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.Mapping != string(stunclient.MappingEndpointIndependent) {
		t.Fatalf("Mapping = %q, want %q", res.Mapping, stunclient.MappingEndpointIndependent)
	}
	if len(res.Observations) != 2 {
		t.Fatalf("len(Observations) = %d, want 2: %+v", len(res.Observations), res.Observations)
	}
	wantMapped := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), res.LocalPort).String()
	for i, srv := range []netip.AddrPort{s1, s2} {
		got := res.Observations[i]
		if got.Server != srv.String() || got.Mapped != wantMapped {
			t.Fatalf("Observations[%d] = %+v, want server=%s mapped=%s", i, got, srv, wantMapped)
		}
	}

	var buf bytes.Buffer
	if err := writeResult(&buf, res); err != nil {
		t.Fatalf("writeResult: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 JSON line, got %d: %q", len(lines), buf.String())
	}
	var decoded result
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.LocalPort != res.LocalPort || decoded.Answered != 2 || decoded.Mapping != res.Mapping {
		t.Fatalf("decoded mismatch: %+v vs %+v", decoded, res)
	}

	waitGoroutines(t, baseGoroutines)
}

func TestProbeSingleLoopbackSTUNServer(t *testing.T) {
	s1 := startLoopbackSTUNServer(t)

	res, err := probe(
		context.Background(),
		config{localPort: 0, servers: []netip.AddrPort{s1}, timeout: 5 * time.Second},
		withAllowLoopbackMappedForTest(),
	)
	if err != nil {
		t.Fatalf("probe error = %v", err)
	}
	if res.Answered != 1 || res.TimedOut != 0 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if res.Mapping != string(stunclient.MappingIndeterminate) {
		t.Fatalf("single-server Mapping = %q, want indeterminate", res.Mapping)
	}
	if len(res.Observations) != 1 || res.Observations[0].Server != s1.String() {
		t.Fatalf("unexpected Observations: %+v", res.Observations)
	}
}

func TestProbeRefusesLoopbackWithoutTestOption(t *testing.T) {
	// Production path (no withAllowLoopbackMappedForTest) must reject loopback
	// XOR-MAPPED-ADDRESS values and finish the cycle as timed out with no mapping.
	s1 := startLoopbackSTUNServer(t)

	res, err := probe(
		context.Background(),
		config{localPort: 0, servers: []netip.AddrPort{s1}, timeout: 10 * time.Second},
	)
	if err != nil {
		t.Fatalf("probe error = %v", err)
	}
	if res.Answered != 0 || res.TimedOut != 1 || res.Rejected == 0 || len(res.Observations) != 0 {
		t.Fatalf("expected loopback refusal, got %+v", res)
	}
	if res.Mapping != string(stunclient.MappingIndeterminate) {
		t.Fatalf("Mapping = %q, want indeterminate", res.Mapping)
	}
}

func TestProbeTimeoutAgainstSilentServer(t *testing.T) {
	silent := startSilentSocket(t)

	res, err := probe(
		context.Background(),
		config{localPort: 0, servers: []netip.AddrPort{silent}, timeout: 10 * time.Second},
	)
	if err != nil {
		t.Fatalf("probe error = %v", err)
	}
	if res.Answered != 0 || res.TimedOut != 1 || res.Mapping != string(stunclient.MappingIndeterminate) {
		t.Fatalf("unexpected timeout result: %+v", res)
	}
	if res.Observations == nil || len(res.Observations) != 0 {
		t.Fatalf("expected empty non-nil observations, got %#v", res.Observations)
	}
	var buf bytes.Buffer
	if err := writeResult(&buf, res); err != nil {
		t.Fatalf("writeResult: %v", err)
	}
	if !strings.Contains(buf.String(), `"observations":[]`) {
		t.Fatalf("expected JSON empty array, got %s", buf.String())
	}
}

func TestProbeDeadlineExceededReturnsError(t *testing.T) {
	silent := startSilentSocket(t)
	_, err := probe(
		context.Background(),
		config{localPort: 0, servers: []netip.AddrPort{silent}, timeout: 100 * time.Millisecond},
	)
	if !errors.Is(err, errProbeFailed) {
		t.Fatalf("probe error = %v, want errProbeFailed", err)
	}
}

func TestDrainReceiveHandlesTransientAndCloseErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fn := func([][]byte, []int, []conn.Endpoint) (int, error) {
		calls++
		if calls == 1 {
			return 0, errors.New("synthetic transient error")
		}
		return 0, net.ErrClosed
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		drainReceive(ctx, fn, 4)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("drainReceive did not exit on net.ErrClosed")
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func waitGoroutines(t *testing.T, maxCount int) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= maxCount {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > maxCount {
		t.Fatalf("goroutines leaked: got=%d max=%d", got, maxCount)
	}
}
