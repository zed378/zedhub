//go:build linux

package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/stunserver"
)

// Without the handler, SIGHUP ends this test process.
func TestReloadDoesNotStopSTUNOnlyRelay(t *testing.T) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	bound := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	srv, err := stunserver.FromConns([]*net.UDPConn{conn}, stunserver.Config{})
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runWithDeps(ctx, []string{"--config", "/synthetic.json"}, &stdout, &stderr,
			func(string) (*config.Config, error) {
				return &config.Config{STUNListen: []netip.AddrPort{bound}}, nil
			},
			func(*config.Config) (*stunserver.Server, error) { return srv, nil })
	}()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(stderr.String(), "event=start"); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("relay did not start")
		}
	}
	for range 3 {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case code := <-done:
		t.Fatalf("relay stopped with %d", code)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit code = %d", code)
	}
}
