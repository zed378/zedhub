package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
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

func TestRun(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{name: "default", want: "Usage: zedhub-relay"},
		{name: "long version", args: []string{"--version"}, want: "zedhub-relay " + version + "\n"},
		{name: "version", args: []string{"-version"}, want: "zedhub-relay " + version + "\n"},
		{name: "help", args: []string{"--help"}, want: "Usage: zedhub-relay"},
		{name: "short help", args: []string{"-h"}, want: "Usage: zedhub-relay"},
		{name: "unknown flag", args: []string{"--unknown"}, code: 2},
		{name: "unexpected argument", args: []string{"serve"}, code: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if got := run(tt.args, &stdout, &stderr); got != tt.code {
				t.Fatalf("exit code = %d, want %d; stderr: %s", got, tt.code, &stderr)
			}
			if tt.code == 0 {
				if !strings.Contains(stdout.String(), tt.want) {
					t.Errorf("stdout = %q, want %q", stdout.String(), tt.want)
				}
				if stderr.Len() != 0 {
					t.Errorf("unexpected stderr: %s", &stderr)
				}
			} else if stderr.Len() == 0 || stdout.Len() != 0 {
				t.Errorf("invalid arguments: stdout = %q, stderr = %q", stdout.String(), stderr.String())
			}
		})
	}
}

func TestVersionInjection(t *testing.T) {
	orig := version
	version = "v1.2.3"
	t.Cleanup(func() { version = orig })

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr: %q", code, stderr.String())
	}
	if got, want := stdout.String(), "zedhub-relay v1.2.3\n"; got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestUsageMentionsSTUNAndNoForwarding(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	out := stdout.String()
	if !strings.Contains(out, "STUN") || !strings.Contains(out, "relay forwarding is not implemented") {
		t.Fatalf("usage missing expected text: %q", out)
	}
	if !strings.Contains(out, "--config") {
		t.Fatalf("usage missing --config: %q", out)
	}
}

func TestConfigFlagUsageErrors(t *testing.T) {
	canary := "synth" + "-" + "flag" + "-" + "canary" + "-1b2c"
	for name, args := range map[string][]string{
		"missing value":  {"--config"},
		"empty value":    {"--config="},
		"duplicate flag": {"--config", canary + "1", "--config", canary + "2"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != 2 {
				t.Fatalf("exit code = %d, want 2", code)
			}
			if stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("unexpected outputs: stdout=%q stderr=%q", stdout.String(), stderr.String())
			}
			if strings.Contains(stderr.String(), canary) {
				t.Fatalf("stderr leaked flag value: %q", stderr.String())
			}
		})
	}
}

func TestConfigLoadAndListenFailuresSanitizeLogs(t *testing.T) {
	pathCanary := "/nonexistent/" + "synth" + "-" + "path" + "-3c4d/relay.json"
	errCanary := "synth" + "-" + "raw" + "-" + "err" + "-5e6f"

	for _, tc := range []struct {
		name    string
		loadErr error
		openErr error
		want    string
	}{
		{"config error", errors.New(errCanary), nil, "reason=config"},
		{"unsupported os", config.ErrUnsupported, nil, "reason=unsupported"},
		{"listen error", nil, errors.New(errCanary), "reason=listen"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			loadFn := func(string) (*config.Config, error) {
				if tc.loadErr != nil {
					return nil, tc.loadErr
				}
				return &config.Config{STUNListen: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:3478")}}, nil
			}
			openFn := func(*config.Config) (*stunserver.Server, error) {
				return nil, tc.openErr
			}
			code := runWithDeps(context.Background(), []string{"--config", pathCanary}, &stdout, &stderr, loadFn, openFn)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1", code)
			}
			out := stderr.String()
			if !strings.Contains(out, tc.want) {
				t.Fatalf("stderr = %q, want %q", out, tc.want)
			}
			if strings.Contains(out, pathCanary) || strings.Contains(out, errCanary) {
				t.Fatalf("stderr leaked path or raw error: %q", out)
			}
		})
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestConfigStartsSTUNAndStopsCleanly(t *testing.T) {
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

	pathCanary := "/etc/zedhub/" + "synth" + "-" + "relay" + "-8a9b.json"
	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- runWithDeps(
			ctx,
			[]string{"--config", pathCanary},
			&stdout,
			&stderr,
			func(string) (*config.Config, error) {
				return &config.Config{STUNListen: []netip.AddrPort{bound}}, nil
			},
			func(*config.Config) (*stunserver.Server, error) {
				return srv, nil
			},
		)
	}()

	// Wait briefly until server has emitted start event.
	deadline := time.Now().Add(200 * time.Millisecond)
	for !strings.Contains(stderr.String(), "event=start") && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	txID, err := stun.NewTransactionID()
	if err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	if _, err := client.Write(stun.AppendRequest(nil, txID, false)); err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	var buf [stun.MaxMessageBytes]byte
	n, err := client.Read(buf[:])
	if err != nil {
		cancel()
		<-done
		t.Fatalf("client read error = %v", err)
	}
	if n != 32 {
		cancel()
		<-done
		t.Fatalf("response size = %d, want 32", n)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
		}
	case <-time.After(stunserver.ShutdownTimeout):
		t.Fatal("relay did not exit within shutdown timeout")
	}

	logs := stderr.String()
	for _, want := range []string{"event=listen", "event=start", "event=shutdown", "outcome=success"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q: %s", want, logs)
		}
	}
	clientPort := strconv.Itoa(client.LocalAddr().(*net.UDPAddr).Port)
	for _, forbidden := range []string{pathCanary, "127.0.0.1", hex.EncodeToString(txID[:]), clientPort} {
		if forbidden != "" && strings.Contains(logs, forbidden) {
			t.Errorf("logs leaked %q: %s", forbidden, logs)
		}
	}
}
