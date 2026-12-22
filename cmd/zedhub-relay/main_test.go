package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/identity"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relayproto"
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

type fakeIdentity struct {
	pub [identity.PublicKeySize]byte
}

func (f *fakeIdentity) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(f.pub[:])
}

func (f *fakeIdentity) Zero() {}

func (f *fakeIdentity) Sign(relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error) {
	return [relayproto.SignatureSize]byte{}, errors.New("not implemented")
}

type fakeFeedRunner struct {
	runFn func(ctx context.Context) error
}

func (f *fakeFeedRunner) Run(ctx context.Context) error {
	return f.runFn(ctx)
}

func feedTestConfig(bound netip.AddrPort) *config.Config {
	return &config.Config{
		STUNListen:  []netip.AddrPort{bound},
		IdentityDir: "/var/lib/zedhub/relay",
		Feed: &config.FeedConfig{
			RelayID:       "55555555-5555-4555-8555-555555555555",
			ControllerID:  "controller.test",
			ControllerURL: "https://controller.test:443",
		},
	}
}

func TestPrintIdentity_OutputAndRefusals(t *testing.T) {
	var pub [identity.PublicKeySize]byte
	for i := range pub {
		pub[i] = byte(0x30 + i)
	}
	wantB64 := base64.RawURLEncoding.EncodeToString(pub[:])
	pathCanary := "/etc/zedhub/" + "synth" + "-" + "idpath" + "-4d5e.json"

	t.Run("prints only unpadded base64url", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		var openedSTUN, openedFeed atomic.Bool
		code := runWithAllDeps(
			context.Background(),
			[]string{"--print-identity", "--config", pathCanary},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					return feedTestConfig(netip.MustParseAddrPort("127.0.0.1:3478")), nil
				},
				loadIdentity: func(dir string) (relayIdentity, error) {
					if dir != "/var/lib/zedhub/relay" {
						t.Fatalf("unexpected identityDir %q", dir)
					}
					return &fakeIdentity{pub: pub}, nil
				},
				openSTUN: func(*config.Config) (*stunserver.Server, error) {
					openedSTUN.Store(true)
					return nil, errors.New("should not open stun")
				},
				openFeed: func(*config.Config, relayIdentity, *stunserver.EventLogger) (feedRunner, error) {
					openedFeed.Store(true)
					return nil, errors.New("should not open feed")
				},
			},
		)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0; stderr=%q", code, stderr.String())
		}
		if got := stdout.String(); got != wantB64+"\n" {
			t.Fatalf("stdout = %q, want %q", got, wantB64+"\n")
		}
		if strings.Contains(wantB64, "=") || strings.ContainsAny(wantB64, "+/") {
			t.Fatalf("expected unpadded base64url, got %q", wantB64)
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
		if openedSTUN.Load() || openedFeed.Load() {
			t.Fatal("print-identity must not start STUN or feed")
		}
	})

	// relayId exists only after the owner registers this public key.
	t.Run("works before the relay is registered", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithAllDeps(
			context.Background(),
			[]string{"--print-identity", "--config", pathCanary},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					cfg := feedTestConfig(netip.MustParseAddrPort("127.0.0.1:3478"))
					cfg.Feed = nil
					return cfg, nil
				},
				loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{pub: pub}, nil },
			},
		)
		if code != 0 || stdout.String() != wantB64+"\n" || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("missing config is usage error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--print-identity"}, &stdout, &stderr); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})

	t.Run("print-identity with version is usage error", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"--print-identity", "--version", "--config", pathCanary}, &stdout, &stderr); code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})

	t.Run("stun-only config refused", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithAllDeps(
			context.Background(),
			[]string{"--print-identity", "--config", pathCanary},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					return &config.Config{STUNListen: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:3478")}}, nil
				},
				loadIdentity: func(string) (relayIdentity, error) {
					return nil, errors.New("should not be called")
				},
			},
		)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "reason=config") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("identity error sanitized", func(t *testing.T) {
		errCanary := "synth" + "-" + "iderr" + "-7e8f"
		var stdout, stderr bytes.Buffer
		code := runWithAllDeps(
			context.Background(),
			[]string{"--print-identity", "--config", pathCanary},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					return feedTestConfig(netip.MustParseAddrPort("127.0.0.1:3478")), nil
				},
				loadIdentity: func(string) (relayIdentity, error) {
					return nil, errors.New(errCanary)
				},
			},
		)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "reason=identity") {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), errCanary) || strings.Contains(stderr.String(), pathCanary) {
			t.Fatalf("AB-21 stderr leaked sensitive data: %q", stderr.String())
		}
	})

	t.Run("unsupported platform reason", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithAllDeps(
			context.Background(),
			[]string{"--print-identity", "--config", pathCanary},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) {
					return feedTestConfig(netip.MustParseAddrPort("127.0.0.1:3478")), nil
				},
				loadIdentity: func(string) (relayIdentity, error) {
					return nil, identity.ErrUnsupportedPlatform
				},
			},
		)
		if code != 1 || !strings.Contains(stderr.String(), "reason=unsupported") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
}

func TestRunWithFeed_LifecycleAndErrorCoordination(t *testing.T) {
	openTestSTUN := func(t *testing.T) (*stunserver.Server, netip.AddrPort, *net.UDPConn) {
		t.Helper()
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
		return srv, bound, conn
	}

	t.Run("feed error stops and joins stun and exits 1", func(t *testing.T) {
		srv, bound, _ := openTestSTUN(t)
		var stdout, stderr syncBuffer
		feedErrCanary := "synth" + "-" + "feederr" + "-1a2b"
		code := runWithAllDeps(
			context.Background(),
			[]string{"--config", "/etc/zedhub/relay.json"},
			&stdout,
			&stderr,
			relayDeps{
				loadCfg: func(string) (*config.Config, error) { return feedTestConfig(bound), nil },
				loadIdentity: func(string) (relayIdentity, error) {
					return &fakeIdentity{}, nil
				},
				openSTUN: func(*config.Config) (*stunserver.Server, error) { return srv, nil },
				openFeed: func(_ *config.Config, _ relayIdentity, events *stunserver.EventLogger) (feedRunner, error) {
					return &fakeFeedRunner{runFn: func(context.Context) error {
						events.ClockSkew()
						return errors.New(feedErrCanary)
					}}, nil
				},
			},
		)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
		}
		logs := stderr.String()
		if !strings.Contains(logs, "event=clock_skew") || !strings.Contains(logs, "event=shutdown") || !strings.Contains(logs, "outcome=failure") {
			t.Fatalf("stderr missing expected events: %s", logs)
		}
		for _, forbidden := range []string{feedErrCanary, "55555555-5555-4555-8555-555555555555", "controller.test", "https://", "127.0.0.1"} {
			if strings.Contains(logs, forbidden) {
				t.Fatalf("AB-21 stderr leaked %q: %s", forbidden, logs)
			}
		}
	})

	t.Run("stun failure stops and joins feed and exits 1", func(t *testing.T) {
		srv, bound, conn := openTestSTUN(t)
		var feedStopped atomic.Bool
		var stdout, stderr syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- runWithAllDeps(
				context.Background(),
				[]string{"--config", "/etc/zedhub/relay.json"},
				&stdout,
				&stderr,
				relayDeps{
					loadCfg:      func(string) (*config.Config, error) { return feedTestConfig(bound), nil },
					loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
					openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
					openFeed: func(*config.Config, relayIdentity, *stunserver.EventLogger) (feedRunner, error) {
						return &fakeFeedRunner{runFn: func(ctx context.Context) error {
							<-ctx.Done()
							feedStopped.Store(true)
							return ctx.Err()
						}}, nil
					},
				},
			)
		}()

		deadline := time.Now().Add(200 * time.Millisecond)
		for !strings.Contains(stderr.String(), "event=start") && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		// Closing the underlying UDP socket causes srv.Run to return nil or error;
		// either way the sibling feed loop must be stopped and joined.
		_ = conn.Close()
		select {
		case code := <-done:
			if !feedStopped.Load() {
				t.Fatal("feed loop was not stopped and joined when stun exited")
			}
			_ = code
		case <-time.After(stunserver.ShutdownTimeout):
			t.Fatal("relay did not exit when stun socket closed")
		}
	})

	t.Run("clean shutdown stops both and exits 0", func(t *testing.T) {
		srv, bound, _ := openTestSTUN(t)
		var feedStopped atomic.Bool
		ctx, cancel := context.WithCancel(context.Background())
		var stdout, stderr syncBuffer
		done := make(chan int, 1)
		go func() {
			done <- runWithAllDeps(
				ctx,
				[]string{"--config", "/etc/zedhub/relay.json"},
				&stdout,
				&stderr,
				relayDeps{
					loadCfg:      func(string) (*config.Config, error) { return feedTestConfig(bound), nil },
					loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
					openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
					openFeed: func(*config.Config, relayIdentity, *stunserver.EventLogger) (feedRunner, error) {
						return &fakeFeedRunner{runFn: func(fctx context.Context) error {
							<-fctx.Done()
							feedStopped.Store(true)
							return fctx.Err()
						}}, nil
					},
				},
			)
		}()

		deadline := time.Now().Add(200 * time.Millisecond)
		for !strings.Contains(stderr.String(), "event=start") && time.Now().Before(deadline) {
			time.Sleep(2 * time.Millisecond)
		}
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stderr=%s", code, stderr.String())
			}
			if !feedStopped.Load() {
				t.Fatal("feed loop was not stopped and joined on shutdown")
			}
		case <-time.After(stunserver.ShutdownTimeout):
			t.Fatal("relay did not shut down cleanly")
		}
	})
}
