package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/certfile"
	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

type fakeRelay struct {
	run             func(context.Context) error
	closed, updated bool
}

func (r *fakeRelay) Run(ctx context.Context) error   { return r.run(ctx) }
func (r *fakeRelay) Close() error                    { r.closed = true; return nil }
func (r *fakeRelay) OnStateUpdate()                  { r.updated = true }
func (r *fakeRelay) ReloadTLS(tls.Certificate) error { return forward.ErrInvalidCertificate }
func (r *fakeRelay) Stats() forward.Stats            { return forward.Stats{} }

func relayConfig(bound netip.AddrPort) *config.Config {
	cfg := feedTestConfig(bound)
	cfg.Relay = &config.RelayConfig{
		Listen:      []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")},
		TLSCertFile: "/synthetic/cert",
		TLSKeyFile:  "/synthetic/key",
	}
	return cfg
}

func TestAB21_RelayStartupAndJoin(t *testing.T) {
	for _, tc := range []struct{ fail, order, event string }{
		{"identity", "ci", "start outcome=failure reason=identity"},
		{"cert", "cit", "relay_listen outcome=failure reason=custody"},
		{"stun", "cits", "listen outcome=failure reason=listen"},
		{"relay", "citsr", "relay_listen outcome=failure reason=listen"},
		{"feed", "citsrf", "start outcome=failure reason=feed"},
		{"run", "citsrf", "shutdown outcome=failure reason=failure"},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			srv, bound, conn := openTestSTUN(t)
			defer func() { _ = srv.Close() }()
			cfg := relayConfig(bound)
			var out, log bytes.Buffer
			var order string
			raw := errors.New("synthetic-" + "canary")
			var shared *relaytoken.Verifier
			var joined bool
			r := &fakeRelay{run: func(context.Context) error { return raw }}
			deps := relayDeps{
				loadCfg: func(string) (*config.Config, error) { order += "c"; return cfg, nil },
				loadIdentity: func(string) (relayIdentity, error) {
					order += "i"
					if tc.fail == "identity" {
						return nil, raw
					}
					return &fakeIdentity{}, nil
				},
				loadCert: func(cert, key string) (tls.Certificate, error) {
					order += "t"
					if cert != cfg.Relay.TLSCertFile || key != cfg.Relay.TLSKeyFile {
						t.Fatal("wrong TLS files")
					}
					if tc.fail == "cert" {
						return tls.Certificate{}, errors.Join(raw, certfile.ErrInvalidCustody)
					}
					return tls.Certificate{}, nil
				},
				openSTUN: func(*config.Config) (*stunserver.Server, error) {
					order += "s"
					if tc.fail == "stun" {
						return nil, raw
					}
					return srv, nil
				},
				openRelay: func(c forward.Config) (relayServer, error) {
					order += "r"
					if !slices.Equal(c.Addrs, cfg.Relay.Listen) || c.RelayID != cfg.Feed.RelayID || c.Verifier == nil {
						t.Fatal("incorrect relay configuration")
					}
					shared = c.Verifier
					if tc.fail == "relay" {
						return nil, raw
					}
					return r, nil
				},
				openFeed: func(c feed.Config) (feedRunner, error) {
					order += "f"
					if c.Verifier != shared || c.OnStateUpdate == nil || log.Len() != 0 {
						t.Fatal("feed wiring or premature startup event")
					}
					if tc.fail == "feed" {
						return nil, raw
					}
					return &fakeFeedRunner{runFn: func(ctx context.Context) error {
						c.OnStateUpdate()
						if !r.updated {
							t.Error("state update deferred")
						}
						<-ctx.Done()
						joined = true
						return ctx.Err()
					}}, nil
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			code := runWithAllDeps(ctx, []string{"--config", "/synthetic/config"}, &out, &log, deps)
			if code != 1 || out.Len() != 0 || order != tc.order || !strings.Contains(log.String(), "event="+tc.event) || strings.Count(log.String(), "outcome=failure") != 1 {
				t.Fatalf("code=%d order=%s logs=%s", code, order, log.String())
			}
			if tc.fail != "run" && strings.Count(log.String(), "event=") != 1 {
				t.Fatal("extra startup event")
			}
			if tc.fail == "run" && (!joined || ctx.Err() != nil) {
				t.Fatal("feed not canceled and joined")
			}
			if tc.fail == "feed" && !r.closed {
				t.Fatal("listener left open")
			}
			if strings.Contains(order, "r") && !errors.Is(conn.SetDeadline(time.Now()), net.ErrClosed) {
				t.Fatal("STUN left open")
			}
			for _, s := range []string{raw.Error(), "127.0.0.1", cfg.Feed.RelayID, "/synthetic/", cfg.Feed.ControllerID} {
				if strings.Contains(log.String(), s) {
					t.Fatal("untrusted diagnostic")
				}
			}
		})
	}
}

func TestFeedFailureJoinsInFlightReload(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	trigger := make(chan os.Signal, 1)
	trigger <- os.Interrupt
	loading := make(chan struct{})
	stopping := make(chan struct{})
	release := make(chan struct{})
	first := true
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return relayConfig(bound), nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		reload:       trigger,
		loadCert: func(string, string) (tls.Certificate, error) {
			if first {
				first = false
				return tls.Certificate{}, nil
			}
			close(loading)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return tls.Certificate{}, certfile.ErrReadFailed
		},
		openRelay: func(forward.Config) (relayServer, error) {
			return &fakeRelay{run: func(runCtx context.Context) error {
				<-runCtx.Done()
				close(stopping)
				return runCtx.Err()
			}}, nil
		},
		openFeed: func(feed.Config) (feedRunner, error) {
			return &fakeFeedRunner{runFn: func(runCtx context.Context) error {
				select {
				case <-loading:
					return errors.New("synthetic-" + "feed")
				case <-runCtx.Done():
					return runCtx.Err()
				}
			}}, nil
		},
	}
	var out, log syncBuffer
	done := make(chan int, 1)
	go func() { done <- runWithAllDeps(ctx, []string{"--config", "/synthetic/config"}, &out, &log, deps) }()
	select {
	case <-stopping:
	case <-ctx.Done():
		t.Fatal("feed failure did not stop listener")
	}
	close(release)
	select {
	case code := <-done:
		text := log.String()
		reload := strings.Index(text, "event=tls_reload outcome=failure reason=read")
		if code != 1 || reload < 0 || strings.Index(text, "event=shutdown outcome=failure reason=failure") < reload || strings.Contains(text, "synthetic") {
			t.Fatalf("exit %d, unexpected reload/shutdown order: %s", code, text)
		}
	case <-ctx.Done():
		t.Fatal("reload did not finish")
	}
}

func TestFeedExitJoinsPendingReload(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	trigger := make(chan os.Signal, 1)
	trigger <- os.Interrupt
	reading := make(chan struct{})
	stopped := make(chan struct{})
	var out, log syncBuffer
	loads := 0
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return relayConfig(bound), nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		reload:       trigger,
		loadCert: func(string, string) (tls.Certificate, error) {
			loads++
			if loads == 1 {
				return tls.Certificate{}, nil
			}
			if loads == 2 {
				trigger <- os.Interrupt
				close(reading)
				select {
				case <-stopped:
				case <-ctx.Done():
					t.Error("listener did not stop during reload")
				}
			}
			return tls.Certificate{}, certfile.ErrReadFailed
		},
		openRelay: func(forward.Config) (relayServer, error) {
			return &fakeRelay{run: func(runCtx context.Context) error {
				<-runCtx.Done()
				close(stopped)
				return runCtx.Err()
			}}, nil
		},
		openFeed: func(feed.Config) (feedRunner, error) {
			return &fakeFeedRunner{runFn: func(runCtx context.Context) error {
				select {
				case <-reading:
					return errors.New("synthetic-" + "feed")
				case <-runCtx.Done():
					return runCtx.Err()
				}
			}}, nil
		},
	}
	code := runWithAllDeps(ctx, []string{"--config", "synthetic"}, &out, &log, deps)
	lines := log.String()
	reload := strings.Index(lines, "event=tls_reload outcome=failure reason=read")
	shutdown := strings.Index(lines, "event=shutdown outcome=failure reason=failure")
	if code != 1 || ctx.Err() != nil || loads != 2 || reload < 0 || shutdown < reload || out.String() != "" {
		t.Fatalf("exit=%d loads=%d logs=%s", code, loads, lines)
	}
}

func TestRelayStateTransitions(t *testing.T) {
	now := time.Now()
	v := relaytoken.NewVerifier(relaytoken.WithMonotonicClock(func() time.Time { return now }))
	var log bytes.Buffer
	check := freshnessCheck(v, stunserver.NewEventLogger(&log))
	check()
	cfg := feedTestConfig(netip.AddrPort{})
	update := func(rev uint64) {
		t.Helper()
		if err := v.SetState(relaytoken.State{RelayID: cfg.Feed.RelayID, ControllerID: cfg.Feed.ControllerID, Revision: rev}); err != nil {
			t.Fatal(err)
		}
		check()
		check()
	}
	update(1)
	now = now.Add(relaytoken.MaxStateAge)
	check()
	if log.Len() != 0 {
		t.Fatal("initial or periodic event")
	}
	now = now.Add(time.Nanosecond)
	check()
	check()
	update(2)
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "event=relay_state outcome=failure reason=state_stale") || !strings.HasSuffix(lines[1], "event=relay_state outcome=success reason=none") {
		t.Fatalf("transitions: %s", log.String())
	}
}

func TestAB21_ReloadReasons(t *testing.T) {
	for err, want := range map[error]string{
		certfile.ErrUnsupported:            "unsupported",
		certfile.ErrInvalidPath:            "custody",
		certfile.ErrInvalidCustody:         "custody",
		certfile.ErrReadFailed:             "read",
		certfile.ErrInvalidPEM:             "pem",
		certfile.ErrInvalidCert:            "cert",
		certfile.ErrInvalidKey:             "key",
		certfile.ErrKeyMismatch:            "mismatch",
		errors.New("synthetic-" + "error"): "failure",
	} {
		if got := reloadReason(errors.Join(err, errors.New("synthetic-"+"canary"))); got != want {
			t.Errorf("got %s want %s", got, want)
		}
	}
}

func loopbackCert(t *testing.T, serial int64) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(serial) * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestAB21_RelayTLSReloadAndShutdown(t *testing.T) {
	first, second := loopbackCert(t, 1), loopbackCert(t, 2)
	roots := x509.NewCertPool()
	roots.AddCert(first.Leaf)
	roots.AddCert(second.Leaf)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	trigger := make(chan os.Signal, 1)
	var log, out syncBuffer
	loads := 0
	metricsAddr := make(chan string, 1)
	deps := relayDeps{
		loadCfg: func(string) (*config.Config, error) {
			cfg := relayConfig(bound)
			cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
			return cfg, nil
		},
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		loadCert: func(string, string) (tls.Certificate, error) {
			loads++
			switch loads {
			case 1:
				return first, nil
			case 2:
				return tls.Certificate{}, errors.Join(certfile.ErrKeyMismatch, errors.New("synthetic-"+"canary"))
			case 3:
				return tls.Certificate{}, nil
			}
			return second, nil
		},
		openSTUN: func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openMetrics: func(ctx context.Context, _ netip.AddrPort, r *metrics.Registry, refresh func()) (metricsServer, error) {
			s, err := metrics.Listen(ctx, netip.MustParseAddrPort("127.0.0.1:0"), r, refresh)
			if err == nil {
				metricsAddr <- s.Addr().String()
			}
			return s, err
		},
		openRelay: func(c forward.Config) (relayServer, error) { c.Addrs = nil; c.Listener = ln; return forward.Open(c) },
		openFeed: func(feed.Config) (feedRunner, error) {
			return &fakeFeedRunner{runFn: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
		},
		reload: trigger,
	}
	done := make(chan int, 1)
	go func() { done <- runWithAllDeps(ctx, []string{"--config", "/synthetic/config"}, &out, &log, deps) }()
	defer func() {
		cancel()
		select {
		case code := <-done:
			if code != 0 || !strings.Contains(log.String(), "event=shutdown outcome=success") {
				t.Errorf("exit %d: %s", code, log.String())
			}
		case <-time.After(500 * time.Millisecond):
			t.Error("shutdown did not join")
		}
	}()
	wait := func(event string) {
		t.Helper()
		for !strings.Contains(log.String(), event) {
			select {
			case <-ctx.Done():
				t.Fatalf("missing %s: %s", event, log.String())
			case <-time.After(time.Millisecond):
			}
		}
	}
	handshake := func(want tls.Certificate) {
		t.Helper()
		dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{relayproto.RelayALPN}}}
		conn, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		state := conn.(*tls.Conn).ConnectionState()
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != relayproto.RelayALPN || !state.PeerCertificates[0].Equal(want.Leaf) {
			t.Fatal("unexpected TLS handshake")
		}
	}
	wait("event=start outcome=success")
	var addr string
	select {
	case addr = <-metricsAddr:
	case <-ctx.Done():
		t.Fatal("metrics not opened")
	}
	checkExpiry := func(want tls.Certificate) {
		t.Helper()
		if !strings.Contains(scrapeMetricsText(t, ctx, addr), "zedhub_relay_certificate_expiry_seconds "+strconv.FormatFloat(float64(want.Leaf.NotAfter.Unix()), 'g', -1, 64)+"\n") {
			t.Fatal("expiry does not match certificate in use")
		}
	}
	handshake(first)
	checkExpiry(first)
	for _, tc := range []struct {
		event string
		want  tls.Certificate
	}{{"failure reason=mismatch", first}, {"failure reason=tls", first}, {"success reason=none", second}} {
		select {
		case trigger <- os.Interrupt:
		case <-ctx.Done():
			t.Fatal("reload blocked")
		}
		wait("event=tls_reload outcome=" + tc.event)
		handshake(tc.want)
		checkExpiry(tc.want)
	}
	logs := log.String()
	if out.String() != "" || strings.Count(logs, "event=tls_reload") != 3 || strings.Count(logs, "event=relay_listen outcome=success") != 1 || strings.Contains(logs, "canary") || strings.Contains(logs, "/synthetic") || strings.Contains(logs, "127.0.0.1") || strings.Contains(logs, "event=relay_state") {
		t.Fatalf("unexpected output: %s", logs)
	}
}
