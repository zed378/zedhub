package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/config"
	"github.com/zed378/zedhub/internal/relay/feed"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
	"github.com/zed378/zedhub/internal/stun"
)

type fakeMetricsServer struct {
	run    func(context.Context) error
	closed atomic.Bool
}

func (s *fakeMetricsServer) Run(ctx context.Context) error { return s.run(ctx) }
func (s *fakeMetricsServer) Close() error                  { s.closed.Store(true); return nil }

func TestCertificateExpiryUsesServedLeaf(t *testing.T) {
	first, second := loopbackCert(t, 1), loopbackCert(t, 2)
	var expiry certificateExpiry
	for _, leaf := range []*x509.Certificate{nil, first.Leaf, second.Leaf} {
		cert := first
		cert.Leaf = leaf
		expiry.store(cert)
		if expiry.get().Unix() != first.Leaf.NotAfter.Unix() {
			t.Fatal("expiry did not use the served certificate")
		}
	}
}

func TestAB21_MetricsBindFailureCleansStartup(t *testing.T) {
	srv, bound, conn := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	r := &fakeRelay{}
	var out, log bytes.Buffer
	cfg := relayConfig(bound)
	cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return cfg, nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		loadCert:     func(string, string) (tls.Certificate, error) { return tls.Certificate{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openRelay:    func(forward.Config) (relayServer, error) { return r, nil },
		openMetrics: func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error) {
			if log.Len() != 0 {
				t.Fatal("listen event preceded metrics bind")
			}
			return nil, errors.New("synthetic-token-and-address")
		},
	}
	if code := runWithAllDeps(t.Context(), []string{"--config", "synthetic"}, &out, &log, deps); code != 1 {
		t.Fatal("bind failure accepted")
	}
	if !r.closed || !errors.Is(conn.SetDeadline(time.Now()), net.ErrClosed) {
		t.Fatal("listeners leaked")
	}
	if strings.Count(log.String(), "event=") != 1 || !strings.Contains(log.String(), "outcome=failure reason=listen") || strings.Contains(log.String(), "synthetic") || strings.Contains(log.String(), "127.0.0.1") {
		t.Fatal("unsafe or extra bind diagnostic")
	}
}

func TestMetricsClosedOnFeedStartupFailure(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	cfg := feedTestConfig(bound)
	cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
	m := &fakeMetricsServer{}
	var out, log bytes.Buffer
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return cfg, nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openMetrics:  func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error) { return m, nil },
		openFeed:     func(feed.Config) (feedRunner, error) { return nil, errors.New("synthetic") },
	}
	if code := runWithAllDeps(t.Context(), []string{"--config", "synthetic"}, &out, &log, deps); code != 1 || !m.closed.Load() {
		t.Fatal("metrics leaked on feed failure")
	}
}

func TestAB21_MetricsLaterFailureDoesNotStopWorkers(t *testing.T) {
	for _, mode := range []string{"stun", "feed", "forward"} {
		t.Run(mode, func(t *testing.T) {
			srv, bound, _ := openTestSTUN(t)
			defer func() { _ = srv.Close() }()
			cfg := feedTestConfig(bound)
			if mode == "stun" {
				cfg.Feed = nil
			}
			if mode == "forward" {
				cfg = relayConfig(bound)
			}
			cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var out, log syncBuffer
			m := &fakeMetricsServer{run: func(context.Context) error { return errors.New("synthetic-token-127.0.0.1") }}
			deps := relayDeps{
				loadCfg:      func(string) (*config.Config, error) { return cfg, nil },
				loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
				loadCert:     func(string, string) (tls.Certificate, error) { return tls.Certificate{}, nil },
				openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
				openRelay: func(forward.Config) (relayServer, error) {
					return &fakeRelay{run: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
				},
				openFeed: func(feed.Config) (feedRunner, error) {
					return &fakeFeedRunner{runFn: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
				},
				openMetrics: func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error) { return m, nil },
			}
			done := make(chan int, 1)
			go func() { done <- runWithAllDeps(ctx, []string{"--config", "synthetic"}, &out, &log, deps) }()
			defer func() {
				cancel()
				select {
				case code := <-done:
					if code != 0 {
						t.Error("metrics failure changed exit status")
					}
				case <-time.After(time.Second):
					t.Error("workers not joined")
				}
			}()
			waitMetricEvent(t, ctx, &log, "outcome=failure reason=listen")
			select {
			case <-done:
				t.Fatal("metrics failure stopped service")
			default:
			}
			if strings.Count(log.String(), "outcome=failure") != 1 || strings.Contains(log.String(), "synthetic") || strings.Contains(log.String(), "127.0.0.1") {
				t.Fatal("unsafe or repeated runtime diagnostic")
			}
		})
	}
}

func TestAB21_MetricsRealBindFailure(t *testing.T) {
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	srv, bound, conn := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	cfg := &config.Config{STUNListen: []netip.AddrPort{bound}, MetricsListen: busy.Addr().(*net.TCPAddr).AddrPort()}
	var out, log bytes.Buffer
	deps := relayDeps{
		loadCfg:  func(string) (*config.Config, error) { return cfg, nil },
		openSTUN: func(*config.Config) (*stunserver.Server, error) { return srv, nil },
	}
	if code := runWithAllDeps(t.Context(), []string{"--config", "synthetic"}, &out, &log, deps); code != 1 {
		t.Fatal("occupied port accepted")
	}
	if strings.Count(log.String(), "event=") != 1 || !strings.Contains(log.String(), "event=listen outcome=failure reason=listen") || strings.Contains(log.String(), "127.0.0.1") {
		t.Fatal("unsafe bind diagnostic")
	}
	if !errors.Is(conn.SetDeadline(time.Now()), net.ErrClosed) {
		t.Fatal("STUN leaked")
	}
}

func TestAB05_MetricsSlowCollectorDoesNotDelayShutdown(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	cfg := feedTestConfig(bound)
	cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var out, log syncBuffer
	var addr string
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return cfg, nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openMetrics: func(ctx context.Context, _ netip.AddrPort, r *metrics.Registry, refresh func()) (metricsServer, error) {
			s, err := metrics.Listen(ctx, netip.MustParseAddrPort("127.0.0.1:0"), r, refresh)
			if err == nil {
				addr = s.Addr().String()
			}
			return s, err
		},
		openFeed: func(feed.Config) (feedRunner, error) {
			return &fakeFeedRunner{runFn: func(ctx context.Context) error {
				<-ctx.Done()
				c, err := net.DialTimeout("tcp4", addr, 200*time.Millisecond)
				if err == nil {
					_ = c.Close()
					t.Error("metrics still listening when workers stop")
				}
				return ctx.Err()
			}}, nil
		},
	}
	done := make(chan int, 1)
	go func() { done <- runWithAllDeps(ctx, []string{"--config", "synthetic"}, &out, &log, deps) }()
	defer func() {
		cancel()
		select {
		case code := <-done:
			if code != 0 {
				t.Error("slow collector changed shutdown status")
			}
			if strings.Contains(log.String(), "outcome=failure") {
				t.Error("normal metrics close logged as failure")
			}
		case <-time.After(time.Second):
			t.Error("collector delayed worker join")
		}
	}()
	waitMetricEvent(t, ctx, &log, "event=start outcome=success")
	text := scrapeMetricsText(t, ctx, addr)
	if !strings.Contains(text, "zedhub_stun_requests_total") || !strings.Contains(text, "zedhub_relay_state_fresh 0\n") || strings.Contains(text, "zedhub_relay_connections_active") || strings.Contains(text, "zedhub_relay_certificate_expiry_seconds") {
		t.Fatal("wrong feed-only catalog")
	}
	slow, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slow.Close() }()
	if err := slow.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(slow, "GET /metrics HTTP/1.1\r\nHost:"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(scrapeMetricsText(t, ctx, addr), "zedhub_process_goroutines") {
		t.Fatal("slow collector blocked another scrape")
	}
	tx, err := stun.NewTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	request := stun.AppendRequest(nil, tx, false)
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(bound))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	var response [1024]byte
	if _, err := conn.Read(response[:]); err != nil {
		t.Fatal("slow collector blocked STUN")
	}
	cancel()
	var b [1]byte
	if _, err := slow.Read(b[:]); err == nil {
		t.Fatal("slow collector not closed")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("slow collector waited for its deadline")
	}
}

func TestMetricsDisabledDoesNotOpen(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, log bytes.Buffer
	deps := relayDeps{
		loadCfg:  func(string) (*config.Config, error) { return &config.Config{STUNListen: []netip.AddrPort{bound}}, nil },
		openSTUN: func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openMetrics: func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error) {
			t.Error("disabled metrics opened")
			return nil, metrics.ErrListen
		},
	}
	if code := runWithAllDeps(ctx, []string{"--config", "synthetic"}, &out, &log, deps); code != 0 {
		t.Fatal("disabled metrics affected start")
	}
}

func TestMetricsParentDeadlineIsGraceful(t *testing.T) {
	srv, bound, _ := openTestSTUN(t)
	defer func() { _ = srv.Close() }()
	cfg := feedTestConfig(bound)
	cfg.MetricsListen = netip.MustParseAddrPort("127.0.0.1:9100")
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	m := &fakeMetricsServer{run: func(ctx context.Context) error { <-ctx.Done(); return nil }}
	var out, log bytes.Buffer
	deps := relayDeps{
		loadCfg:      func(string) (*config.Config, error) { return cfg, nil },
		loadIdentity: func(string) (relayIdentity, error) { return &fakeIdentity{}, nil },
		openSTUN:     func(*config.Config) (*stunserver.Server, error) { return srv, nil },
		openFeed: func(feed.Config) (feedRunner, error) {
			return &fakeFeedRunner{runFn: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}, nil
		},
		openMetrics: func(context.Context, netip.AddrPort, *metrics.Registry, func()) (metricsServer, error) { return m, nil },
	}
	if code := runWithAllDeps(ctx, []string{"--config", "synthetic"}, &out, &log, deps); code != 0 {
		t.Fatal("parent deadline turned into service failure")
	}
	if !m.closed.Load() || !strings.Contains(log.String(), "event=shutdown outcome=success") {
		t.Fatal("deadline did not close metrics gracefully")
	}
}

func waitMetricEvent(t *testing.T, ctx context.Context, log *syncBuffer, event string) {
	t.Helper()
	for !strings.Contains(log.String(), event) {
		select {
		case <-ctx.Done():
			t.Fatal("event not observed")
		case <-time.After(time.Millisecond):
		}
	}
}

func scrapeMetricsText(t *testing.T, ctx context.Context, addr string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second}
	defer c.CloseIdleConnections()
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || r.StatusCode != http.StatusOK {
		t.Fatal("scrape failed")
	}
	return string(b)
}
