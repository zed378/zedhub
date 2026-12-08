package abuse

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// chanListener lets multiple sequential servers reuse one bound TCP port without
// TIME_WAIT races during controller-churn tests.
type chanListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c, ok := <-l.conns:
		if !ok {
			return nil, net.ErrClosed
		}
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

func (l *chanListener) handoff(c net.Conn) bool {
	select {
	case <-l.closed:
		return false
	case l.conns <- c:
		return true
	}
}

type churnRouter struct {
	ln   net.Listener
	mu   sync.Mutex
	mode func(net.Conn)
	wg   sync.WaitGroup
}

func startChurnRouter(t *testing.T) *churnRouter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &churnRouter{
		ln: ln,
		mode: func(c net.Conn) {
			_ = c.Close()
		},
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			fn := r.mode
			r.mu.Unlock()
			r.wg.Add(1)
			go func(conn net.Conn) {
				defer r.wg.Done()
				fn(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		r.wg.Wait()
	})
	return r
}

func (r *churnRouter) Addr() string { return r.ln.Addr().String() }

func (r *churnRouter) SetHandler(fn func(net.Conn)) {
	r.mu.Lock()
	r.mode = fn
	r.mu.Unlock()
}

func (r *churnRouter) SetDown() {
	r.SetHandler(func(c net.Conn) {
		_ = c.Close()
	})
}

func (r *churnRouter) SetTarget(l *chanListener) {
	r.SetHandler(func(c net.Conn) {
		if !l.handoff(c) {
			_ = c.Close()
		}
	})
}

func stopAndDrain(cancel context.CancelFunc, done <-chan error) {
	cancel()
	err := <-done
	_ = err
}

func TestAB05_Agent_ReconnectBackoffAndSingleStreamUnderControllerChurn(t *testing.T) {
	pki := newSyntheticPKI(t, "127.0.0.1")
	router := startChurnRouter(t)
	auth := newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)

	var activeStreams atomic.Int32
	var maxActiveStreams atomic.Int32
	recordStreamOpen := func() func() {
		cur := activeStreams.Add(1)
		for {
			prev := maxActiveStreams.Load()
			if cur <= prev || maxActiveStreams.CompareAndSwap(prev, cur) {
				break
			}
		}
		return func() {
			activeStreams.Add(-1)
		}
	}

	snapCh := make(chan *controlv1.NetmapEnvelope, 8)
	netmap := &mockAgentNetmap{ch: snapCh}

	type backoffEvent struct {
		attempt int
		delay   time.Duration
	}
	var backoffMu sync.Mutex
	var backoffs []backoffEvent
	backoffSignal := make(chan backoffEvent, 32)
	allowNextAttempt := make(chan struct{}, 8)

	var cli *agentctl.Client
	var err error
	cli, err = agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL:     "https://" + router.Addr(),
		RootCAs:           pki.caPool,
		DialTimeout:       2 * time.Second,
		HandshakeDeadline: 2 * time.Second,
		Authenticator:     auth,
		NetmapHandler:     netmap,
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			st := cli.Status()
			ev := backoffEvent{attempt: st.ConsecutiveFails - 1, delay: d}
			backoffMu.Lock()
			backoffs = append(backoffs, ev)
			backoffMu.Unlock()
			select {
			case backoffSignal <- ev:
			default:
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-allowNextAttempt:
				return nil
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- cli.Run(runCtx)
	}()

	// Phase 1: Observe 8 consecutive outage backoff delays and verify full-jitter
	// ADR-046 bounds [0, min(60s, 1s * 2^attempt)] up through the 60s ceiling.
	for i := 0; i < 8; i++ {
		select {
		case ev := <-backoffSignal:
			if ev.attempt != i {
				stopAndDrain(cancelRun, runDone)
				t.Fatalf("outage backoff attempt = %d, want %d", ev.attempt, i)
			}
			maxCap := controlproto.ReconnectBackoffInitial << minInt(i, 6)
			if maxCap > controlproto.ReconnectBackoffMax {
				maxCap = controlproto.ReconnectBackoffMax
			}
			if ev.delay < 0 || ev.delay > maxCap {
				stopAndDrain(cancelRun, runDone)
				t.Fatalf("outage backoff delay(%d) = %v outside [0, %v]", i, ev.delay, maxCap)
			}
			if i < 7 {
				allowNextAttempt <- struct{}{}
			}
		case <-time.After(5 * time.Second):
			stopAndDrain(cancelRun, runDone)
			t.Fatalf("timed out waiting for outage backoff #%d", i)
		}
	}

	// Phase 2: Bring controller #1 online; verify healthy snapshot and single-stream lock.
	cl1 := newChanListener(router.ln.Addr())
	srv1, err := transport.NewServer(transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(sCtx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				done := recordStreamOpen()
				defer done()
				if err := sender.Send(makeValidSnapshot(session.NetworkID, session.NodeID, 1)); err != nil {
					return err
				}
				<-sCtx.Done()
				return nil
			},
		},
	})
	if err != nil {
		stopAndDrain(cancelRun, runDone)
		t.Fatal(err)
	}
	srv1Ctx, cancelSrv1 := context.WithCancel(context.Background())
	srv1Done := make(chan error, 1)
	go func() { srv1Done <- srv1.Serve(srv1Ctx, cl1) }()
	t.Cleanup(func() {
		cancelSrv1()
		sCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer sCancel()
		_ = srv1.Shutdown(sCtx)
		_ = cl1.Close()
		if err := <-srv1Done; err != nil {
			t.Errorf("srv1 Serve: %v", err)
		}
	})

	router.SetTarget(cl1)
	allowNextAttempt <- struct{}{}

	select {
	case env := <-snapCh:
		if env.GetHistoryEpoch() != 1 || env.GetSeq() != 1 {
			stopAndDrain(cancelRun, runDone)
			t.Fatalf("unexpected first snapshot: epoch=%d seq=%d", env.GetHistoryEpoch(), env.GetSeq())
		}
	case <-time.After(5 * time.Second):
		stopAndDrain(cancelRun, runDone)
		t.Fatal("timed out waiting for first healthy snapshot")
	}

	// Single-stream guarantee: concurrent Run or DialAndRunOnce must fail closed.
	if err := cli.Run(context.Background()); !errors.Is(err, agentctl.ErrClientAlreadyRunning) {
		stopAndDrain(cancelRun, runDone)
		t.Fatalf("concurrent Run err = %v, want ErrClientAlreadyRunning", err)
	}
	if err := cli.DialAndRunOnce(context.Background()); !errors.Is(err, agentctl.ErrClientAlreadyRunning) {
		stopAndDrain(cancelRun, runDone)
		t.Fatalf("concurrent DialAndRunOnce err = %v, want ErrClientAlreadyRunning", err)
	}

	// Phase 3: Churn controller #1 -> revoke stream, drop to down, verify attempt reset to 0.
	router.SetDown()
	srv1.Registry().RevokeNodeStream(abCtrlNodeUUID)

	select {
	case ev := <-backoffSignal:
		if ev.attempt != 0 {
			stopAndDrain(cancelRun, runDone)
			t.Fatalf("attempt after healthy stream = %d, want reset to 0", ev.attempt)
		}
		if ev.delay < 0 || ev.delay > controlproto.ReconnectBackoffInitial {
			stopAndDrain(cancelRun, runDone)
			t.Fatalf("post-healthy delay = %v outside [0, %v]", ev.delay, controlproto.ReconnectBackoffInitial)
		}
	case <-time.After(5 * time.Second):
		stopAndDrain(cancelRun, runDone)
		t.Fatal("timed out waiting for post-revoke backoff")
	}

	// Bring controller #2 online with a new history_epoch and verify clean reconnect.
	cl2 := newChanListener(router.ln.Addr())
	srv2, err := transport.NewServer(transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer: &mockNetmapStreamer{
			onSubscribe: func(sCtx context.Context, session *transport.AuthenticatedSession, sender *transport.SubscriberSender) error {
				done := recordStreamOpen()
				defer done()
				env := makeValidSnapshot(session.NetworkID, session.NodeID, 1)
				env.HistoryEpoch = 2
				if err := sender.Send(env); err != nil {
					return err
				}
				<-sCtx.Done()
				return nil
			},
		},
	})
	if err != nil {
		stopAndDrain(cancelRun, runDone)
		t.Fatal(err)
	}
	srv2Ctx, cancelSrv2 := context.WithCancel(context.Background())
	srv2Done := make(chan error, 1)
	go func() { srv2Done <- srv2.Serve(srv2Ctx, cl2) }()
	t.Cleanup(func() {
		cancelSrv2()
		sCtx, sCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer sCancel()
		_ = srv2.Shutdown(sCtx)
		_ = cl2.Close()
		if err := <-srv2Done; err != nil {
			t.Errorf("srv2 Serve: %v", err)
		}
	})

	router.SetTarget(cl2)
	allowNextAttempt <- struct{}{}

	select {
	case env := <-snapCh:
		if env.GetHistoryEpoch() != 2 {
			stopAndDrain(cancelRun, runDone)
			t.Fatalf("reconnect snapshot history_epoch = %d, want 2", env.GetHistoryEpoch())
		}
	case <-time.After(5 * time.Second):
		stopAndDrain(cancelRun, runDone)
		t.Fatal("timed out waiting for reconnect snapshot from server #2")
	}

	cancelRun()
	if err := <-runDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run exit err = %v, want context.Canceled", err)
	}
	if cli.Status().State != agentctl.StateStopped {
		t.Fatalf("final client state = %s, want stopped", cli.Status().State)
	}
	if got := maxActiveStreams.Load(); got != 1 {
		t.Fatalf("max concurrent active streams = %d, want 1", got)
	}

	// Phase 4: Verify real default timer cancellation stops Run promptly while in StateBackoff.
	inBackoff := make(chan struct{})
	var signalled atomic.Bool
	realTimerCli, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + router.Addr(),
		RootCAs:       pki.caPool,
		DialTimeout:   500 * time.Millisecond,
		Authenticator: auth,
		NetmapHandler: &mockAgentNetmap{},
		StateObserver: func(st agentctl.ClientStatus) {
			if st.State == agentctl.StateBackoff && signalled.CompareAndSwap(false, true) {
				close(inBackoff)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	router.SetDown()
	rtCtx, rtCancel := context.WithCancel(context.Background())
	rtDone := make(chan error, 1)
	go func() { rtDone <- realTimerCli.Run(rtCtx) }()
	select {
	case <-inBackoff:
	case <-time.After(3 * time.Second):
		stopAndDrain(rtCancel, rtDone)
		t.Fatal("real-timer client never entered StateBackoff")
	}
	rtCancel()
	select {
	case err := <-rtDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("real-timer Run err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("real-timer Run did not cancel promptly during backoff")
	}
}

type trackingAuth struct {
	inner     *mockAgentAuth
	signCalls atomic.Int32
}

func (a *trackingAuth) PrepareChallenge(ctx context.Context, ver controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return a.inner.PrepareChallenge(ctx, ver)
}

func (a *trackingAuth) SignChallenge(ctx context.Context, ver controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	a.signCalls.Add(1)
	return a.inner.SignChallenge(ctx, ver, ch)
}

func (a *trackingAuth) OnAuthenticated(ctx context.Context, m *controlv1.ControllerMessage) error {
	return a.inner.OnAuthenticated(ctx, m)
}

type trackingNetmap struct {
	calls atomic.Int32
}

func (n *trackingNetmap) BuildSubscribeRequest(context.Context, controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	return &controlv1.SubscribeNetmapRequest{ProtocolMajor: 1, ProtocolMinor: 0}, nil
}

func (n *trackingNetmap) HandleNetmap(context.Context, *controlv1.NetmapEnvelope) error {
	n.calls.Add(1)
	return nil
}

type scriptDowngradeServer struct {
	controlv1.UnimplementedControlServiceServer
	mode string
}

func (s *scriptDowngradeServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	_, _ = stream.Recv()
	switch s.mode {
	case "bad-version":
		return stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Hello{
				Hello: &controlv1.VersionHelloResponse{SelectedMajor: 2, SelectedMinor: 0},
			},
		})
	case "early-netmap":
		return stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{
				Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1),
			},
		})
	default:
		return status.Error(codes.FailedPrecondition, "unexpected test mode")
	}
}

func TestAB10_Agent_NoFallbackUnderControllerChurnAndDowngrade(t *testing.T) {
	pki := newSyntheticPKI(t, "127.0.0.1")

	startScriptedTLSServer := func(t *testing.T, tlsCfg *tls.Config, mode string) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		gs := grpc.NewServer(
			grpc.Creds(credentials.NewTLS(tlsCfg)),
			grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
		)
		controlv1.RegisterControlServiceServer(gs, &scriptDowngradeServer{mode: mode})
		go func() { _ = gs.Serve(ln) }()
		t.Cleanup(func() {
			gs.Stop()
			_ = ln.Close()
		})
		return ln.Addr().String()
	}

	// Plaintext HTTP/1.1 listener.
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plainSrv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		ReadHeaderTimeout: time.Second,
	}
	go func() { _ = plainSrv.Serve(plainLn) }()
	t.Cleanup(func() { _ = plainSrv.Close(); _ = plainLn.Close() })

	// TLS 1.2 max-version listener.
	tls12Addr := startScriptedTLSServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12, // #nosec G402 -- deliberate TLS 1.2 downgrade test server (AB-10)
		Certificates: []tls.Certificate{pki.serverCert},
		NextProtos:   []string{"h2"},
	}, "bad-version")

	// TLS 1.3 listener refusing h2 ALPN (http/1.1 only).
	noH2Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aErr := noH2Ln.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				defer func() { _ = raw.Close() }()
				tc := tls.Server(raw, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					MaxVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{pki.serverCert},
					NextProtos:   []string{"http/1.1"},
				})
				_ = tc.Handshake()
			}(c)
		}
	}()
	t.Cleanup(func() { _ = noH2Ln.Close() })

	untrustedAddr := startScriptedTLSServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.untrusted},
		NextProtos:   []string{"h2"},
	}, "bad-version")

	badVerAddr := startScriptedTLSServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.serverCert},
		NextProtos:   []string{"h2"},
	}, "bad-version")

	earlyNetmapAddr := startScriptedTLSServer(t, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.serverCert},
		NextProtos:   []string{"h2"},
	}, "early-netmap")

	cases := []struct {
		name string
		addr string
	}{
		{"plaintext-http", plainLn.Addr().String()},
		{"tls12-downgrade", tls12Addr},
		{"alpn-http11-downgrade", noH2Ln.Addr().String()},
		{"untrusted-ca", untrustedAddr},
		{"unsupported-version-hello", badVerAddr},
		{"early-netmap-before-auth", earlyNetmapAddr},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth := &trackingAuth{inner: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)}
			nm := &trackingNetmap{}
			var attempts atomic.Int32
			var sawConnected atomic.Bool

			cli, err := agentctl.NewClient(agentctl.ClientConfig{
				ControllerURL:     "https://" + tc.addr,
				RootCAs:           pki.caPool,
				DialTimeout:       time.Second,
				HandshakeDeadline: time.Second,
				Authenticator:     auth,
				NetmapHandler:     nm,
				StateObserver: func(st agentctl.ClientStatus) {
					if st.State == agentctl.StateConnected {
						sawConnected.Store(true)
					}
				},
				WaitBackoff: func(ctx context.Context, _ time.Duration) error {
					if attempts.Add(1) >= 2 {
						return context.Canceled
					}
					return ctx.Err()
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := cli.Run(ctx); err == nil {
				t.Fatalf("%s: expected fail-closed exit, got nil", tc.name)
			}
			if sawConnected.Load() || auth.signCalls.Load() != 0 || nm.calls.Load() != 0 {
				t.Fatalf("%s: fallback occurred (connected=%v sign=%d netmap=%d)", tc.name, sawConnected.Load(), auth.signCalls.Load(), nm.calls.Load())
			}
		})
	}

	// Explicit proxy failure must NEVER fall back to a directly reachable controller.
	directChal := newMockChallengeHandler(abCtrlNodeUUID)
	_, directCtrlLn := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: directChal,
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	refuseProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aErr := refuseProxyLn.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				defer func() { _ = raw.Close() }()
				br := bufio.NewReader(raw)
				for {
					line, rErr := br.ReadString('\n')
					if rErr != nil || line == "\r\n" {
						break
					}
				}
				_, _ = raw.Write([]byte("HTTP/1.1 407 Proxy Auth Required\r\n\r\n"))
			}(c)
		}
	}()
	t.Cleanup(func() { _ = refuseProxyLn.Close() })

	proxyCfg, err := agentctl.ParseProxyConfig([]byte(`{"url":"http://`+refuseProxyLn.Addr().String()+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	authProxy := &trackingAuth{inner: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID)}
	nmProxy := &trackingNetmap{}
	cliProxy, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + directCtrlLn.Addr().String(),
		RootCAs:       pki.caPool,
		Proxy:         proxyCfg,
		DialTimeout:   time.Second,
		Authenticator: authProxy,
		NetmapHandler: nmProxy,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliProxy.DialAndRunOnce(context.Background()); err == nil {
		t.Fatal("proxy failure succeeded unexpectedly")
	}
	if authProxy.signCalls.Load() != 0 || nmProxy.calls.Load() != 0 || directChal.issueCalls.Load() != 0 {
		t.Fatalf("proxy failure fell back to direct controller (sign=%d netmap=%d issue=%d)", authProxy.signCalls.Load(), nmProxy.calls.Load(), directChal.issueCalls.Load())
	}
}

func TestAB05_AB10_ControlTransport_UntrustedClientHeadersIgnoredAndStripped(t *testing.T) {
	pki := newSyntheticPKI(t, "origin.internal")

	// Part 1: DirectTCP controller ignores client-supplied CF-Connecting-IP / X-Forwarded-For / X-Real-IP
	// and agentctl.Client strips outgoing caller metadata before Connect.
	var directObserved []string
	var directMu sync.Mutex
	_, directLn := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{pki.serverCert},
		SourceAttribution: transport.SourceAttributionDirectTCP,
		ChallengeHandler: &sourceCapturingChallengeHandler{
			inner: newMockChallengeHandler(abCtrlNodeUUID),
			onIssue: func(in transport.IssueChallengeInput) {
				directMu.Lock()
				if in.HasSource {
					directObserved = append(directObserved, in.TrustedSource.String())
				} else {
					directObserved = append(directObserved, "none")
				}
				directMu.Unlock()
			},
		},
		NetmapStreamer: &mockNetmapStreamer{},
	})

	// Agent client with polluted caller context connects over DirectTCP.
	snapCh := make(chan *controlv1.NetmapEnvelope, 1)
	agentCtx, cancelAgent := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"cf-connecting-ip", "203.0.113.77",
		"x-forwarded-for", "198.51.100.44",
		"x-real-ip", "192.0.2.55",
		"forwarded", "for=192.0.2.55",
		"authorization", "Bearer "+"SYNTHETIC_SECRET_hdr",
	)), 3*time.Second)
	defer cancelAgent()

	cli, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://127.0.0.1:" + portOf(t, directLn.Addr().String()),
		RootCAs:       pki.caPool,
		DialTimeout:   2 * time.Second,
		Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID),
		NetmapHandler: &mockAgentNetmap{ch: snapCh},
	})
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- cli.DialAndRunOnce(agentCtx) }()
	select {
	case <-snapCh:
	case err := <-errCh:
		t.Fatalf("agent client failed: %v", err)
	case <-agentCtx.Done():
		t.Fatal("timed out waiting for snapshot")
	}
	stopAndDrain(cancelAgent, errCh)

	// Also verify hostile raw client sending spoofed headers to DirectTCP still resolves to 127.0.0.1.
	_, rawDirectClient := dialABControlClient(t, directLn.Addr().String(), pki.caPool, "127.0.0.1")
	spoofCtx, cancelSpoof := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		"cf-connecting-ip", "203.0.113.77",
		"x-forwarded-for", "198.51.100.44",
		"x-real-ip", "192.0.2.55",
	)), 3*time.Second)
	defer cancelSpoof()
	stRaw, err := rawDirectClient.Connect(spoofCtx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stRaw.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
		Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
	}})
	_, _ = stRaw.Recv()
	_ = stRaw.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
		ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: make([]byte, 32),
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        abCtrlNetUUID,
			NodeId:           abCtrlNodeUUID,
		},
	}})
	_, _ = stRaw.Recv()
	_ = stRaw.CloseSend()

	directMu.Lock()
	for i, got := range directObserved {
		if got != "127.0.0.1" {
			directMu.Unlock()
			t.Fatalf("DirectTCP call #%d trusted spoofed header IP %q, want 127.0.0.1", i, got)
		}
	}
	if len(directObserved) != 2 {
		directMu.Unlock()
		t.Fatalf("expected 2 DirectTCP calls, got %d", len(directObserved))
	}
	directMu.Unlock()

	// Part 2: CloudflareMTLS origin rejects multi-value, malformed, or alternative forwarding headers.
	var cfObserved []string
	var cfMu sync.Mutex
	_, cfLn := startABServer(t, transport.ServerConfig{
		Certificates:           []tls.Certificate{pki.serverCert},
		OriginMTLS:             true,
		OriginClientCAs:        pki.caPool,
		AllowedTunnelCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		MandatoryTunnelPath:    true,
		CloudflareOverwritesIP: true,
		SourceAttribution:      transport.SourceAttributionCloudflareMTLS,
		ChallengeHandler: &sourceCapturingChallengeHandler{
			inner: newMockChallengeHandler(abCtrlNodeUUID),
			onIssue: func(in transport.IssueChallengeInput) {
				cfMu.Lock()
				if in.HasSource {
					cfObserved = append(cfObserved, in.TrustedSource.String())
				} else {
					cfObserved = append(cfObserved, "none")
				}
				cfMu.Unlock()
			},
		},
		NetmapStreamer: &mockNetmapStreamer{},
	})
	cfCC, err := grpc.NewClient(
		"passthrough:///"+cfLn.Addr().String(),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			ServerName:   "origin.internal",
			NextProtos:   []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(controlproto.BoundedCodec{}),
			grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
			grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cfCC.Close() }()
	cfClient := controlv1.NewControlServiceClient(cfCC)

	untrustedMD := []metadata.MD{
		metadata.Pairs("cf-connecting-ip", "203.0.113.10", "cf-connecting-ip", "198.51.100.20"),
		metadata.Pairs("cf-connecting-ip", "203.0.113.10, 198.51.100.20"),
		metadata.Pairs("cf-connecting-ip", "203.0.113.10:443"),
		metadata.Pairs("cf-connecting-ip", "fe80::1%eth0"),
		metadata.Pairs("x-forwarded-for", "203.0.113.10", "x-real-ip", "203.0.113.10"),
	}
	for _, md := range untrustedMD {
		cCtx, cCancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), md), 3*time.Second)
		st, err := cfClient.Connect(cCtx)
		if err != nil {
			cCancel()
			t.Fatal(err)
		}
		_ = st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1},
		}})
		_, _ = st.Recv()
		_ = st.Send(&controlv1.AgentMessage{Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: make([]byte, 32),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        abCtrlNetUUID,
				NodeId:           abCtrlNodeUUID,
			},
		}})
		_, _ = st.Recv()
		_ = st.CloseSend()
		cCancel()
	}

	cfMu.Lock()
	for i, got := range cfObserved {
		if got != "none" {
			cfMu.Unlock()
			t.Fatalf("CloudflareMTLS untrusted header case #%d attributed source %q, want none", i, got)
		}
	}
	if len(cfObserved) != len(untrustedMD) {
		cfMu.Unlock()
		t.Fatalf("expected %d CloudflareMTLS calls, got %d", len(untrustedMD), len(cfObserved))
	}
	cfMu.Unlock()
}

type ab21HostileServer struct {
	controlv1.UnimplementedControlServiceServer
	errMsg string
}

func (s *ab21HostileServer) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	_ = stream.SetHeader(metadata.Pairs(
		"location", "https://evil.example",
		"x-leaked", s.errMsg,
	))
	_, _ = stream.Recv()
	return status.Error(codes.PermissionDenied, s.errMsg)
}

func TestAB21_Agent_ControlClientDiagnosticsRedactAllSecrets(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pak, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	const canaryPass = "SYNTHETIC_SECRET_ab21_reconnect_pass"
	creds, err := agentctl.NewBasicProxyCredentials("ab21-reconnect-user", canaryPass)
	if err != nil {
		t.Fatal(err)
	}

	pki := newSyntheticPKI(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	hostileSecretMsg := "SYNTHETIC_SECRET_srv_msg " + pak.WireValue() + " Basic dXNlcjpwYXNz\r\nforged_line"
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{pki.serverCert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &ab21HostileServer{errMsg: hostileSecretMsg})
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()

	enrollAuth, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   pak,
		ControllerID: "controller.test",
		NetworkID:    abCtrlNetUUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	machAuth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    abCtrlNetUUID,
		NodeID:       abCtrlNodeUUID,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyCfg, err := agentctl.ParseProxyConfig([]byte(`{"url":"http://127.0.0.1:1","credentialsFile":"/etc/zedhub/proxy.creds"}`), creds)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	cfg := agentctl.ClientConfig{
		ControllerURL: "https://" + ln.Addr().String(),
		RootCAs:       pki.caPool,
		DialTimeout:   time.Second,
		Authenticator: enrollAuth,
		NetmapHandler: &mockAgentNetmap{},
		StateObserver: func(st agentctl.ClientStatus) {
			logger.Info("state", "status", st)
		},
	}
	cli, err := agentctl.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Capture error from hostile server during Run.
	var runErrs []string
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	runErr := cli.DialAndRunOnce(ctx)
	if runErr == nil {
		t.Fatal("expected error from hostile server")
	}
	runErrs = append(runErrs, runErr.Error())

	// Also capture error from failed proxy client and invalid URL parser.
	cliProxyFail, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://controller.test:443",
		Proxy:         proxyCfg,
		DialTimeout:   500 * time.Millisecond,
		Authenticator: machAuth,
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pErr := cliProxyFail.DialAndRunOnce(ctx); pErr != nil {
		runErrs = append(runErrs, pErr.Error())
	} else {
		t.Fatal("expected proxy failure")
	}
	if _, uErr := agentctl.ParseControllerURL("https://ab21-reconnect-user:" + canaryPass + "@controller.test"); uErr != nil {
		runErrs = append(runErrs, uErr.Error())
	}

	// Also verify local seam errors containing secrets or CRLF are sanitized by Client.
	_, seamLn := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		ChallengeHandler: newMockChallengeHandler(abCtrlNodeUUID),
		NetmapStreamer:   &mockNetmapStreamer{},
	})
	leakyCli, err := agentctl.NewClient(agentctl.ClientConfig{
		ControllerURL: "https://" + seamLn.Addr().String(),
		RootCAs:       pki.caPool,
		DialTimeout:   time.Second,
		Authenticator: &leakyErrorAuth{err: errors.New("SYNTHETIC_SECRET_local_auth " + pak.WireValue() + "\r\nforged_line")},
		NetmapHandler: &mockAgentNetmap{},
	})
	if err != nil {
		t.Fatal(err)
	}
	lErr := leakyCli.DialAndRunOnce(ctx)
	if lErr == nil || !strings.Contains(lErr.Error(), "prepare challenge:") {
		t.Fatalf("expected prepare challenge error from local seam, got %v", lErr)
	}
	runErrs = append(runErrs, lErr.Error())

	for _, e := range runErrs {
		if strings.ContainsAny(e, "\r\n") {
			t.Fatalf("error string contains raw newline/CR control characters: %q", e)
		}
	}

	logger.Error("control failure",
		"client", cli,
		"proxy_client", cliProxyFail,
		"config", cfg,
		"enroll", enrollAuth,
		"machine", machAuth,
		"proxy", proxyCfg,
		"creds", creds,
		"errs", runErrs,
	)

	combined := strings.Join(append(runErrs,
		fmt.Sprint(cli),
		fmt.Sprintf("%+v", cli),
		fmt.Sprintf("%#v", cli),
		fmt.Sprint(cfg),
		fmt.Sprintf("%+v", cfg),
		fmt.Sprintf("%#v", cfg),
		fmt.Sprintf("%+v", cli.Status()),
		logBuf.String(),
	), "\n")

	pub := id.PublicKeys()
	_ = pub
	for _, forbidden := range []string{
		canaryPass,
		"ab21-reconnect-user",
		pak.WireValue(),
		"zhpa_",
		"dXNlcjpwYXNz",
		"SYNTHETIC_SECRET_",
		hex.EncodeToString(bytes.Repeat([]byte{0x41}, 32)),
		base64.StdEncoding.EncodeToString([]byte(canaryPass)),
	} {
		if strings.Contains(combined, forbidden) {
			t.Fatalf("diagnostic output leaked forbidden value %q", forbidden)
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(combined)); err != nil {
		t.Fatalf("secret scanner flagged control client diagnostics: %v", err)
	}
}

type leakyErrorAuth struct {
	err error
}

func (a *leakyErrorAuth) PrepareChallenge(context.Context, controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error) {
	return nil, a.err
}

func (a *leakyErrorAuth) SignChallenge(context.Context, controlproto.ProtocolVersion, *controlv1.MachineChallenge) (*controlv1.AgentMessage, error) {
	return nil, a.err
}

func (a *leakyErrorAuth) OnAuthenticated(context.Context, *controlv1.ControllerMessage) error {
	return a.err
}
