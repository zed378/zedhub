package control

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func startLoopbackController(t *testing.T, handler func(int, controllerStream) error) (string, *tls.Config, net.Listener) {
	t.Helper()
	cert, pool := testSelfSignedServerCert(t, "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var seq atomic.Int32
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodecV2(controlproto.BoundedCodec{}),
	)
	controlv1.RegisterControlServiceServer(gs, &compatMockServer{handler: func(stream controllerStream) error {
		n := int(seq.Add(1))
		return handler(n, stream)
	}})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = gs.Serve(ln)
	}()
	t.Cleanup(func() {
		gs.Stop()
		wg.Wait()
	})
	_ = pool
	return "https://" + ln.Addr().String(), &tls.Config{RootCAs: pool}, ln
}

func TestNetworkChanged_SafeBeforeStartAfterStopAndNil(t *testing.T) {
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://127.0.0.1:1",
		DialTimeout:   50 * time.Millisecond,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	// Before Run starts: safe, callback not invoked.
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		calls.Add(1)
		return true
	})
	// Nil predicate: safe.
	cli.NetworkChanged(nil)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_ = cli.Run(ctx)

	// After Run exits: safe, callback not invoked.
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		calls.Add(1)
		return true
	})
	if got := calls.Load(); got != 0 {
		t.Fatalf("affected called %d times with no connection, want 0", got)
	}
}

func TestNetworkChanged_AffectedClosesAndReconnectsWithRandomDelay(t *testing.T) {
	url, tlsCfg, _ := startLoopbackController(t, func(n int, stream controllerStream) error {
		if err := doHandshakeAndSubscribe(stream, 1); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})

	connected := make(chan int, 4)
	var snapCount atomic.Int32
	backoffCalls := make(chan time.Duration, 8)
	releaseDelay := make(chan struct{})
	var attemptObs atomic.Int32

	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       tlsCfg.RootCAs,
		DialTimeout:   2 * time.Second,
		Authenticator: stubAuthOK{},
		NetmapHandler: &signalNetmapHandler{onEnv: func(env *controlv1.NetmapEnvelope) {
			if env.GetSnapshot() != nil {
				connected <- int(snapCount.Add(1))
			}
		}},
		AttemptObserver: func(err error) {
			attemptObs.Add(1)
		},
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			backoffCalls <- d
			select {
			case <-releaseDelay:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.roamJitter = func(capDur time.Duration) time.Duration {
		if capDur != time.Second {
			t.Errorf("roamJitter cap = %v, want 1s", capDur)
		}
		return 321 * time.Millisecond
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-releaseDelay:
		default:
			close(releaseDelay)
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	if got := receive(t, connected, "first snapshot"); got != 1 {
		t.Fatalf("first snapshot seq = %d, want 1", got)
	}

	var gotLocal, gotRemote net.Addr
	var affectedCalls atomic.Int32
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		// Calling Status must not deadlock: no client lock may be held here.
		_ = cli.Status()
		gotLocal, gotRemote = local, remote
		affectedCalls.Add(1)
		return true
	})

	if affectedCalls.Load() != 1 {
		t.Fatalf("affected calls = %d, want 1", affectedCalls.Load())
	}
	if gotLocal == nil || gotRemote == nil {
		t.Fatalf("affected received nil addr: local=%v remote=%v", gotLocal, gotRemote)
	}
	if gotRemote.String() != cli.Endpoint().Authority() {
		t.Fatalf("affected remote addr mismatch (expected controller TCP addr)")
	}

	// Wait for the random delay backoff; must be 321ms (from roamJitter, within [0, 1s]).
	delay := receive(t, backoffCalls, "roam delay")
	if delay != 321*time.Millisecond {
		t.Fatalf("roam delay = %v, want 321ms", delay)
	}

	// A second NetworkChanged during the pending delay must not cut it short or add an attempt.
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return true
	})
	select {
	case extra := <-backoffCalls:
		t.Fatalf("unexpected extra backoff/attempt during pending delay: %v", extra)
	case <-connected:
		t.Fatal("reconnected before pending random delay ended")
	default:
	}

	close(releaseDelay)
	if got := receive(t, connected, "second snapshot"); got != 2 {
		t.Fatalf("second snapshot seq = %d, want 2", got)
	}
	if attemptObs.Load() == 0 {
		t.Fatal("AttemptObserver was not notified of the aborted attempt")
	}
}

func TestNetworkChanged_UnaffectedLeavesConnectionOpen(t *testing.T) {
	deltaSent := make(chan struct{})
	connCount := make(chan int, 4)
	url, tlsCfg, _ := startLoopbackController(t, func(n int, stream controllerStream) error {
		connCount <- n
		if err := doHandshakeAndSubscribe(stream, 1); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		<-deltaSent
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testDeltaEnvelope(1, 1, 2)},
		}); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})

	snapSeen := make(chan struct{}, 1)
	deltaSeen := make(chan struct{}, 1)
	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       tlsCfg.RootCAs,
		DialTimeout:   2 * time.Second,
		Authenticator: stubAuthOK{},
		NetmapHandler: &signalNetmapHandler{onEnv: func(env *controlv1.NetmapEnvelope) {
			if env.GetSnapshot() != nil {
				snapSeen <- struct{}{}
			}
			if env.GetDelta() != nil {
				deltaSeen <- struct{}{}
			}
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	receive(t, snapSeen, "snapshot")
	if n := receive(t, connCount, "conn 1"); n != 1 {
		t.Fatalf("conn = %d, want 1", n)
	}

	var called atomic.Int32
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		_ = cli.Status()
		called.Add(1)
		return false
	})
	if called.Load() != 1 {
		t.Fatalf("affected called %d times, want 1", called.Load())
	}

	close(deltaSent)
	receive(t, deltaSeen, "delta on unaffected connection")
	select {
	case n := <-connCount:
		t.Fatalf("unaffected connection reconnected (conn %d)", n)
	default:
	}
}

func TestNetworkChanged_BackoffShortenedAndAttemptReset(t *testing.T) {
	// Closed listener guarantees fast dial failures with no external network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	type waitEvent struct {
		delay   time.Duration
		started chan struct{}
		release chan struct{}
		woken   chan struct{}
	}
	waits := make(chan *waitEvent, 8)
	var mu sync.Mutex
	var events []*waitEvent
	waitIdx := 0

	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://" + closedAddr,
		DialTimeout:   500 * time.Millisecond,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			idx := waitIdx
			waitIdx++
			mu.Unlock()
			ev := &waitEvent{
				delay:   d,
				started: make(chan struct{}),
				release: make(chan struct{}),
				woken:   make(chan struct{}),
			}
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			waits <- ev
			close(ev.started)
			// Let the first 4 backoff waits pass immediately so attempt counter grows.
			if idx < 4 {
				return nil
			}
			select {
			case <-ev.release:
				return nil
			case <-ctx.Done():
				close(ev.woken)
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.roamJitter = func(capDur time.Duration) time.Duration {
		return 250 * time.Millisecond
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		mu.Lock()
		for _, ev := range events {
			select {
			case <-ev.release:
			default:
				close(ev.release)
			}
		}
		mu.Unlock()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	// Advance through 4 failed attempts so we enter the 5th backoff (attempt=5).
	var fifth *waitEvent
	for i := range 5 {
		ev := receive(t, waits, "backoff wait")
		if i == 4 {
			fifth = ev
		}
	}
	<-fifth.started
	if got := cli.Status().ConsecutiveFails; got != 5 {
		t.Fatalf("ConsecutiveFails before NetworkChanged = %d, want 5", got)
	}

	var affectedCalls atomic.Int32
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return true
	})
	if affectedCalls.Load() != 0 {
		t.Fatalf("affected called %d times during backoff with no conn, want 0", affectedCalls.Load())
	}

	// Fifth long backoff must be interrupted promptly.
	receive(t, fifth.woken, "fifth backoff interrupted")

	// Next wait must be the random roam delay (250ms).
	roamWait := receive(t, waits, "roam delay wait")
	<-roamWait.started
	if roamWait.delay != 250*time.Millisecond {
		t.Fatalf("roam delay = %v, want 250ms", roamWait.delay)
	}

	// Second NetworkChanged during the pending roam delay must not interrupt it.
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return true
	})
	select {
	case <-roamWait.woken:
		t.Fatal("second NetworkChanged canceled the pending roam delay")
	case extra := <-waits:
		t.Fatalf("unexpected extra wait during pending roam delay: %v", extra.delay)
	default:
	}

	close(roamWait.release)
	// Next failed attempt after roam must use reset attempt counter (0 -> <= ReconnectBackoffInitial).
	afterRoam := receive(t, waits, "backoff after roam")
	if afterRoam.delay > controlproto.ReconnectBackoffInitial {
		t.Fatalf("backoff after roam = %v, want <= %v (attempt reset)", afterRoam.delay, controlproto.ReconnectBackoffInitial)
	}
	if got := cli.Status().ConsecutiveFails; got != 1 {
		t.Fatalf("ConsecutiveFails after roam = %d, want 1", got)
	}
}

func TestNetworkChanged_AbortsDialBeforeSocketExists(t *testing.T) {
	cli, err := NewClient(ClientConfig{
		ControllerURL: "https://127.0.0.1:1",
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	att := cli.beginAttempt(cancel)
	defer cli.finishAttempt(att)

	var affectedCalls atomic.Int32
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return false
	})
	if affectedCalls.Load() != 0 {
		t.Fatalf("affected called %d times before socket exists, want 0", affectedCalls.Load())
	}
	if !cli.attemptWasReset(att) {
		t.Fatal("attempt before socket exists was not marked reset")
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("attempt context err = %v, want context.Canceled", ctx.Err())
	}
}

func TestNetworkChanged_ProxyUsesProxyAddrsAndNoDirectFallback(t *testing.T) {
	// Real loopback controller that must never receive a direct connection.
	ctrlURL, tlsCfg, _ := startLoopbackController(t, func(n int, stream controllerStream) error {
		if err := doHandshakeAndSubscribe(stream, 1); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		<-stream.Context().Done()
		return stream.Context().Err()
	})
	ctrlEP, err := ParseControllerURL(ctrlURL)
	if err != nil {
		t.Fatal(err)
	}

	// Real loopback HTTP CONNECT proxy. On connection 1, pause before sending
	// 200 OK so NetworkChanged tests aborting a dial/handshake in progress.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxyLn.Close() }()

	firstProxyAccepted := make(chan struct{})
	firstProxyClosed := make(chan struct{})
	secondProxyConnected := make(chan struct{}, 1)
	var proxySeq atomic.Int32
	var proxyWG sync.WaitGroup
	proxyWG.Add(1)
	go func() {
		defer proxyWG.Done()
		for {
			pc, err := proxyLn.Accept()
			if err != nil {
				return
			}
			n := proxySeq.Add(1)
			proxyWG.Add(1)
			go func() {
				defer proxyWG.Done()
				defer func() { _ = pc.Close() }()
				buf := make([]byte, 1024)
				if _, err := pc.Read(buf); err != nil {
					return
				}
				if n == 1 {
					close(firstProxyAccepted)
					_, _ = io.Copy(io.Discard, pc)
					close(firstProxyClosed)
					return
				}
				target, err := net.DialTimeout("tcp", ctrlEP.Authority(), 2*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = target.Close() }()
				if _, err := io.WriteString(pc, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				select {
				case secondProxyConnected <- struct{}{}:
				default:
				}
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(target, pc)
					_ = target.Close()
					close(done)
				}()
				_, _ = io.Copy(pc, target)
				_ = pc.Close()
				<-done
			}()
		}
	}()
	t.Cleanup(func() {
		_ = proxyLn.Close()
		proxyWG.Wait()
	})

	proxyCfg, err := ParseProxyConfig([]byte(`{"url":"http://`+proxyLn.Addr().String()+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}

	snapSeen := make(chan struct{}, 2)
	releaseDelay := make(chan struct{})
	backoffSeen := make(chan time.Duration, 4)
	cli, err := NewClient(ClientConfig{
		ControllerURL: ctrlURL,
		RootCAs:       tlsCfg.RootCAs,
		Proxy:         proxyCfg,
		DialTimeout:   5 * time.Second,
		Authenticator: stubAuthOK{},
		NetmapHandler: &signalNetmapHandler{onEnv: func(env *controlv1.NetmapEnvelope) {
			if env.GetSnapshot() != nil {
				snapSeen <- struct{}{}
			}
		}},
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			backoffSeen <- d
			select {
			case <-releaseDelay:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.roamJitter = func(time.Duration) time.Duration { return 100 * time.Millisecond }

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-releaseDelay:
		default:
			close(releaseDelay)
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	receive(t, firstProxyAccepted, "first proxy CONNECT")

	var gotRemote net.Addr
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		_ = cli.Status()
		gotRemote = remote
		return true
	})
	if gotRemote == nil || gotRemote.String() != proxyLn.Addr().String() {
		t.Fatalf("affected remote addr mismatch (expected proxy TCP addr, not controller)")
	}

	receive(t, firstProxyClosed, "first proxy socket closed")
	if d := receive(t, backoffSeen, "roam delay after proxy abort"); d != 100*time.Millisecond {
		t.Fatalf("roam delay = %v, want 100ms", d)
	}
	close(releaseDelay)

	// Reconnect must go through the proxy (AB-10: no direct fallback).
	receive(t, secondProxyConnected, "second proxy connection")
	receive(t, snapSeen, "snapshot via proxy")
}

func TestNetworkChanged_AuthRefusalBackoffNotShortened(t *testing.T) {
	url, tlsCfg, _ := startLoopbackController(t, func(n int, stream controllerStream) error {
		return status.Error(codes.Unauthenticated, "revoked")
	})

	waitStarted := make(chan struct{}, 4)
	waitCanceled := make(chan struct{}, 4)
	release := make(chan struct{})
	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       tlsCfg.RootCAs,
		DialTimeout:   2 * time.Second,
		Authenticator: noopAuthenticator{},
		NetmapHandler: noopNetmapHandler{},
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			select {
			case waitStarted <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				select {
				case waitCanceled <- struct{}{}:
				default:
				}
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		close(release)
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	receive(t, waitStarted, "auth refusal backoff started")
	cli.NetworkChanged(func(local, remote net.Addr) bool {
		return true
	})

	select {
	case <-waitCanceled:
		t.Fatal("NetworkChanged shortened authentication refusal backoff")
	default:
	}
}

func TestKeepaliveSilenceLimit_TimingWithSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fired atomic.Int32
		w := newSilenceWatchdog(keepaliveSilenceLimit, nil, func() {
			fired.Add(1)
		})
		defer w.stopAndWait()

		time.Sleep(keepaliveSilenceLimit - time.Millisecond)
		synctest.Wait()
		if fired.Load() != 0 {
			t.Fatalf("silence watchdog fired early at %v", keepaliveSilenceLimit-time.Millisecond)
		}

		// Any valid controller message resets the 90 s timer.
		w.reset()
		synctest.Wait()
		time.Sleep(keepaliveSilenceLimit - time.Millisecond)
		synctest.Wait()
		if fired.Load() != 0 {
			t.Fatalf("silence watchdog fired early after reset")
		}

		time.Sleep(time.Millisecond)
		synctest.Wait()
		if fired.Load() != 1 {
			t.Fatalf("silence watchdog fired = %d, want 1", fired.Load())
		}
	})
}

type fakeSilenceTimer struct {
	limit  time.Duration
	ch     chan time.Time
	resets atomic.Int32
	stops  atomic.Int32
}

func (f *fakeSilenceTimer) C() <-chan time.Time { return f.ch }
func (f *fakeSilenceTimer) Reset(d time.Duration) bool {
	f.resets.Add(1)
	return true
}
func (f *fakeSilenceTimer) Stop() bool {
	f.stops.Add(1)
	return true
}

func TestKeepaliveSilenceLimit_OnlyAfterFirstKeepaliveAndResetsOnAnyMessage(t *testing.T) {
	if keepaliveSilenceLimit != 90*time.Second {
		t.Fatalf("keepaliveSilenceLimit = %v, want 90s", keepaliveSilenceLimit)
	}

	sendCh := make(chan *controlv1.ControllerMessage, 8)
	url, tlsCfg, _ := startLoopbackController(t, func(n int, stream controllerStream) error {
		if err := doHandshakeAndSubscribe(stream, 1); err != nil {
			return err
		}
		if err := stream.Send(&controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_Netmap{Netmap: testSnapshotEnvelope(1, 1, nil, [32]byte{1})},
		}); err != nil {
			return err
		}
		if n > 1 {
			<-stream.Context().Done()
			return stream.Context().Err()
		}
		for {
			select {
			case msg := <-sendCh:
				if err := stream.Send(msg); err != nil {
					return err
				}
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
	})

	envSeen := make(chan int, 8)
	var envCount atomic.Int32
	timerCreated := make(chan *fakeSilenceTimer, 4)
	observed := make(chan error, 4)
	backoffSeen := make(chan time.Duration, 4)
	releaseBackoff := make(chan struct{})

	cli, err := NewClient(ClientConfig{
		ControllerURL: url,
		RootCAs:       tlsCfg.RootCAs,
		DialTimeout:   2 * time.Second,
		Authenticator: stubAuthOK{},
		NetmapHandler: &signalNetmapHandler{onEnv: func(env *controlv1.NetmapEnvelope) {
			envSeen <- int(envCount.Add(1))
		}},
		AttemptObserver: func(err error) {
			observed <- err
		},
		WaitBackoff: func(ctx context.Context, d time.Duration) error {
			backoffSeen <- d
			select {
			case <-releaseBackoff:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.newSilenceTimer = func(d time.Duration) silenceTimer {
		ft := &fakeSilenceTimer{limit: d, ch: make(chan time.Time, 1)}
		timerCreated <- ft
		return ft
	}
	cli.roamJitter = func(time.Duration) time.Duration {
		t.Error("silence reconnect must use normal backoff, not roam delay")
		return 10 * time.Millisecond
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-releaseBackoff:
		default:
			close(releaseBackoff)
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("run ended with %v", err)
		}
	})

	// Snapshot arrives: no Keepalive yet -> no silence timer armed (older controllers).
	receive(t, envSeen, "snapshot")
	// Send a delta (non-Keepalive): still no silence timer armed.
	sendCh <- &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: testDeltaEnvelope(1, 1, 2)},
	}
	receive(t, envSeen, "delta before keepalive")
	select {
	case <-timerCreated:
		t.Fatal("silence timer armed before first Keepalive")
	default:
	}

	// Send first Keepalive: silence timer must be armed with 90s.
	sendCh <- &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}},
	}
	ft := receive(t, timerCreated, "silence timer armed")
	if ft.limit != 90*time.Second {
		t.Fatalf("silence timer limit = %v, want 90s", ft.limit)
	}

	// Send another message (non-Keepalive delta): timer must reset.
	sendCh <- &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: testDeltaEnvelope(1, 2, 3)},
	}
	receive(t, envSeen, "delta after keepalive")
	if ft.resets.Load() == 0 {
		t.Fatal("silence timer was not reset on subsequent controller message")
	}

	// Trigger silence timeout.
	ft.ch <- time.Now()
	err = receive(t, observed, "AttemptObserver after silence")
	if !errors.Is(err, errKeepaliveSilence) {
		t.Fatalf("observed err = %v, want errKeepaliveSilence", err)
	}
	if got := AttemptCategory(err); got != "keepalive_silence" {
		t.Fatalf("AttemptCategory = %q, want keepalive_silence", got)
	}
	if ft.stops.Load() == 0 {
		t.Fatal("silence timer was not stopped on teardown")
	}

	// Normal backoff proceeds and reconnects cleanly.
	_ = receive(t, backoffSeen, "normal backoff after silence")
	close(releaseBackoff)
	receive(t, envSeen, "snapshot after reconnect")
}
