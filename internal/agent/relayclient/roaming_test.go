package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestNetworkChanged_SafeBeforeFirstConnAndAfterClose(t *testing.T) {
	signer := newTestProofSigner(t, 0xC1)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
	})
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	c.NetworkChanged(func(local, remote net.Addr) bool {
		calls.Add(1)
		return true
	})
	c.NetworkChanged(nil)
	c.Close()
	c.NetworkChanged(func(local, remote net.Addr) bool {
		calls.Add(1)
		return true
	})
	if got := calls.Load(); got != 0 {
		t.Fatalf("affected called %d times with no sessions, want 0", got)
	}
}

func TestNetworkChanged_AffectedClosesOnlyAffectedRelayAndResetsBackoff(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xC2)
	fetcher := newFakeTokenFetcher(t, signer.pub)

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}
	srvA := startFakeRelayServer(t, tlsCfg, fetcher.verifierState())
	relayBIDStr := "66666666-6666-4666-8666-666666666666"
	stateB := fetcher.verifierState()
	stateB.RelayID = relayBIDStr
	srvB := startFakeRelayServer(t, tlsCfg, stateB)
	srvB.relayID = relayBIDStr
	baseline := runtime.NumGoroutine()

	relayBEntry := &controlv1.RelayEntry{
		RelayId:       relayBIDStr,
		Hostname:      testRelayHost,
		TlsServerName: testRelayHost,
		TcpPort:       srvB.port,
		Addresses:     []string{"127.0.0.1"},
	}
	relayAID, err := parseCanonicalUUIDBytes(testRelayIDStr)
	if err != nil {
		t.Fatal(err)
	}
	relayBID, err := parseCanonicalUUIDBytes(relayBIDStr)
	if err != nil {
		t.Fatal(err)
	}

	backoffWait := make(chan time.Duration, 8)
	releaseDelay := make(chan struct{})
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		BackoffJitter: func(capDur time.Duration) time.Duration {
			return min(capDur, 222*time.Millisecond)
		},
		Wait: func(ctx context.Context, d time.Duration) error {
			backoffWait <- d
			select {
			case <-releaseDelay:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-releaseDelay:
		default:
			close(releaseDelay)
		}
		c.Close()
		waitForGoroutines(t, baseline)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srvA.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("EnsurePair A: %v", err)
	}
	if err := c.EnsurePair(ctx, relayBEntry, testPeerCWGKey, testPeerCID); err != nil {
		t.Fatalf("EnsurePair B: %v", err)
	}

	portAStr := strconv.Itoa(int(srvA.port))
	portBStr := strconv.Itoa(int(srvB.port))
	var sawA, sawB atomic.Int32
	c.NetworkChanged(func(local, remote net.Addr) bool {
		// Calling ConnectionState and PairAdmitted must not deadlock.
		_ = c.ConnectionState(relayAID)
		_ = c.PairAdmitted(relayAID, testPeerBWGKey)
		_ = c.ConnectionState(relayBID)
		if local == nil || remote == nil {
			t.Errorf("affected received nil addr: local=%v remote=%v", local, remote)
			return false
		}
		_, port, err := net.SplitHostPort(remote.String())
		if err != nil {
			t.Errorf("remote addr parse failed")
			return false
		}
		if port == portAStr {
			sawA.Add(1)
			return true
		}
		if port == portBStr {
			sawB.Add(1)
			return false
		}
		return false
	})

	if sawA.Load() != 1 || sawB.Load() != 1 {
		t.Fatalf("affected saw A=%d B=%d, want 1, 1", sawA.Load(), sawB.Load())
	}

	select {
	case d := <-backoffWait:
		if d != 222*time.Millisecond {
			t.Fatalf("roam delay = %v, want 222ms", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for relay A roam delay")
	}

	// Second call during relay A's pending delay must not add an attempt or touch relay B.
	c.NetworkChanged(func(local, remote net.Addr) bool {
		if remote == nil {
			return false
		}
		_, port, err := net.SplitHostPort(remote.String())
		return err == nil && port == portAStr
	})
	select {
	case extra := <-backoffWait:
		t.Fatalf("unexpected extra backoff during pending delay: %v", extra)
	default:
	}

	close(releaseDelay)

	// Relay A reconnects and re-admits pair with fresh proof (authCount == 2).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		srvA.mu.Lock()
		authA := srvA.authCount
		srvA.mu.Unlock()
		if authA >= 2 && c.PairAdmitted(relayAID, testPeerBWGKey) {
			break
		}
		runtime.Gosched()
	}
	srvA.mu.Lock()
	authA := srvA.authCount
	srvA.mu.Unlock()
	srvB.mu.Lock()
	authB := srvB.authCount
	srvB.mu.Unlock()
	if authA < 2 || !c.PairAdmitted(relayAID, testPeerBWGKey) {
		t.Fatalf("relay A did not reconnect and re-admit pair (authA=%d)", authA)
	}
	if authB != 1 || !c.PairAdmitted(relayBID, testPeerCWGKey) {
		t.Fatalf("unaffected relay B reconnected (authB=%d)", authB)
	}
}

func TestNetworkChanged_BackoffShortenedAndCoalesced(t *testing.T) {
	baseline := runtime.NumGoroutine()
	signer := newTestProofSigner(t, 0xC3)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	roots, _, _ := makeTestCerts(t, testRelayHost)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint32(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	type waitRec struct {
		d       time.Duration
		started chan struct{}
		release chan struct{}
		woken   chan struct{}
	}
	waits := make(chan *waitRec, 16)
	var mu sync.Mutex
	var all []*waitRec
	idx := 0

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		BackoffJitter: func(capDur time.Duration) time.Duration {
			return capDur
		},
		Wait: func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			cur := idx
			idx++
			mu.Unlock()
			w := &waitRec{
				d:       d,
				started: make(chan struct{}),
				release: make(chan struct{}),
				woken:   make(chan struct{}),
			}
			mu.Lock()
			all = append(all, w)
			mu.Unlock()
			waits <- w
			close(w.started)
			if cur < 3 {
				return nil
			}
			select {
			case <-w.release:
				return nil
			case <-ctx.Done():
				close(w.woken)
				return ctx.Err()
			}
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("dial refused")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		mu.Lock()
		for _, w := range all {
			select {
			case <-w.release:
			default:
				close(w.release)
			}
		}
		mu.Unlock()
		c.Close()
		waitForGoroutines(t, baseline)
	}()

	entry := &controlv1.RelayEntry{
		RelayId:       testRelayIDStr,
		Hostname:      testRelayHost,
		TlsServerName: testRelayHost,
		TcpPort:       closedPort,
		Addresses:     []string{"127.0.0.1"},
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.EnsurePair(t.Context(), entry, testPeerBWGKey, testPeerBID)
	}()

	var fourth *waitRec
	for i := range 4 {
		select {
		case w := <-waits:
			if i == 3 {
				fourth = w
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for backoff %d", i)
		}
	}
	<-fourth.started
	if fourth.d <= time.Second {
		t.Fatalf("expected long backoff on 4th failure, got %v", fourth.d)
	}

	var affectedCalls atomic.Int32
	c.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return true
	})
	if affectedCalls.Load() != 0 {
		t.Fatalf("affected called %d times during backoff with no conn, want 0", affectedCalls.Load())
	}

	select {
	case <-fourth.woken:
	case <-time.After(2 * time.Second):
		t.Fatal("long backoff was not shortened by NetworkChanged")
	}

	var roam *waitRec
	select {
	case roam = <-waits:
	case <-time.After(2 * time.Second):
		t.Fatal("missing roam delay wait")
	}
	<-roam.started
	if roam.d != time.Second {
		t.Fatalf("roam delay = %v, want 1s (cap)", roam.d)
	}

	// Second call during pending roam delay does not cancel or add an attempt.
	c.NetworkChanged(func(local, remote net.Addr) bool {
		affectedCalls.Add(1)
		return true
	})
	select {
	case <-roam.woken:
		t.Fatal("second NetworkChanged interrupted pending roam delay")
	case extra := <-waits:
		t.Fatalf("unexpected extra wait: %v", extra.d)
	default:
	}

	close(roam.release)
	var after *waitRec
	select {
	case after = <-waits:
	case <-time.After(2 * time.Second):
		t.Fatal("missing backoff wait after roam attempt")
	}
	if after.d != time.Second {
		t.Fatalf("backoff after roam = %v, want 1s (attempt counter reset)", after.d)
	}
	if err := <-errCh; !errors.Is(err, ErrDialFailed) {
		t.Errorf("EnsurePair ended with %v", err)
	}
}

func TestNetworkChanged_AbortsDialBeforeSocketAndHandshakeInProgressAndDropsExpiredToken(t *testing.T) {
	signer := newTestProofSigner(t, 0xC4)
	var nowMu sync.Mutex
	now := time.Now().Add(-(tokenKeepTime + time.Second)).Truncate(time.Second)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	fetcher := newFakeTokenFetcher(t, signer.pub)
	fetcher.now = nowFn
	roots, leaf, _ := makeTestCerts(t, testRelayHost)

	// Raw TCP listener that accepts and holds handshake open on conn 1.
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holdLn.Close() }()
	holdPort := uint32(holdLn.Addr().(*net.TCPAddr).Port)

	handshakeAccepted := make(chan struct{})
	handshakeClosed := make(chan struct{})
	var holdWG sync.WaitGroup
	holdWG.Add(1)
	go func() {
		defer holdWG.Done()
		conn, err := holdLn.Accept()
		if err != nil {
			return
		}
		// The client has recorded its socket once the handshake begins.
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			close(handshakeAccepted)
		}
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
		close(handshakeClosed)
	}()
	t.Cleanup(func() {
		_ = holdLn.Close()
		holdWG.Wait()
	})

	dialEntered := make(chan struct{})
	dialCanceled := make(chan struct{})
	var dialNum atomic.Int32
	waits := make(chan time.Duration, 8)
	releaseWait := make(chan struct{}, 1) // one token ends one wait
	var releaseOnce sync.Once
	realRelay := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())
	baseline := runtime.NumGoroutine()

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Now:          nowFn,
		BackoffJitter: func(capDur time.Duration) time.Duration {
			return min(capDur, 150*time.Millisecond)
		},
		Wait: func(ctx context.Context, d time.Duration) error {
			waits <- d
			select {
			case <-releaseWait:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			n := dialNum.Add(1)
			if n == 1 {
				// Block before any socket exists.
				close(dialEntered)
				<-ctx.Done()
				close(dialCanceled)
				return nil, ctx.Err()
			}
			if n == 2 {
				// Connect to holding listener so TLS handshake stalls with a raw socket.
				return (&net.Dialer{}).DialContext(ctx, "tcp", holdLn.Addr().String())
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(realRelay.port))))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		releaseOnce.Do(func() { close(releaseWait) })
		c.Close()
		waitForGoroutines(t, baseline)
	}()

	entry := &controlv1.RelayEntry{
		RelayId:       testRelayIDStr,
		Hostname:      testRelayHost,
		TlsServerName: testRelayHost,
		TcpPort:       holdPort,
		Addresses:     []string{"127.0.0.1"},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	doneEnsure := make(chan error, 1)
	go func() {
		doneEnsure <- c.EnsurePair(ctx, entry, testPeerBWGKey, testPeerBID)
	}()

	// Dial 1: no socket yet.
	select {
	case <-dialEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("dial 1 did not start")
	}
	var calls atomic.Int32
	c.NetworkChanged(func(local, remote net.Addr) bool {
		calls.Add(1)
		return false
	})
	if calls.Load() != 0 {
		t.Fatalf("affected called %d times before socket exists, want 0", calls.Load())
	}
	select {
	case <-dialCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("dial 1 was not canceled before socket existed")
	}
	select {
	case d := <-waits:
		if d != 150*time.Millisecond {
			t.Fatalf("roam delay 1 = %v, want 150ms", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing roam delay after dial 1")
	}

	// Token fetched for dial 1 must be kept (only 1 token request so far).
	if got := fetcher.callCount(); got != 1 {
		t.Fatalf("token fetches after dial 1 abort = %d, want 1 (kept unexpired token)", got)
	}

	// Allow dial 2 to start with the kept token and stall inside TLS handshake.
	releaseWait <- struct{}{}

	select {
	case <-handshakeAccepted:
	case <-time.After(3 * time.Second):
		t.Fatal("dial 2 did not connect to hold listener")
	}
	var gotRemote net.Addr
	c.NetworkChanged(func(local, remote net.Addr) bool {
		gotRemote = remote
		return true
	})
	if gotRemote == nil || gotRemote.String() != holdLn.Addr().String() {
		t.Fatalf("affected received unexpected remote addr during handshake")
	}
	select {
	case <-handshakeClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled handshake socket was not closed")
	}
	select {
	case d := <-waits:
		if d != 150*time.Millisecond {
			t.Fatalf("roam delay 2 = %v, want 150ms", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing roam delay after dial 2")
	}

	// Advance fake clock past tokenKeepTime (AB-08): the expired token must NOT be sent.
	nowMu.Lock()
	now = now.Add(tokenKeepTime + time.Second)
	nowMu.Unlock()

	releaseOnce.Do(func() { close(releaseWait) })
	if err := <-doneEnsure; err != nil {
		t.Fatalf("EnsurePair after fresh token failed: %v", err)
	}
	if got := fetcher.callCount(); got < 2 {
		t.Fatalf("token fetches after expiry = %d, want >= 2 (expired token must not be sent)", got)
	}
}

func TestNetworkChanged_RefusalBackoffsNotShortened(t *testing.T) {
	t.Run("relay_auth_refused", func(t *testing.T) {
		roots, leaf, _ := makeTestCerts(t, testRelayHost)
		signer := newTestProofSigner(t, 0xC5)
		fetcher := newFakeTokenFetcher(t, signer.pub)
		reason := relayproto.CloseReasonAuthFailed
		srv := startFakeRelayServer(t, &tls.Config{
			Certificates: []tls.Certificate{leaf},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			NextProtos:   []string{relayproto.RelayALPN},
		}, fetcher.verifierState())
		srv.closeOnAuth = &reason
		baseline := runtime.NumGoroutine()

		waitStarted := make(chan struct{}, 2)
		waitCanceled := make(chan struct{}, 2)
		release := make(chan struct{})
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(srv.port))))
			},
			Wait: func(ctx context.Context, d time.Duration) error {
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
		defer func() {
			close(release)
			c.Close()
			waitForGoroutines(t, baseline)
		}()

		err = c.EnsurePair(t.Context(), srv.entry(), testPeerBWGKey, testPeerBID)
		if !errors.Is(err, ErrAuthFailed) {
			t.Fatalf("EnsurePair err = %v, want ErrAuthFailed", err)
		}
		select {
		case <-waitStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("refusal backoff did not start")
		}
		c.NetworkChanged(func(local, remote net.Addr) bool { return true })
		select {
		case <-waitCanceled:
			t.Fatal("NetworkChanged shortened relay auth-refusal backoff")
		default:
		}
	})

	t.Run("controller_rate_limit_not_shortened", func(t *testing.T) {
		baseline := runtime.NumGoroutine()
		signer := newTestProofSigner(t, 0xC6)
		roots, _, _ := makeTestCerts(t, testRelayHost)
		waitStarted := make(chan struct{}, 2)
		waitCanceled := make(chan struct{}, 2)
		release := make(chan struct{})
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: &funcTokenFetcher{fn: func(context.Context, string, []string) ([]relaytoken.Token, error) {
				return nil, control.ErrRelayTokenRateLimit
			}},
			ProofSigner: signer,
			RootCAs:     roots,
			Wait: func(ctx context.Context, d time.Duration) error {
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
		defer func() {
			close(release)
			c.Close()
			waitForGoroutines(t, baseline)
		}()

		entry := &controlv1.RelayEntry{
			RelayId:       testRelayIDStr,
			Hostname:      testRelayHost,
			TlsServerName: testRelayHost,
			TcpPort:       443,
			Addresses:     []string{"127.0.0.1"},
		}
		_ = c.EnsurePair(t.Context(), entry, testPeerBWGKey, testPeerBID)
		select {
		case <-waitStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("rate-limit backoff did not start")
		}
		c.NetworkChanged(func(local, remote net.Addr) bool { return true })
		select {
		case <-waitCanceled:
			t.Fatal("NetworkChanged shortened rate-limit backoff")
		default:
		}
	})

	t.Run("refused_pair_backoff_not_shortened", func(t *testing.T) {
		baseline := runtime.NumGoroutine()
		signer := newTestProofSigner(t, 0xC7)
		fetcher := newFakeTokenFetcher(t, signer.pub)
		fetcher.refusePeer[testPeerBID] = true
		roots, _, _ := makeTestCerts(t, testRelayHost)
		now := time.Unix(20000, 0)
		c, err := New(Config{
			NetworkID:    testNetworkID,
			SourceNodeID: testSrcNodeID,
			TokenFetcher: fetcher,
			ProofSigner:  signer,
			RootCAs:      roots,
			Now:          func() time.Time { return now },
			BackoffJitter: func(capDur time.Duration) time.Duration {
				return capDur
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			c.Close()
			waitForGoroutines(t, baseline)
		}()

		entry := &controlv1.RelayEntry{
			RelayId:       testRelayIDStr,
			Hostname:      testRelayHost,
			TlsServerName: testRelayHost,
			TcpPort:       443,
			Addresses:     []string{"127.0.0.1"},
		}
		if err := c.EnsurePair(t.Context(), entry, testPeerBWGKey, testPeerBID); !errors.Is(err, ErrPairRefused) {
			t.Fatalf("first EnsurePair = %v, want ErrPairRefused", err)
		}
		callsAfterRefusal := fetcher.callCount()
		c.NetworkChanged(func(local, remote net.Addr) bool { return true })
		if err := c.EnsurePair(t.Context(), entry, testPeerBWGKey, testPeerBID); !errors.Is(err, ErrPairRefused) {
			t.Fatalf("second EnsurePair after NetworkChanged = %v, want ErrPairRefused", err)
		}
		if got := fetcher.callCount(); got != callsAfterRefusal {
			t.Fatalf("NetworkChanged shortened refused-pair backoff: fetches %d -> %d", callsAfterRefusal, got)
		}
	})
}

func TestNetworkChanged_ProxyUsesProxyAddrsAndNoDirectFallback(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xC8)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.verifierState())

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var proxyConns atomic.Int32
	var proxyWG sync.WaitGroup
	proxyWG.Add(1)
	go func() {
		defer proxyWG.Done()
		for {
			pc, err := proxyLn.Accept()
			if err != nil {
				return
			}
			proxyConns.Add(1)
			proxyWG.Add(1)
			go func() {
				defer proxyWG.Done()
				defer func() { _ = pc.Close() }()
				buf := make([]byte, 1024)
				if _, err := pc.Read(buf); err != nil {
					return
				}
				target, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(srv.port))), 2*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = target.Close() }()
				if _, err := io.WriteString(pc, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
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
	baseline := runtime.NumGoroutine()

	proxyCfg, err := control.ParseProxyConfig([]byte(`{"url":"http://`+proxyLn.Addr().String()+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}

	relayAID, err := parseCanonicalUUIDBytes(testRelayIDStr)
	if err != nil {
		t.Fatal(err)
	}
	var directCalls atomic.Int32
	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Proxy:        proxyCfg,
		BackoffJitter: func(capDur time.Duration) time.Duration {
			return min(capDur, 50*time.Millisecond)
		},
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, errors.New("direct dial forbidden with proxy")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		c.Close()
		waitForGoroutines(t, baseline)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), testPeerBWGKey, testPeerBID); err != nil {
		t.Fatalf("EnsurePair via proxy: %v", err)
	}

	var gotRemote net.Addr
	c.NetworkChanged(func(local, remote net.Addr) bool {
		gotRemote = remote
		return true
	})
	if gotRemote == nil || gotRemote.String() != proxyLn.Addr().String() {
		t.Fatalf("affected remote addr mismatch (expected proxy TCP addr)")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if proxyConns.Load() >= 2 && c.PairAdmitted(relayAID, testPeerBWGKey) {
			break
		}
		runtime.Gosched()
	}
	if proxyConns.Load() < 2 {
		t.Fatalf("proxy did not receive reconnect (conns=%d)", proxyConns.Load())
	}
	if directCalls.Load() != 0 {
		t.Fatalf("direct dialer called %d times with proxy configured (AB-10)", directCalls.Load())
	}
}
