package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

func newPairStateFixture(t *testing.T) (*Client, *fakeRelayServer, *fakeTokenFetcher) {
	t.Helper()
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0x30)
	fetcher := newFakeTokenFetcher(t, signer.pub)
	srv := &fakeRelayServer{
		port:        443,
		relayID:     testRelayIDStr,
		verifier:    relaytoken.NewVerifier(),
		refuseAdmit: make(map[[PeerKeySize]byte]relayproto.PairClosedReason),
		tlsCfg: &tls.Config{
			Certificates: []tls.Certificate{leaf},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{relayproto.RelayALPN},
		},
	}
	if err := srv.verifier.SetState(fetcher.verifierState()); err != nil {
		t.Fatal("could not initialize relay verifier")
	}
	c, err := New(Config{
		NetworkID:     testNetworkID,
		SourceNodeID:  testSrcNodeID,
		TokenFetcher:  fetcher,
		ProofSigner:   signer,
		RootCAs:       roots,
		BackoffJitter: func(d time.Duration) time.Duration { return d },
		RenewJitter:   func(time.Duration) time.Duration { return 0 },
		Dialer: func(context.Context, string, string) (net.Conn, error) {
			local, remote := net.Pipe()
			tc := tls.Server(remote, srv.tlsCfg)
			srv.mu.Lock()
			srv.activeConn = tc
			srv.mu.Unlock()
			srv.wg.Go(func() {
				defer func() { _ = remote.Close() }()
				srv.serveConn(tc)
			})
			return local, nil
		},
	})
	if err != nil {
		t.Fatal("could not create relay client")
	}
	t.Cleanup(func() {
		c.Close()
		srv.wg.Wait()
	})
	return c, srv, fetcher
}

func ensureTestPair(t *testing.T, c *Client, srv *fakeRelayServer, key [PeerKeySize]byte, id string, want error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), key, id); !errors.Is(err, want) {
		t.Fatalf("unexpected EnsurePair result, want %v", want)
	}
}

func sendPairStateFrame(t *testing.T, srv *fakeRelayServer, frame relayproto.Frame) {
	t.Helper()
	srv.mu.Lock()
	conn := srv.activeConn
	srv.mu.Unlock()
	if err := relayproto.WriteFrameAs(conn, relayproto.DirectionRelayToAgent, frame); err != nil {
		t.Fatal("could not send relay frame")
	}
}

func expectPairChange(t *testing.T, c *Client, state ConnState, first, second bool) {
	t.Helper()
	select {
	case _, ok := <-c.Changes():
		if !ok {
			t.Fatal("Changes was closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("missing change for state %s", state)
	}
	if c.PairAdmitted(testRelayIDBytes, testPeerBWGKey) != first || c.PairAdmitted(testRelayIDBytes, testPeerCWGKey) != second {
		t.Fatalf("unexpected admissions after change, want first=%t second=%t", first, second)
	}
	if got := c.ConnectionState(testRelayIDBytes); got != state {
		t.Fatalf("connection state after change = %s, want %s", got, state)
	}
}

func TestPairStateAdmissionsAndClosePair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		if c.PairAdmitted(testRelayIDBytes, testPeerBWGKey) {
			t.Fatal("pair usable before connection")
		}
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		if c.PairAdmitted([RelayIDSize]byte{1}, testPeerBWGKey) || c.PairAdmitted(testRelayIDBytes, testUnadmittedK) {
			t.Fatal("admission applied to an unrelated pair")
		}
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, nil)
		expectPairChange(t, c, StateConnected, true, true)
		c.ClosePair(testRelayIDBytes, testPeerBWGKey)
		expectPairChange(t, c, StateConnected, false, true)
		c.ClosePair(testRelayIDBytes, testPeerCWGKey)
		expectPairChange(t, c, StateDisconnected, false, false)
	})
}

func TestPairStatePeerClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, nil)
		expectPairChange(t, c, StateConnected, true, true)
		frame, err := relayproto.EncodePairClosed(relayproto.PairClosedFrame{
			DestNodePubKey: testPeerCWGKey, Reason: relayproto.PairClosedReasonRevoked,
		})
		if err != nil {
			t.Fatal("could not encode pair closure")
		}
		sendPairStateFrame(t, srv, frame)
		expectPairChange(t, c, StateConnected, true, false)
	})
}

func TestPairStateActiveAuthRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		frame, err := relayproto.EncodeClose(relayproto.CloseFrame{Reason: relayproto.CloseReasonRevoked})
		if err != nil {
			t.Fatal("could not encode connection closure")
		}
		sendPairStateFrame(t, srv, frame)
		expectPairChange(t, c, StateAuthRefused, false, false)
	})
}

func TestPairStateReconnectAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		srv.dropActiveConn()
		expectPairChange(t, c, StateDisconnected, false, false)
		expectPairChange(t, c, StateConnected, true, false)
		c.Close()
		expectPairChange(t, c, StateDisconnected, false, false)
		select {
		case <-c.Changes():
			t.Fatal("Changes closed or signaled again after shutdown")
		default:
		}
	})
}

func TestPairStateCutoffWhileConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, fetcher := newPairStateFixture(t)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		cutoff := time.Now().Truncate(time.Second).Add(5 * time.Second)
		srv.sessionMaxFn = func() int64 { return cutoff.Unix() }
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, nil)
		expectPairChange(t, c, StateConnected, true, true)
		fetcher.setFail(ErrControllerUnreachable)
		select {
		case <-c.Changes():
			t.Fatal("admission changed before cutoff during controller outage")
		case <-time.After(time.Until(cutoff) - time.Nanosecond):
		}
		if !c.PairAdmitted(testRelayIDBytes, testPeerCWGKey) {
			t.Fatal("admission ended before cutoff")
		}
		expectPairChange(t, c, StateConnected, true, false)
		if now := time.Now(); now.Before(cutoff) || now.After(cutoff.Add(time.Second)) {
			t.Fatal("cutoff signal outside the one-second window")
		}
		if err := c.SendPacket(testRelayIDBytes, testPeerCWGKey, makePacket(1, 32)); !errors.Is(err, ErrPairNotAdmitted) {
			t.Fatal("send and admission disagree after cutoff")
		}
	})
}

func TestPairStateRefusals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, fetcher := newPairStateFixture(t)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		srv.mu.Lock()
		srv.refuseAdmit[testPeerCWGKey] = relayproto.PairClosedReasonRefused
		srv.mu.Unlock()
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, ErrPairRefused)
		expectPairChange(t, c, StateConnected, true, false)
		fetcher.mu.Lock()
		fetcher.refusePeer[testPeerCID] = true
		fetcher.mu.Unlock()
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, ErrPairRefused)
		expectPairChange(t, c, StateConnected, true, false)
	})
}

func TestPairStateRefusedRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		cutoff := time.Now().Add(2 * time.Second)
		srv.sessionMaxFn = func() int64 { return cutoff.Unix() }
		srv.refuseAdmit[testPeerBWGKey] = relayproto.PairClosedReasonRefused
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		expectPairChange(t, c, StateConnected, true, false)
		expectPairChange(t, c, StateConnected, true, false)
		if err := c.SendPacket(testRelayIDBytes, testPeerBWGKey, makePacket(1, 32)); err != nil {
			t.Fatal("refused renewal interrupted a valid admission")
		}
	})
}

func TestPairStateConnectionFailure(t *testing.T) {
	for _, tc := range []struct {
		state  ConnState
		reason relayproto.CloseReason
		err    error
	}{
		{StateFailed, relayproto.CloseReasonStateStale, ErrStateStale},
		{StateAuthRefused, relayproto.CloseReasonAuthFailed, ErrAuthFailed},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, srv, _ := newPairStateFixture(t)
				srv.closeOnAuth = &tc.reason
				ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, tc.err)
				expectPairChange(t, c, tc.state, false, false)
			})
		})
	}
}

func TestPairStateSlowConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, _ := newPairStateFixture(t)
		changes := c.Changes()
		if cap(changes) != 1 || len(changes) != 0 {
			t.Fatal("expected an empty, single-slot channel")
		}
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		ensureTestPair(t, c, srv, testPeerCWGKey, testPeerCID, nil)
		c.ClosePair(testRelayIDBytes, testPeerBWGKey)
		synctest.Wait()
		if changes != c.Changes() || len(changes) != 1 {
			t.Fatal("slow consumer lost its wakeup")
		}
		expectPairChange(t, c, StateConnected, false, true)
		c.Close()
		expectPairChange(t, c, StateDisconnected, false, false)
	})
}

// A token that no relay has seen stays usable (P2-04 section 3, step 6). Asking
// for a new one per attempt used up the 10 requests per minute during a short
// relay outage, and the agent then had no token when the relay came back.
func TestUnreachableRelayKeepsTheUnusedToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, srv, fetcher := newPairStateFixture(t)
		dial := c.cfg.Dialer
		down := true
		var dials atomic.Int32
		c.cfg.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			srv.mu.Lock()
			refuse := down
			srv.mu.Unlock()
			if refuse {
				return nil, errors.New("synthetic refusal")
			}
			return dial(ctx, network, addr)
		}
		for range 8 {
			ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, ErrDialFailed)
			time.Sleep(5 * time.Second)
		}
		if got := fetcher.callCount(); got != 1 || dials.Load() < 8 {
			t.Fatalf("%d token requests for %d dials, want 1", got, dials.Load())
		}
		time.Sleep(tokenKeepTime)
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, ErrDialFailed)
		if got := fetcher.callCount(); got != 2 {
			t.Fatalf("%d token requests, want a new token after the old one is too old", got)
		}
		srv.mu.Lock()
		down = false
		srv.mu.Unlock()
		ensureTestPair(t, c, srv, testPeerBWGKey, testPeerBID, nil)
		if got := fetcher.callCount(); got != 2 {
			t.Fatalf("%d token requests after the relay came back, want 2", got)
		}
	})
}

// A left-over wake-up must not hide a later explicit request during a back-off.
func TestBackoffEndsOnLaterRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _ := newPairStateFixture(t)
		s := newRelaySession(c, testRelayIDBytes, nil)
		defer s.cancel()
		s.backoffAt = time.Now().Add(time.Minute)
		s.signalWake()
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- s.waitOrWake(time.Minute) }()
		time.Sleep(time.Second)
		s.mu.Lock()
		s.backoffAt = time.Time{}
		s.mu.Unlock()
		s.signalWake()
		if err := <-done; err != nil || time.Since(start) != time.Second {
			t.Fatalf("waited %v, err=%v", time.Since(start), err)
		}
	})
}
