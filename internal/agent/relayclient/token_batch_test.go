package relayclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

type recordedTokenReq struct {
	relayID string
	peers   []string
	at      time.Time
}

type batchTestFetcher struct {
	base *fakeTokenFetcher

	mu          sync.Mutex
	requests    []recordedTokenReq
	inFlight    int
	maxInFlight int
	hook        func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool)
	now         func() time.Time
}

func newBatchTestFetcher(t *testing.T, srcMachPub [32]byte) *batchTestFetcher {
	t.Helper()
	return &batchTestFetcher{
		base: newFakeTokenFetcher(t, srcMachPub),
		now:  time.Now,
	}
}

func (f *batchTestFetcher) addPeer(id string, key [32]byte) {
	f.base.mu.Lock()
	f.base.peerKeys[id] = key
	f.base.mu.Unlock()
}

func (f *batchTestFetcher) setRefused(id string, refused bool) {
	f.base.mu.Lock()
	f.base.refusePeer[id] = refused
	f.base.mu.Unlock()
}

func (f *batchTestFetcher) RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
	f.mu.Lock()
	f.inFlight++
	if f.inFlight > f.maxInFlight {
		f.maxInFlight = f.inFlight
	}
	reqNum := len(f.requests) + 1
	peersCopy := append([]string(nil), destNodeIDs...)
	f.requests = append(f.requests, recordedTokenReq{
		relayID: relayID,
		peers:   peersCopy,
		at:      f.now(),
	})
	hook := f.hook
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()

	if hook != nil {
		toks, err, handled := hook(ctx, reqNum, relayID, peersCopy)
		if handled {
			return toks, err
		}
	}
	return f.base.RequestRelayTokens(ctx, relayID, destNodeIDs)
}

func (f *batchTestFetcher) snapshot() (reqs []recordedTokenReq, maxInFlight int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]recordedTokenReq, len(f.requests))
	copy(out, f.requests)
	return out, f.maxInFlight
}

// allTokensZeroed is only reliable after the client or coordinator has closed:
// it clears its tokens after the delivery, and the test can be faster.
func (f *batchTestFetcher) allTokensZeroed() bool {
	return f.base.allTokensZeroed()
}

func makeSyntheticPeer(idx int) (string, [32]byte) {
	id := fmt.Sprintf("33333333-3333-4333-8333-%012x", idx+1)
	var key [32]byte
	key[0] = 0x50
	key[30] = byte(idx >> 8)
	key[31] = byte(idx + 1)
	return id, key
}

func makeRelayServerWithID(t *testing.T, relayID, host string, baseState relaytoken.State, leaf tls.Certificate) *fakeRelayServer {
	t.Helper()
	st := baseState
	st.RelayID = relayID
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, st)
	return srv
}

func relayEntryFor(srv *fakeRelayServer, relayID, host string) *controlv1.RelayEntry {
	return &controlv1.RelayEntry{
		RelayId:       relayID,
		Hostname:      host,
		TlsServerName: host,
		TcpPort:       srv.port,
		Addresses:     []string{"127.0.0.1"},
	}
}

func waitForGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: got %d, want <= %d", runtime.NumGoroutine(), baseline)
}

func TestTokenBatch_FortyNinePeersOneRequest(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB1)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	const total = controlproto.MaxRelayTokenPeers // 49
	ids := make([]string, total)
	keys := make([][32]byte, total)
	for i := range total {
		ids[i], keys[i] = makeSyntheticPeer(i)
		fetcher.addPeer(ids[i], keys[i])
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make([]error, total)
	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("EnsurePair(%d) failed: %v", i, err)
		}
	}

	reqs, maxInFlight := fetcher.snapshot()
	if maxInFlight != 1 {
		t.Fatalf("maxInFlight = %d, want 1", maxInFlight)
	}
	if len(reqs) != 1 {
		t.Fatalf("got %d token requests for 49 peers, want 1", len(reqs))
	}
	if len(reqs[0].peers) != total {
		t.Fatalf("request peer count = %d, want %d", len(reqs[0].peers), total)
	}
	conns, auths, admits, _ := srv.stats()
	if conns != 1 || auths != 1 || admits != total-1 {
		t.Fatalf("stats = conns:%d auths:%d admits:%d, want 1/1/%d", conns, auths, admits, total-1)
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("not all issued tokens were zeroed")
	}
}

func TestTokenBatch_PeersDuringOpenRequestGoNext(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB2)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	ids := make([]string, 4)
	keys := make([][32]byte, 4)
	for i := range 4 {
		ids[i], keys[i] = makeSyntheticPeer(i + 100)
		fetcher.addPeer(ids[i], keys[i])
	}

	req1Entered := make(chan struct{})
	releaseReq1 := make(chan struct{})
	fetcher.hook = func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool) {
		if reqNum == 1 {
			close(req1Entered)
			select {
			case <-releaseReq1:
			case <-ctx.Done():
				return nil, ctx.Err(), true
			}
		}
		return nil, nil, false
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}

	select {
	case <-req1Entered:
	case <-ctx.Done():
		t.Fatal("timed out waiting for first token request")
	}

	// Arrive while request 1 is open; they must wait for request 2.
	for i := 2; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}
	time.Sleep(80 * time.Millisecond)
	close(releaseReq1)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("EnsurePair(%d) failed: %v", i, err)
		}
	}
	reqs, maxInFlight := fetcher.snapshot()
	if maxInFlight != 1 {
		t.Fatalf("maxInFlight = %d, want 1", maxInFlight)
	}
	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(reqs))
	}
	if len(reqs[0].peers) != 2 || len(reqs[1].peers) != 2 {
		t.Fatalf("request sizes = [%d, %d], want [2, 2]", len(reqs[0].peers), len(reqs[1].peers))
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("not all issued tokens were zeroed")
	}
}

func TestTokenBatch_OneRefusedPeerAmongSeveral(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB3)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	ids := make([]string, 3)
	keys := make([][32]byte, 3)
	for i := range 3 {
		ids[i], keys[i] = makeSyntheticPeer(i + 200)
		fetcher.addPeer(ids[i], keys[i])
	}
	// Refuse the middle peer.
	fetcher.setRefused(ids[1], true)

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
		BackoffJitter: func(capDur time.Duration) time.Duration {
			return capDur // deterministic non-zero backoff for refused peer
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}
	wg.Wait()

	if errs[0] != nil || errs[2] != nil {
		t.Fatalf("allowed peers failed: errs=[%v, %v, %v]", errs[0], errs[1], errs[2])
	}
	if !errors.Is(errs[1], ErrPairRefused) {
		t.Fatalf("refused peer err = %v, want %v", errs[1], ErrPairRefused)
	}
	if c.ConnectionState(testRelayIDBytes) != StateConnected {
		t.Fatalf("state = %q, want %q", c.ConnectionState(testRelayIDBytes), StateConnected)
	}
	reqs, _ := fetcher.snapshot()
	if len(reqs) != 1 || len(reqs[0].peers) != 3 {
		t.Fatalf("got %d requests (%v), want 1 request with 3 peers", len(reqs), reqs)
	}

	// Retrying the refused peer immediately must honor its own back-off without
	// issuing a second token request.
	if err := c.EnsurePair(ctx, srv.entry(), keys[1], ids[1]); !errors.Is(err, ErrPairRefused) {
		t.Fatalf("retry during per-peer backoff err = %v, want %v", err, ErrPairRefused)
	}
	reqs, _ = fetcher.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("per-peer backoff violated: got %d requests, want 1", len(reqs))
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed")
	}
}

func TestTokenBatch_RemovedPeerBetweenRequestAndAnswer(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB4)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	ids := make([]string, 3)
	keys := make([][32]byte, 3)
	for i := range 3 {
		ids[i], keys[i] = makeSyntheticPeer(i + 300)
		fetcher.addPeer(ids[i], keys[i])
	}

	var authMu sync.Mutex
	allowed := map[[32]byte]bool{
		keys[0]: true,
		keys[1]: true,
		keys[2]: true,
	}
	// Remove peer 0 (which could be chosen for CLIENT_AUTH) while the token request is open.
	var removedKey [32]byte
	fetcher.hook = func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool) {
		toks, err := fetcher.base.RequestRelayTokens(ctx, relayID, destNodeIDs)
		if err != nil {
			return nil, err, true
		}
		if reqNum == 1 && len(destNodeIDs) > 0 {
			for i, id := range ids {
				if id == destNodeIDs[0] {
					removedKey = keys[i]
					break
				}
			}
			authMu.Lock()
			allowed[removedKey] = false
			authMu.Unlock()
		}
		return toks, nil, true
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
		AuthorizedPeer: func(k [PeerKeySize]byte) bool {
			authMu.Lock()
			defer authMu.Unlock()
			return allowed[k]
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}
	wg.Wait()

	for i := range 3 {
		if keys[i] == removedKey {
			if !errors.Is(errs[i], ErrPairRefused) {
				t.Fatalf("removed peer %d err = %v, want %v", i, errs[i], ErrPairRefused)
			}
		} else if errs[i] != nil {
			t.Fatalf("remaining peer %d failed: %v", i, errs[i])
		}
	}
	if err := c.SendPacket(testRelayIDBytes, removedKey, makePacket(0xAA, 32)); !errors.Is(err, ErrPairNotAdmitted) {
		t.Fatalf("removed peer must not be admitted, SendPacket err = %v", err)
	}
	conns, auths, admits, _ := srv.stats()
	if conns != 1 || auths != 1 || admits != 1 {
		t.Fatalf("stats = conns:%d auths:%d admits:%d, want 1/1/1 (removed peer never sent)", conns, auths, admits)
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens (including removed peer's token) were not zeroed")
	}
}

func TestTokenBatch_RenewalBatchesMultiplePairs(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB5)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	const total = 5
	ids := make([]string, total)
	keys := make([][32]byte, total)
	for i := range total {
		ids[i], keys[i] = makeSyntheticPeer(i + 400)
		fetcher.addPeer(ids[i], keys[i])
	}

	var seq atomic.Int32
	// One value for all pairs: deadlines are whole seconds, and pairs on both
	// sides of a second would renew one second apart.
	firstDeadline := sync.OnceValue(func() int64 { return time.Now().Add(2 * time.Second).UTC().Unix() })
	srv.sessionMaxFn = func() int64 {
		n := seq.Add(1)
		if n <= total {
			return firstDeadline()
		}
		return time.Now().Add(600 * time.Second).UTC().Unix()
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
		RenewMargin:  2 * time.Second,
		RenewJitter: func(maxJ time.Duration) time.Duration {
			return maxJ / 4
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make([]error, total)
	for i := range total {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = c.EnsurePair(ctx, srv.entry(), keys[idx], ids[idx])
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("initial EnsurePair(%d) failed: %v", i, err)
		}
	}

	// Wait for the batched renewal request.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		reqs, _ := fetcher.snapshot()
		if len(reqs) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	reqs, maxInFlight := fetcher.snapshot()
	if maxInFlight != 1 {
		t.Fatalf("maxInFlight = %d, want 1", maxInFlight)
	}
	if len(reqs) != 2 {
		t.Fatalf("got %d requests (initial + renewal), want 2", len(reqs))
	}
	if len(reqs[0].peers) != total || len(reqs[1].peers) != total {
		t.Fatalf("request sizes = [%d, %d], want [%d, %d]", len(reqs[0].peers), len(reqs[1].peers), total, total)
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("renewal tokens were not zeroed")
	}
}

type tokenDeliverFunc struct {
	fn func(batch []tokenPeerReq, results []tokenPeerResult)
}

func (f *tokenDeliverFunc) deliverTokenBatch(batch []tokenPeerReq, results []tokenPeerResult) {
	f.fn(batch, results)
}

func TestTokenBatch_TwoRelaysTakeTurnsAndSingleInFlight(t *testing.T) {
	const (
		relay1ID = "55555555-5555-4555-8555-555555555555"
		relay2ID = "66666666-6666-4666-8666-666666666666"
	)
	signer := newTestProofSigner(t, 0xB6)
	fetcher := newBatchTestFetcher(t, signer.pub)

	// Pre-register peers so enqueueing 2 full batches per relay happens quickly.
	r1IDs := make([]string, 98)
	r1Keys := make([][32]byte, 98)
	r2IDs := make([]string, 98)
	r2Keys := make([][32]byte, 98)
	for i := range 98 {
		r1IDs[i], r1Keys[i] = makeSyntheticPeer(1000 + i)
		r2IDs[i], r2Keys[i] = makeSyntheticPeer(2000 + i)
		fetcher.addPeer(r1IDs[i], r1Keys[i])
		fetcher.addPeer(r2IDs[i], r2Keys[i])
	}

	var mu sync.Mutex
	var order []string
	var active atomic.Int32
	var maxActive atomic.Int32
	coordFetcher := &funcTokenFetcher{fn: func(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
		n := active.Add(1)
		for {
			cur := maxActive.Load()
			if n <= cur || maxActive.CompareAndSwap(cur, n) {
				break
			}
		}
		defer active.Add(-1)
		mu.Lock()
		order = append(order, fmt.Sprintf("%s:%d", relayID, len(destNodeIDs)))
		mu.Unlock()
		return fetcher.base.RequestRelayTokens(ctx, relayID, destNodeIDs)
	}}

	coord := newTokenCoordinator(context.Background(), coordFetcher, testNetworkID, testSrcNodeID, time.Second, time.Now, nil, nil)
	defer coord.stopAndWait()

	var sinkMu sync.Mutex
	got := make(map[string]int)
	makeSink := func(relayID string) tokenDeliverer {
		return &tokenDeliverFunc{fn: func(batch []tokenPeerReq, results []tokenPeerResult) {
			sinkMu.Lock()
			defer sinkMu.Unlock()
			for _, r := range results {
				if r.err != nil {
					t.Errorf("unexpected error for %s: %v", relayID, r.err)
				}
				clear(r.wire)
				got[relayID]++
			}
		}}
	}
	sink1 := makeSink(relay1ID)
	sink2 := makeSink(relay2ID)
	r1Bytes, _ := parseCanonicalUUIDBytes(relay1ID)
	r2Bytes, _ := parseCanonicalUUIDBytes(relay2ID)
	// Queue 98 peers for each relay (2 full batches of 49 each).
	for i := range 98 {
		coord.enqueue(relay1ID, r1Bytes, r1Keys[i], r1IDs[i], sink1)
		coord.enqueue(relay2ID, r2Bytes, r2Keys[i], r2IDs[i], sink2)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sinkMu.Lock()
		done := got[relay1ID] == 98 && got[relay2ID] == 98
		sinkMu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sinkMu.Lock()
	if got[relay1ID] != 98 || got[relay2ID] != 98 {
		sinkMu.Unlock()
		t.Fatalf("delivered = r1:%d r2:%d, want 98/98", got[relay1ID], got[relay2ID])
	}
	sinkMu.Unlock()
	if maxActive.Load() != 1 {
		t.Fatalf("maxActive = %d, want 1", maxActive.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 4 {
		t.Fatalf("order = %v, want 4 batches", order)
	}
	wantA := relay1ID + ":49"
	wantB := relay2ID + ":49"
	first := order[:4]
	if !slices.Equal(first, []string{wantA, wantB, wantA, wantB}) && !slices.Equal(first, []string{wantB, wantA, wantB, wantA}) {
		t.Fatalf("relays did not alternate: %v", order)
	}
}

func TestTokenBatch_SixtyPeersTwoRequests(t *testing.T) {
	signer := newTestProofSigner(t, 0xB7)
	fetcher := newBatchTestFetcher(t, signer.pub)
	for i := range 60 {
		pid, pk := makeSyntheticPeer(3000 + i)
		fetcher.addPeer(pid, pk)
	}

	var mu sync.Mutex
	var delivered int
	coord := newTokenCoordinator(context.Background(), fetcher, testNetworkID, testSrcNodeID, time.Second, time.Now, nil, nil)
	defer coord.stopAndWait()

	r1Bytes, _ := parseCanonicalUUIDBytes(testRelayIDStr)
	sink := &tokenDeliverFunc{fn: func(batch []tokenPeerReq, results []tokenPeerResult) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range results {
			if r.err != nil {
				t.Errorf("unexpected err: %v", r.err)
			}
			clear(r.wire)
			delivered++
		}
	}}
	for i := range 60 {
		pid, pk := makeSyntheticPeer(3000 + i)
		coord.enqueue(testRelayIDStr, r1Bytes, pk, pid, sink)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := delivered == 60
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if delivered != 60 {
		mu.Unlock()
		t.Fatalf("delivered = %d, want 60", delivered)
	}
	mu.Unlock()

	reqs, maxInFlight := fetcher.snapshot()
	if maxInFlight != 1 {
		t.Fatalf("maxInFlight = %d, want 1", maxInFlight)
	}
	if len(reqs) != 2 {
		t.Fatalf("got %d requests for 60 peers, want 2", len(reqs))
	}
	if len(reqs[0].peers) != 49 || len(reqs[1].peers) != 11 {
		t.Fatalf("request sizes = [%d, %d], want [49, 11]", len(reqs[0].peers), len(reqs[1].peers))
	}
	coord.stopAndWait()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed")
	}
}

func TestTokenBatch_RateLimitBackoffRespectsServerWindow(t *testing.T) {
	signer := newTestProofSigner(t, 0xB8)
	fetcher := newBatchTestFetcher(t, signer.pub)
	id1, key1 := makeSyntheticPeer(4001)
	id2, key2 := makeSyntheticPeer(4002)
	fetcher.addPeer(id1, key1)
	fetcher.addPeer(id2, key2)

	var clockMu sync.Mutex
	fakeNow := time.Unix(1_770_000_000, 0).UTC()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	var waits []time.Duration
	waitFn := func(ctx context.Context, d time.Duration) error {
		clockMu.Lock()
		waits = append(waits, d)
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
		return ctx.Err()
	}

	fetcher.now = nowFn
	fetcher.hook = func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool) {
		if reqNum == 1 {
			return nil, control.ErrRelayTokenRateLimit, true
		}
		return nil, nil, false
	}

	coord := newTokenCoordinator(context.Background(), fetcher, testNetworkID, testSrcNodeID, time.Second, nowFn, waitFn, func(capDur time.Duration) time.Duration {
		return 10 * time.Millisecond // intentionally tiny jitter; rate limit must NOT shrink below server limit
	})
	defer coord.stopAndWait()

	var mu sync.Mutex
	var gotFirstErr error
	var gotFirstRL bool
	var gotSecondErr error
	done1 := make(chan struct{})
	done2 := make(chan struct{})
	r1Bytes, _ := parseCanonicalUUIDBytes(testRelayIDStr)
	coord.enqueue(testRelayIDStr, r1Bytes, key1, id1, &tokenDeliverFunc{fn: func(batch []tokenPeerReq, results []tokenPeerResult) {
		mu.Lock()
		gotFirstErr = results[0].err
		gotFirstRL = results[0].rateLimited
		mu.Unlock()
		close(done1)
	}})
	<-done1

	if !errors.Is(gotFirstErr, ErrControllerUnreachable) || !gotFirstRL {
		t.Fatalf("first result = err:%v rateLimited:%v, want ErrControllerUnreachable + rateLimited", gotFirstErr, gotFirstRL)
	}

	// Second request (even for a different relay) must wait at least 60s/10 = 6s.
	const relay2ID = "66666666-6666-4666-8666-666666666666"
	r2Bytes, _ := parseCanonicalUUIDBytes(relay2ID)
	coord.enqueue(relay2ID, r2Bytes, key2, id2, &tokenDeliverFunc{fn: func(batch []tokenPeerReq, results []tokenPeerResult) {
		mu.Lock()
		gotSecondErr = results[0].err
		mu.Unlock()
		for _, r := range results {
			clear(r.wire)
		}
		close(done2)
	}})
	<-done2
	if gotSecondErr != nil {
		t.Fatalf("second request failed: %v", gotSecondErr)
	}

	reqs, _ := fetcher.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(reqs))
	}
	gap := reqs[1].at.Sub(reqs[0].at)
	minServerInterval := 60 * time.Second / control.RelayTokenRequestsMaxPerMinute // 6 s
	if gap < minServerInterval {
		t.Fatalf("rate-limit retry gap = %v, want >= %v", gap, minServerInterval)
	}
	coord.stopAndWait()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed")
	}
}

func TestTokenBatch_CloseDuringOpenRequestJoinsNoLeak(t *testing.T) {
	const (
		relay1ID = "55555555-5555-4555-8555-555555555555"
		relay2ID = "66666666-6666-4666-8666-666666666666"
	)
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xB9)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv1 := makeRelayServerWithID(t, relay1ID, testRelayHost, fetcher.base.verifierState(), leaf)
	srv2 := makeRelayServerWithID(t, relay2ID, testRelayHost, fetcher.base.verifierState(), leaf)
	id1, key1 := makeSyntheticPeer(5001)
	id2, key2 := makeSyntheticPeer(5002)
	fetcher.addPeer(id1, key1)
	fetcher.addPeer(id2, key2)

	// Record baseline after test servers start so only Client goroutines are counted.
	baseline := runtime.NumGoroutine()

	entered := make(chan struct{})
	fetcher.hook = func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool) {
		if reqNum == 1 {
			close(entered)
		}
		<-ctx.Done()
		return nil, ctx.Err(), true
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv1.port),
	})
	if err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 2)
	go func() {
		errCh <- c.EnsurePair(context.Background(), relayEntryFor(srv1, relay1ID, testRelayHost), key1, id1)
	}()
	go func() {
		errCh <- c.EnsurePair(context.Background(), relayEntryFor(srv2, relay2ID, testRelayHost), key2, id2)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for open token request")
	}

	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() hung during open token request")
	}

	for i := range 2 {
		select {
		case err := <-errCh:
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("EnsurePair %d err = %v, want %v", i, err, ErrClosed)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("EnsurePair %d did not return after Close()", i)
		}
	}

	waitForGoroutines(t, baseline)
}

func TestTokenBatch_FirstRequestBoundedAndNoTokenLeak(t *testing.T) {
	roots, leaf, _ := makeTestCerts(t, testRelayHost)
	signer := newTestProofSigner(t, 0xBA)
	fetcher := newBatchTestFetcher(t, signer.pub)
	srv := startFakeRelayServer(t, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		NextProtos:   []string{relayproto.RelayALPN},
	}, fetcher.base.verifierState())

	id1, key1 := makeSyntheticPeer(6001)
	fetcher.addPeer(id1, key1)
	// Build a synthetic canary error check and verify batch window constant.
	if tokenBatchWindow != 50*time.Millisecond {
		t.Fatalf("tokenBatchWindow = %v, want 50ms", tokenBatchWindow)
	}

	var firstReqAt time.Time
	fetcher.hook = func(ctx context.Context, reqNum int, relayID string, destNodeIDs []string) ([]relaytoken.Token, error, bool) {
		firstReqAt = time.Now()
		return nil, nil, false
	}

	c, err := New(Config{
		NetworkID:    testNetworkID,
		SourceNodeID: testSrcNodeID,
		TokenFetcher: fetcher,
		ProofSigner:  signer,
		RootCAs:      roots,
		Dialer:       localDialer(srv.port),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.EnsurePair(ctx, srv.entry(), key1, id1); err != nil {
		t.Fatalf("EnsurePair failed: %v", err)
	}
	if firstReqAt.Sub(start) > 500*time.Millisecond {
		t.Fatalf("first request waited %v, expected <= ~50ms window", firstReqAt.Sub(start))
	}
	if got := fmt.Sprint(c); got != diag.Redacted {
		t.Fatalf("Client string = %q, want %q", got, diag.Redacted)
	}
	c.Close()
	if !fetcher.allTokensZeroed() {
		t.Fatal("tokens were not zeroed")
	}
}

type funcTokenFetcher struct {
	fn func(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error)
}

func (f *funcTokenFetcher) RequestRelayTokens(ctx context.Context, relayID string, destNodeIDs []string) ([]relaytoken.Token, error) {
	return f.fn(ctx, relayID, destNodeIDs)
}
