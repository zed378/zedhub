package relayfeed

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/relayproto"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const testBufSize = 1 << 20

type recordingObserver struct {
	mu       sync.Mutex
	outcomes []Outcome
}

func (o *recordingObserver) ObserveFetchState(outcome Outcome) {
	o.mu.Lock()
	o.outcomes = append(o.outcomes, outcome)
	o.mu.Unlock()
}

func (o *recordingObserver) snapshot() []Outcome {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]Outcome, len(o.outcomes))
	copy(out, o.outcomes)
	return out
}

func (o *recordingObserver) reset() {
	o.mu.Lock()
	o.outcomes = nil
	o.mu.Unlock()
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(unixS int64) *fakeClock {
	return &fakeClock{now: time.Unix(unixS, 0).UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type hookStore struct {
	inner            Store
	onGetActiveRelay func(call int, ctx context.Context, relayID store.ID) (*store.Relay, error)
	onReadRelayState func(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error)
	getRelayCalls    atomic.Int32
}

func (s *hookStore) GetActiveRelay(ctx context.Context, relayID store.ID) (*store.Relay, error) {
	n := int(s.getRelayCalls.Add(1))
	if s.onGetActiveRelay != nil {
		return s.onGetActiveRelay(n, ctx, relayID)
	}
	return s.inner.GetActiveRelay(ctx, relayID)
}

func (s *hookStore) ReadRelayState(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error) {
	if s.onReadRelayState != nil {
		return s.onReadRelayState(ctx, nowUnix)
	}
	return s.inner.ReadRelayState(ctx, nowUnix)
}

type testEnv struct {
	t        *testing.T
	store    *sqlite.Store
	srv      *grpc.Server
	client   relayv1.RelayControlServiceClient
	conn     *grpc.ClientConn
	lis      *bufconn.Listener
	obs      *recordingObserver
	clock    *fakeClock
	relayID  store.ID
	relayPrv ed25519.PrivateKey
	relayPub [32]byte
}

func openTestSQLite(t *testing.T) *sqlite.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "relayfeed.db")
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testAudit(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "test-admin",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: `{}`,
		OccurredAt:   now,
	}
}

func addTestRelay(t *testing.T, s *sqlite.Store, name string, pub [32]byte, now int64) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.AddRelay(context.Background(), store.CreateRelayParams{
		RelayID:        id,
		Name:           name,
		Hostname:       name + ".zhlab.test",
		TLSServerName:  name + ".zhlab.test",
		TCPPort:        store.DefaultRelayTCPPort,
		UDPRelayPort:   0,
		UDPSTUNPort:    store.DefaultRelayUDPSTUNPort,
		IdentityPubKey: pub,
		NowUnix:        now,
		Audit:          testAudit(store.AuditActionRelayAdd, "relay", &id, now),
	})
	if err != nil {
		t.Fatalf("AddRelay(%s): %v", name, err)
	}
	return id
}

func addTestSigningKey(t *testing.T, s *sqlite.Store, seedStart byte, now int64) ([relayproto.PublicKeySize]byte, [relayproto.KeyIDSize]byte) {
	t.Helper()
	pub, kid, _ := syntheticPubKey(seedStart)
	if _, err := s.InsertPendingRelaySigningKey(context.Background(), store.CreateRelaySigningKeyParams{
		KeyID:      kid,
		PublicKey:  pub,
		CreatedAt:  now,
		ActivateAt: now,
		Audit:      testAudit(store.AuditActionRelayKeyGenerate, "relay_signing_key", nil, now),
	}); err != nil {
		t.Fatalf("InsertPendingRelaySigningKey: %v", err)
	}
	return pub, kid
}

func newBufconnEnv(t *testing.T, st Store, cfgMod func(*Config)) *testEnv {
	t.Helper()
	if cfgMod == nil {
		cfgMod = func(*Config) {}
	}
	obs := &recordingObserver{}
	clock := newFakeClock(testTimeUnix)
	cfg := Config{
		ControllerID: testControllerID,
		Store:        st,
		Observer:     obs,
		Now:          clock.Now,
	}
	cfgMod(&cfg)
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	lis := bufconn.Listen(testBufSize)
	srv := grpc.NewServer(
		grpc.ForceServerCodecV2(relayproto.Codec{}),
	)
	relayv1.RegisterRelayControlServiceServer(srv, h)
	go func() {
		_ = srv.Serve(lis)
	}()

	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodecV2(relayproto.Codec{})),
	)
	if err != nil {
		srv.Stop()
		_ = lis.Close()
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
	})

	return &testEnv{
		t:      t,
		srv:    srv,
		client: relayv1.NewRelayControlServiceClient(conn),
		conn:   conn,
		lis:    lis,
		obs:    obs,
		clock:  clock,
	}
}

func newRelayEnv(t *testing.T, withKey bool, cfgMod func(*Config)) *testEnv {
	t.Helper()
	sqlStore := openTestSQLite(t)
	pub, _, priv := syntheticPubKey(0x60)
	relayID := addTestRelay(t, sqlStore, "relay-main", pub, testTimeUnix)
	if withKey {
		addTestSigningKey(t, sqlStore, 0x10, testTimeUnix)
	}
	env := newBufconnEnv(t, sqlStore, cfgMod)
	env.store = sqlStore
	env.relayID = relayID
	env.relayPrv = priv
	env.relayPub = pub
	return env
}

func helloMsg(relayID string) *relayv1.FetchStateRequest {
	return &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Hello{
			Hello: &relayv1.RelayHello{
				RelayId:      relayID,
				MinimumMajor: 1,
				MaximumMajor: 1,
				MinimumMinor: 0,
				MaximumMinor: 0,
			},
		},
	}
}

func signProof(t *testing.T, priv ed25519.PrivateKey, ch *relayv1.RelayChallenge, relayID string) *relayv1.FetchStateRequest {
	t.Helper()
	var nonce [relayproto.NonceSize]byte
	copy(nonce[:], ch.GetNonce())
	sig, err := relayproto.SignChallenge(priv, relayproto.ChallengeTranscriptParams{
		ControllerID:  ch.GetControllerId(),
		RelayID:       relayID,
		Nonce:         nonce,
		SelectedMajor: ch.GetSelectedMajor(),
		SelectedMinor: ch.GetSelectedMinor(),
	})
	if err != nil {
		t.Fatalf("SignChallenge: %v", err)
	}
	return &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Proof{
			Proof: &relayv1.RelayProof{Signature: sig[:]},
		},
	}
}

func performExchange(t *testing.T, client relayv1.RelayControlServiceClient, helloRelayID, proofRelayID string, priv ed25519.PrivateKey) (*relayv1.RelayChallenge, *relayv1.RelayState, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := client.FetchState(ctx)
	if err != nil {
		return nil, nil, err
	}
	// Send reports io.EOF when the server has already ended the call; only Recv
	// returns its status.
	if err := stream.Send(helloMsg(helloRelayID)); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	chResp, err := stream.Recv()
	if err != nil {
		return nil, nil, err
	}
	ch := chResp.GetChallenge()
	if ch == nil {
		t.Fatalf("expected challenge response, got %v", chResp)
	}
	if err := stream.Send(signProof(t, priv, ch, proofRelayID)); err != nil && !errors.Is(err, io.EOF) {
		return ch, nil, err
	}
	stateResp, err := stream.Recv()
	if err != nil {
		return ch, nil, err
	}
	st := stateResp.GetState()
	if st == nil {
		t.Fatalf("expected state response, got %v", stateResp)
	}
	if _, eofErr := stream.Recv(); !errors.Is(eofErr, io.EOF) {
		t.Fatalf("expected EOF after state, got %v", eofErr)
	}
	return ch, st, nil
}

func TestHandlerSuccess(t *testing.T) {
	env := newRelayEnv(t, true, nil)
	ch, st, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), env.relayPrv)
	if err != nil {
		t.Fatalf("performExchange failed: %v", err)
	}
	if len(ch.GetNonce()) != relayproto.NonceSize {
		t.Fatalf("nonce length = %d, want %d", len(ch.GetNonce()), relayproto.NonceSize)
	}
	if ch.GetControllerId() != testControllerID {
		t.Fatalf("controller_id = %q, want %q", ch.GetControllerId(), testControllerID)
	}
	if ch.GetSelectedMajor() != 1 || ch.GetSelectedMinor() != 0 {
		t.Fatalf("selected version = %d.%d, want 1.0", ch.GetSelectedMajor(), ch.GetSelectedMinor())
	}
	if st.GetRevision() != 1 || len(st.GetKeys()) != 1 || st.GetControllerTimeUnixS() != testTimeUnix {
		t.Fatalf("unexpected relay state: rev=%d keys=%d time=%d", st.GetRevision(), len(st.GetKeys()), st.GetControllerTimeUnixS())
	}
	if got := env.obs.snapshot(); len(got) != 1 || got[0] != OutcomeSuccess {
		t.Fatalf("outcomes = %v, want [success]", got)
	}
}

func TestHandlerAllAuthRefusalsEqualStatusAndText(t *testing.T) {
	env := newRelayEnv(t, true, nil)

	// Add disabled, removed, and second active relay (for proof-for-another-relay & old key).
	disabledPub, _, disabledPrv := syntheticPubKey(0x70)
	disabledID := addTestRelay(t, env.store, "relay-disabled", disabledPub, testTimeUnix)
	if _, err := env.store.DisableRelay(context.Background(), store.RelayStateParams{
		RelayID: disabledID,
		NowUnix: testTimeUnix + 1,
		Audit:   testAudit(store.AuditActionRelayDisable, "relay", &disabledID, testTimeUnix+1),
	}); err != nil {
		t.Fatal(err)
	}

	removedPub, _, removedPrv := syntheticPubKey(0x78)
	removedID := addTestRelay(t, env.store, "relay-removed", removedPub, testTimeUnix)
	if _, err := env.store.RemoveRelay(context.Background(), store.RelayStateParams{
		RelayID: removedID,
		NowUnix: testTimeUnix + 1,
		Audit:   testAudit(store.AuditActionRelayRemove, "relay", &removedID, testTimeUnix+1),
	}); err != nil {
		t.Fatal(err)
	}

	otherPub, _, otherPrv := syntheticPubKey(0x80)
	otherID := addTestRelay(t, env.store, "relay-other", otherPub, testTimeUnix)

	unknownID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	_, _, unknownPrv := syntheticPubKey(0x90)

	// First obtain a real challenge/proof pair from a valid call for replay test.
	firstCh, _, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), env.relayPrv)
	if err != nil {
		t.Fatalf("initial valid exchange failed: %v", err)
	}
	replayedProof := signProof(t, env.relayPrv, firstCh, env.relayID.String())

	// Rotate main relay's identity key to test "old key" refusal.
	oldPrv := env.relayPrv
	newPub, _, newPrv := syntheticPubKey(0x98)
	curRelay, err := env.store.GetRelay(context.Background(), env.relayID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.store.UpdateRelay(context.Background(), store.UpdateRelayParams{
		RelayID:        env.relayID,
		Expected:       curRelay,
		Name:           curRelay.Name,
		Hostname:       curRelay.Hostname,
		TLSServerName:  curRelay.TLSServerName,
		TCPPort:        curRelay.TCPPort,
		UDPSTUNPort:    curRelay.UDPSTUNPort,
		IdentityPubKey: newPub,
		NowUnix:        testTimeUnix + 2,
		Audit:          testAudit(store.AuditActionRelayUpdate, "relay", &env.relayID, testTimeUnix+2),
	}); err != nil {
		t.Fatal(err)
	}

	assertSameUnauth := func(name string, ch *relayv1.RelayChallenge, callErr error, ref *string) {
		t.Helper()
		if ch == nil || len(ch.GetNonce()) != relayproto.NonceSize {
			t.Fatalf("%s: expected 32-byte challenge even on refusal, got %v", name, ch)
		}
		if callErr == nil {
			t.Fatalf("%s: expected Unauthenticated error, got nil", name)
		}
		st, ok := status.FromError(callErr)
		if !ok || st.Code() != codes.Unauthenticated {
			t.Fatalf("%s: got status %v, want Unauthenticated", name, callErr)
		}
		if *ref == "" {
			*ref = st.Message()
		} else if st.Message() != *ref {
			t.Fatalf("%s: message %q != %q", name, st.Message(), *ref)
		}
	}

	var refMsg string
	cases := []struct {
		name string
		run  func() (*relayv1.RelayChallenge, error)
	}{
		{"unknown relay", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, unknownID.String(), unknownID.String(), unknownPrv)
			return ch, err
		}},
		{"disabled relay", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, disabledID.String(), disabledID.String(), disabledPrv)
			return ch, err
		}},
		{"removed relay", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, removedID.String(), removedID.String(), removedPrv)
			return ch, err
		}},
		{"wrong signature", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), otherPrv)
			return ch, err
		}},
		{"old identity key", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), oldPrv)
			return ch, err
		}},
		{"proof for another relay", func() (*relayv1.RelayChallenge, error) {
			ch, _, err := performExchange(t, env.client, env.relayID.String(), otherID.String(), newPrv)
			return ch, err
		}},
		{"replayed proof on second call", func() (*relayv1.RelayChallenge, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := env.client.FetchState(ctx)
			if err != nil {
				return nil, err
			}
			if err := stream.Send(helloMsg(env.relayID.String())); err != nil {
				return nil, err
			}
			chResp, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			if err := stream.Send(replayedProof); err != nil {
				return chResp.GetChallenge(), err
			}
			_, err = stream.Recv()
			return chResp.GetChallenge(), err
		}},
		{"expired challenge", func() (*relayv1.RelayChallenge, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := env.client.FetchState(ctx)
			if err != nil {
				return nil, err
			}
			if err := stream.Send(helloMsg(env.relayID.String())); err != nil {
				return nil, err
			}
			chResp, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			ch := chResp.GetChallenge()
			// Advance fake clock past the 30s challenge TTL before sending the proof.
			env.clock.Advance(DefaultChallengeTTL)
			if err := stream.Send(signProof(t, newPrv, ch, env.relayID.String())); err != nil {
				return ch, err
			}
			_, err = stream.Recv()
			return ch, err
		}},
	}

	env.obs.reset()
	for _, tc := range cases {
		ch, err := tc.run()
		assertSameUnauth(tc.name, ch, err, &refMsg)
	}
	if refMsg == "" {
		t.Fatal("expected non-empty fixed Unauthenticated message")
	}
	outcomes := env.obs.snapshot()
	if len(outcomes) != len(cases) {
		t.Fatalf("outcomes count = %d, want %d", len(outcomes), len(cases))
	}
	for i, o := range outcomes {
		if o != OutcomeUnauthenticated {
			t.Fatalf("outcome[%d] = %q, want %q", i, o, OutcomeUnauthenticated)
		}
	}
}

func TestHandlerRemovedDuringExchangeGetsNothing(t *testing.T) {
	sqlStore := openTestSQLite(t)
	pub, _, priv := syntheticPubKey(0x61)
	relayID := addTestRelay(t, sqlStore, "relay-race", pub, testTimeUnix)
	addTestSigningKey(t, sqlStore, 0x11, testTimeUnix)

	var removed atomic.Bool
	hs := &hookStore{
		inner: sqlStore,
		onGetActiveRelay: func(call int, ctx context.Context, id store.ID) (*store.Relay, error) {
			r, err := sqlStore.GetActiveRelay(ctx, id)
			// After the first lookup succeeds, remove the relay before the second lookup.
			if call == 1 && err == nil {
				if _, remErr := sqlStore.RemoveRelay(ctx, store.RelayStateParams{
					RelayID: id,
					NowUnix: testTimeUnix + 1,
					Audit:   testAudit(store.AuditActionRelayRemove, "relay", &id, testTimeUnix+1),
				}); remErr != nil {
					return nil, remErr
				}
				removed.Store(true)
			}
			return r, err
		},
		onReadRelayState: func(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error) {
			t.Error("ReadRelayState must not be called when relay was removed during exchange")
			return sqlStore.ReadRelayState(ctx, nowUnix)
		},
	}

	env := newBufconnEnv(t, hs, nil)
	ch, st, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv)
	if !removed.Load() {
		t.Fatal("relay was not removed between lookups")
	}
	if ch == nil || st != nil {
		t.Fatalf("expected challenge and nil state, got ch=%v st=%v", ch, st)
	}
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("err = %v, want Unauthenticated", err)
	}
	if hs.getRelayCalls.Load() != 2 {
		t.Fatalf("GetActiveRelay calls = %d, want 2", hs.getRelayCalls.Load())
	}
	if got := env.obs.snapshot(); len(got) != 1 || got[0] != OutcomeUnauthenticated {
		t.Fatalf("outcomes = %v, want [unauthenticated]", got)
	}
}

func TestHandlerUnknownRelayRunsSameSteps(t *testing.T) {
	sqlStore := openTestSQLite(t)
	addTestSigningKey(t, sqlStore, 0x12, testTimeUnix)
	hs := &hookStore{
		inner: sqlStore,
		onReadRelayState: func(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error) {
			t.Error("ReadRelayState must not be called for unknown relay")
			return sqlStore.ReadRelayState(ctx, nowUnix)
		},
	}
	env := newBufconnEnv(t, hs, nil)
	unknownID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	_, _, unknownPrv := syntheticPubKey(0x91)
	ch, st, callErr := performExchange(t, env.client, unknownID.String(), unknownID.String(), unknownPrv)
	if ch == nil || len(ch.GetNonce()) != relayproto.NonceSize {
		t.Fatalf("unknown relay did not receive 32-byte challenge: %v", ch)
	}
	if st != nil || status.Code(callErr) != codes.Unauthenticated {
		t.Fatalf("unknown relay got st=%v err=%v, want nil and Unauthenticated", st, callErr)
	}
	if hs.getRelayCalls.Load() != 2 {
		t.Fatalf("unknown relay GetActiveRelay calls = %d, want 2", hs.getRelayCalls.Load())
	}
}

func TestHandlerRevisionZeroReturnsUnavailable(t *testing.T) {
	env := newRelayEnv(t, false, nil)
	ch, st, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), env.relayPrv)
	if ch == nil || st != nil {
		t.Fatalf("expected challenge and nil state, got ch=%v st=%v", ch, st)
	}
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.Unavailable || s.Message() == "" {
		t.Fatalf("err = %v, want Unavailable with fixed text", err)
	}
	if got := env.obs.snapshot(); len(got) != 1 || got[0] != OutcomeUnavailable {
		t.Fatalf("outcomes = %v, want [unavailable]", got)
	}
}

func TestHandlerExtraMessageAfterProof(t *testing.T) {
	env := newRelayEnv(t, true, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := env.client.FetchState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(helloMsg(env.relayID.String())); err != nil {
		t.Fatal(err)
	}
	chResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(signProof(t, env.relayPrv, chResp.GetChallenge(), env.relayID.String())); err != nil {
		t.Fatal(err)
	}
	// Send an extra message immediately after the proof. The handler must never
	// process it or emit a second response, and the call must end promptly.
	_ = stream.Send(helloMsg(env.relayID.String()))

	stateCount := 0
	for {
		resp, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			t.Fatalf("unexpected error after extra message: %v", recvErr)
		}
		if resp.GetState() != nil {
			stateCount++
		} else {
			t.Fatalf("unexpected extra non-state response: %v", resp)
		}
	}
	if stateCount > 1 {
		t.Fatalf("received %d states, want at most 1", stateCount)
	}
}

func TestHandlerLimitsBeforeDBWork(t *testing.T) {
	sqlStore := openTestSQLite(t)
	pub, _, priv := syntheticPubKey(0x62)
	relayID := addTestRelay(t, sqlStore, "relay-lim", pub, testTimeUnix)
	addTestSigningKey(t, sqlStore, 0x13, testTimeUnix)

	t.Run("per_source_limit", func(t *testing.T) {
		var dbCalls atomic.Int32
		hs := &hookStore{
			inner: sqlStore,
			onGetActiveRelay: func(_ int, ctx context.Context, id store.ID) (*store.Relay, error) {
				dbCalls.Add(1)
				return sqlStore.GetActiveRelay(ctx, id)
			},
		}
		src := netip.MustParseAddr("198.51.100.10")
		env := newBufconnEnv(t, hs, func(c *Config) {
			c.SourceIP = func(context.Context) (netip.Addr, bool) { return src, true }
		})
		for i := 0; i < DefaultPerSourceRatePerMin; i++ {
			if _, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv); err != nil {
				t.Fatalf("exchange %d failed: %v", i, err)
			}
		}
		before := dbCalls.Load()
		env.obs.reset()
		_, st, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv)
		if st != nil || status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("6th call got st=%v err=%v, want ResourceExhausted", st, err)
		}
		if dbCalls.Load() != before {
			t.Fatalf("limited call touched database: before=%d after=%d", before, dbCalls.Load())
		}
		if got := env.obs.snapshot(); len(got) != 1 || got[0] != OutcomeLimited {
			t.Fatalf("outcomes = %v, want [limited]", got)
		}
		// Advance 1 minute: per-source budget refills.
		env.clock.Advance(time.Minute)
		if _, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv); err != nil {
			t.Fatalf("exchange after 1m refill failed: %v", err)
		}
	})

	t.Run("bounded_source_table", func(t *testing.T) {
		clock := newFakeClock(testTimeUnix)
		lim := newLimiter(limiterConfig{
			maxConcurrent:     DefaultMaxConcurrentExchanges,
			globalRatePerSec:  100,
			perSourcePerMin:   1,
			maxTrackedSources: 3,
			now:               clock.Now,
		})
		s1 := netip.MustParseAddr("198.51.100.1")
		s2 := netip.MustParseAddr("198.51.100.2")
		s3 := netip.MustParseAddr("198.51.100.3")
		s4 := netip.MustParseAddr("198.51.100.4")
		for _, addr := range []netip.Addr{s1, s2, s3} {
			rel, err := lim.Acquire(addr, true)
			if err != nil {
				t.Fatalf("acquire %s: %v", addr, err)
			}
			rel()
		}
		// All 3 slots are active/throttled: a 4th source is refused without evicting s1..s3.
		if _, err := lim.Acquire(s4, true); !errors.Is(err, errLimited) {
			t.Fatalf("4th source err = %v, want errLimited", err)
		}
		if _, err := lim.Acquire(s1, true); !errors.Is(err, errLimited) {
			t.Fatalf("s1 throttle was evicted: %v", err)
		}
		// Once buckets refill (1m), s4 reclaims an idle slot and the table stays bounded.
		clock.Advance(time.Minute)
		rel, err := lim.Acquire(s4, true)
		if err != nil {
			t.Fatalf("s4 after refill: %v", err)
		}
		rel()
		if got := lim.trackedSources(); got != 3 {
			t.Fatalf("trackedSources = %d, want 3", got)
		}
	})

	t.Run("global_rate_limit", func(t *testing.T) {
		var dbCalls atomic.Int32
		hs := &hookStore{
			inner: sqlStore,
			onGetActiveRelay: func(_ int, ctx context.Context, id store.ID) (*store.Relay, error) {
				dbCalls.Add(1)
				return sqlStore.GetActiveRelay(ctx, id)
			},
		}
		env := newBufconnEnv(t, hs, func(c *Config) {
			c.GlobalRatePerSec = 2
		})
		for i := 0; i < 2; i++ {
			if _, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv); err != nil {
				t.Fatalf("call %d failed: %v", i, err)
			}
		}
		before := dbCalls.Load()
		_, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv)
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("3rd call err = %v, want ResourceExhausted", err)
		}
		if dbCalls.Load() != before {
			t.Fatalf("rate-limited call touched database")
		}
	})

	t.Run("concurrency_limit", func(t *testing.T) {
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		hs := &hookStore{
			inner: sqlStore,
			onGetActiveRelay: func(_ int, ctx context.Context, id store.ID) (*store.Relay, error) {
				select {
				case entered <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return sqlStore.GetActiveRelay(ctx, id)
			},
		}
		env := newBufconnEnv(t, hs, func(c *Config) {
			c.MaxConcurrent = 1
		})

		done := make(chan error, 1)
		go func() {
			_, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv)
			done <- err
		}()
		<-entered

		_, _, err := performExchange(t, env.client, relayID.String(), relayID.String(), priv)
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("concurrent 2nd call err = %v, want ResourceExhausted", err)
		}
		close(release)
		if firstErr := <-done; firstErr != nil {
			t.Fatalf("first call failed: %v", firstErr)
		}
	})
}

func TestHandlerStalledClientAndCancelNoLeak(t *testing.T) {
	env := newRelayEnv(t, true, func(c *Config) {
		c.ExchangeTimeout = 150 * time.Millisecond
	})
	// Warm up bufconn and SQLite pool before capturing the steady-state baseline.
	if _, _, err := performExchange(t, env.client, env.relayID.String(), env.relayID.String(), env.relayPrv); err != nil {
		t.Fatalf("warmup exchange failed: %v", err)
	}
	baseGoroutines := runtime.NumGoroutine()

	// 1. Stalled before hello.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	stream, err := env.client.FetchState(ctx)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	start := time.Now()
	_, err = stream.Recv()
	elapsed := time.Since(start)
	cancel()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("stalled-before-hello err = %v, want DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("stalled-before-hello took %s, expected near 150ms", elapsed)
	}

	// 2. Stalled after receiving challenge.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	stream2, err := env.client.FetchState(ctx2)
	if err != nil {
		cancel2()
		t.Fatal(err)
	}
	if err := stream2.Send(helloMsg(env.relayID.String())); err != nil {
		cancel2()
		t.Fatal(err)
	}
	if _, err := stream2.Recv(); err != nil {
		cancel2()
		t.Fatal(err)
	}
	start = time.Now()
	_, err = stream2.Recv()
	elapsed = time.Since(start)
	cancel2()
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("stalled-after-challenge err = %v, want DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("stalled-after-challenge took %s, expected near 150ms", elapsed)
	}

	// 3. Cancelled context ends promptly.
	ctx3, cancel3 := context.WithCancel(context.Background())
	stream3, err := env.client.FetchState(ctx3)
	if err != nil {
		cancel3()
		t.Fatal(err)
	}
	cancel3()
	if _, err := stream3.Recv(); status.Code(err) != codes.Canceled {
		t.Fatalf("canceled err = %v, want Canceled", err)
	}

	// Wait briefly for gRPC transport teardown and check no goroutines leaked.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine count did not settle: before=%d after=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestHandlerShutdownEndsStalledExchange(t *testing.T) {
	env := newRelayEnv(t, true, func(c *Config) {
		c.ExchangeTimeout = 5 * time.Second
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := env.client.FetchState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(helloMsg(env.relayID.String())); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	stopped := make(chan struct{})
	go func() {
		env.srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Stop blocked on stalled FetchState stream")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("shutdown took too long")
	}
}

// cancelingStream belongs to a client that hangs up as soon as it has the message.
type cancelingStream struct {
	grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]
	ctx    context.Context
	cancel context.CancelFunc
	err    error
}

func (s cancelingStream) Context() context.Context { return s.ctx }

func (s cancelingStream) Send(*relayv1.FetchStateResponse) error {
	s.cancel()
	time.Sleep(time.Millisecond) // the waiting select sees the canceled context first
	return s.err
}

func TestSendWithContext_ClientLeavesAfterTheMessage(t *testing.T) {
	for _, want := range []error{nil, io.ErrClosedPipe} {
		ctx, cancel := context.WithCancel(t.Context())
		if err := sendWithContext(ctx, cancelingStream{ctx: ctx, cancel: cancel, err: want}, nil); !errors.Is(err, want) {
			t.Fatalf("sendWithContext = %v, want %v", err, want)
		}
	}
}
