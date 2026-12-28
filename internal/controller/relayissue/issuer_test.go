package relayissue_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/relayissue"
	"github.com/zed378/zedhub/internal/controller/relaykey"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	testControllerID = "controller.issue.test"
	testNowUnix      = int64(1770000000)
)

type testKeyPair struct {
	key relaykey.Key
	pub [relaykey.PublicKeySize]byte
	id  [relaykey.KeyIDSize]byte
}

func makeTestKeyPair(t *testing.T, tag byte) testKeyPair {
	t.Helper()
	var seed [relaykey.SeedSize]byte
	for i := range seed {
		seed[i] = tag + byte(i*7+3)
	}
	k := relaykey.FromSeed(seed)
	pub, ok := k.PublicKey()
	if !ok {
		t.Fatal("PublicKey failed")
	}
	id, ok := k.KeyID()
	if !ok {
		t.Fatal("KeyID failed")
	}
	return testKeyPair{key: k, pub: pub, id: id}
}

func makeTestID(t *testing.T, fill byte) store.ID {
	t.Helper()
	var id store.ID
	for i := range id {
		id[i] = fill
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func makeTestPubKey(fill byte) [32]byte {
	var pk [32]byte
	for i := range pk {
		pk[i] = fill + byte(i)
	}
	return pk
}

func i64(v int64) *int64 { return &v }

type fakeStore struct {
	mu sync.Mutex

	activeRelays map[store.ID]*store.Relay
	relayErr     error

	nodes   map[nodeLookupKey]*store.NodeRecord
	nodeErr error

	signingKeys    []store.RelaySigningKey
	signingKeyPage int // 0 means all in one page
	keyListCalls   int
	keyListErr     error
	keyListErrPage int // 1-based page number to fail on

	eligibility map[eligKey]*store.RelayTokenEligibility
	eligErr     map[store.ID]error
	eligHook    func(ctx context.Context, destID store.ID) error
	eligCalls   int
}

type nodeLookupKey struct {
	netID  store.ID
	nodeID store.ID
}

type eligKey struct {
	netID store.ID
	srcID store.ID
	dstID store.ID
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		activeRelays: make(map[store.ID]*store.Relay),
		nodes:        make(map[nodeLookupKey]*store.NodeRecord),
		eligibility:  make(map[eligKey]*store.RelayTokenEligibility),
		eligErr:      make(map[store.ID]error),
	}
}

func (f *fakeStore) GetNode(_ context.Context, networkID, nodeID store.ID) (*store.NodeRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nodeErr != nil {
		return nil, f.nodeErr
	}
	rec, ok := f.nodes[nodeLookupKey{netID: networkID, nodeID: nodeID}]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *rec
	return &cp, nil
}

func (f *fakeStore) GetActiveRelay(_ context.Context, relayID store.ID) (*store.Relay, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.relayErr != nil {
		return nil, f.relayErr
	}
	r, ok := f.activeRelays[relayID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *r
	return &cp, nil
}

func (f *fakeStore) ListRelaySigningKeys(_ context.Context, req store.PageRequest) (*store.Page[store.RelaySigningKey], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keyListCalls++
	pageNum := 1
	start := 0
	if req.Cursor != "" {
		switch req.Cursor {
		case "p2":
			pageNum = 2
			start = f.signingKeyPage
		case "p3":
			pageNum = 3
			start = f.signingKeyPage * 2
		default:
			return nil, errors.New("bad cursor")
		}
	}
	if f.keyListErr != nil && (f.keyListErrPage == 0 || f.keyListErrPage == pageNum) {
		return nil, f.keyListErr
	}
	if f.signingKeyPage <= 0 || start+f.signingKeyPage >= len(f.signingKeys) {
		out := append([]store.RelaySigningKey(nil), f.signingKeys[min(start, len(f.signingKeys)):]...)
		return &store.Page[store.RelaySigningKey]{Items: out}, nil
	}
	end := start + f.signingKeyPage
	out := append([]store.RelaySigningKey(nil), f.signingKeys[start:end]...)
	next := "p2"
	if pageNum == 2 {
		next = "p3"
	}
	return &store.Page[store.RelaySigningKey]{Items: out, NextCursor: next}, nil
}

func (f *fakeStore) LookupRelayTokenEligibility(ctx context.Context, networkID, sourceNodeID, destNodeID store.ID, nowUnix int64) (*store.RelayTokenEligibility, error) {
	f.mu.Lock()
	f.eligCalls++
	hook := f.eligHook
	err := f.eligErr[destNodeID]
	el, ok := f.eligibility[eligKey{netID: networkID, srcID: sourceNodeID, dstID: destNodeID}]
	var cp store.RelayTokenEligibility
	if ok {
		cp = *el
	}
	f.mu.Unlock()

	if hook != nil {
		if hErr := hook(ctx, destNodeID); hErr != nil {
			return nil, hErr
		}
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, store.ErrNotFound
	}
	if cp.SourceNodeID == cp.DestNodeID {
		return nil, store.ErrNotFound
	}
	minExpiry := nowUnix + store.RelayKeyExpiryMarginSeconds
	if cp.SourceKeyExpires <= minExpiry || cp.DestKeyExpires <= minExpiry {
		return nil, store.ErrNotFound
	}
	return &cp, nil
}

type fakeKeyLoader struct {
	mu    sync.Mutex
	keys  map[[relaykey.KeyIDSize]byte]relaykey.Key
	loads map[[relaykey.KeyIDSize]byte]int
	err   error
	hook  func(id [relaykey.KeyIDSize]byte) (relaykey.Key, error)
}

func newFakeKeyLoader() *fakeKeyLoader {
	return &fakeKeyLoader{
		keys:  make(map[[relaykey.KeyIDSize]byte]relaykey.Key),
		loads: make(map[[relaykey.KeyIDSize]byte]int),
	}
}

func (l *fakeKeyLoader) Load(id [relaykey.KeyIDSize]byte) (relaykey.Key, error) {
	l.mu.Lock()
	l.loads[id]++
	err := l.err
	hook := l.hook
	k, ok := l.keys[id]
	l.mu.Unlock()

	if hook != nil {
		return hook(id)
	}
	if err != nil {
		return relaykey.Key{}, err
	}
	if !ok {
		return relaykey.Key{}, relaykey.ErrNotFound
	}
	return k, nil
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

type seqRand struct {
	mu  sync.Mutex
	ctr byte
}

func (r *seqRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ctr++
	for i := range p {
		p[i] = r.ctr + byte(i)
	}
	return len(p), nil
}

func newTestIssuer(t *testing.T, st relayissue.Store, kl relayissue.KeyLoader, nowFn func() time.Time, rng io.Reader) *relayissue.Issuer {
	t.Helper()
	iss, err := relayissue.New(relayissue.Config{
		Store:        st,
		Keys:         kl,
		ControllerID: testControllerID,
		Now:          nowFn,
		Rand:         rng,
	})
	if err != nil {
		t.Fatalf("relayissue.New: %v", err)
	}
	return iss
}

func setupActive(st *fakeStore, kl *fakeKeyLoader, relayID store.ID, kp testKeyPair, activateAt int64) {
	st.activeRelays[relayID] = &store.Relay{RelayID: relayID, Enabled: true}
	st.signingKeys = []store.RelaySigningKey{
		{KeyID: kp.id, PublicKey: kp.pub, CreatedAt: activateAt, ActivateAt: activateAt},
	}
	kl.keys[kp.id] = kp.key
}

func addActiveSourceNode(st *fakeStore, netID, srcID store.ID, machinePub [32]byte) {
	st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}] = &store.NodeRecord{
		Node: store.Node{
			NodeID:        srcID,
			NetworkID:     netID,
			MachinePubKey: machinePub,
			State:         store.NodeStateActive,
		},
	}
}

func acceptProof(relaytoken.Claims) error { return nil }

func TestNewIssuer_ConfigValidation(t *testing.T) {
	st := newFakeStore()
	kl := newFakeKeyLoader()

	cases := []struct {
		name string
		cfg  relayissue.Config
	}{
		{"nil_store", relayissue.Config{Keys: kl, ControllerID: testControllerID}},
		{"nil_keys", relayissue.Config{Store: st, ControllerID: testControllerID}},
		{"empty_controller_id", relayissue.Config{Store: st, Keys: kl, ControllerID: ""}},
		{"control_char_controller_id", relayissue.Config{Store: st, Keys: kl, ControllerID: "ctrl\n.test"}},
		{"oversized_controller_id", relayissue.Config{Store: st, Keys: kl, ControllerID: strings.Repeat("a", relaytoken.MaxControllerIDBytes+1)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := relayissue.New(tc.cfg); !errors.Is(err, relayissue.ErrInvalidConfig) {
				t.Fatalf("New(%s) err = %v, want ErrInvalidConfig", tc.name, err)
			}
		})
	}
}

func TestIssueRelayTokens_RefusalShapesIdentical(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600

	type scenario struct {
		name  string
		setup func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (reqPeer store.ID, leaseExp int64)
	}
	cases := []scenario{
		{
			name: "no_grant_or_unknown_peer",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				return dstID, lease
			},
		},
		{
			name: "node_itself",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				// Even if a buggy store returned eligibility for self, issuer must refuse.
				st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: srcID}] = &store.RelayTokenEligibility{
					NetworkID:        netID,
					SourceNodeID:     srcID,
					SourceNodePubKey: makeTestPubKey(0x01),
					SourceKeyExpires: now + 7200,
					DestNodeID:       srcID,
					DestNodePubKey:   makeTestPubKey(0x01),
					DestKeyExpires:   now + 7200,
				}
				return srcID, lease
			},
		},
		{
			name: "source_key_below_token_ttl_margin",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				// Passes LookupRelayTokenEligibility (expires_at > now+300) but session_max < now+300.
				st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
					NetworkID:        netID,
					SourceNodeID:     srcID,
					SourceNodePubKey: makeTestPubKey(0x01),
					SourceKeyExpires: now + 599,
					DestNodeID:       dstID,
					DestNodePubKey:   makeTestPubKey(0x02),
					DestKeyExpires:   now + 7200,
				}
				return dstID, lease
			},
		},
		{
			name: "dest_key_below_token_ttl_margin",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
					NetworkID:        netID,
					SourceNodeID:     srcID,
					SourceNodePubKey: makeTestPubKey(0x01),
					SourceKeyExpires: now + 7200,
					DestNodeID:       dstID,
					DestNodePubKey:   makeTestPubKey(0x02),
					DestKeyExpires:   now + 599,
				}
				return dstID, lease
			},
		},
		{
			name: "source_key_expired",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
					NetworkID:        netID,
					SourceNodeID:     srcID,
					SourceNodePubKey: makeTestPubKey(0x01),
					SourceKeyExpires: now + 300,
					DestNodeID:       dstID,
					DestNodePubKey:   makeTestPubKey(0x02),
					DestKeyExpires:   now + 7200,
				}
				return dstID, lease
			},
		},
		{
			name: "lease_below_token_expires_at",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
					NetworkID:        netID,
					SourceNodeID:     srcID,
					SourceNodePubKey: makeTestPubKey(0x01),
					SourceKeyExpires: now + 7200,
					DestNodeID:       dstID,
					DestNodePubKey:   makeTestPubKey(0x02),
					DestKeyExpires:   now + 7200,
				}
				return dstID, now + relaytoken.MaxTokenTTLSeconds - 1
			},
		},
		{
			name: "unknown_disabled_or_removed_relay",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				delete(st.activeRelays, relayID)
				return dstID, lease
			},
		},
		{
			name: "no_active_signing_key",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				st.activeRelays[relayID] = &store.Relay{RelayID: relayID, Enabled: true}
				st.signingKeys = nil
				return dstID, lease
			},
		},
		{
			name: "only_pending_signing_key",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now+1)
				return dstID, lease
			},
		},
		{
			name: "source_node_missing",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				delete(st.nodes, nodeLookupKey{netID: netID, nodeID: srcID})
				return dstID, lease
			},
		},
		{
			name: "source_node_inactive",
			setup: func(st *fakeStore, kl *fakeKeyLoader, kp testKeyPair) (store.ID, int64) {
				setupActive(st, kl, relayID, kp, now-10)
				st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}].Node.State = store.NodeStateDisabled
				return dstID, lease
			},
		},
	}

	var refWire []byte
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := makeTestKeyPair(t, 0x10)
			st := newFakeStore()
			kl := newFakeKeyLoader()
			setupActive(st, kl, relayID, kp, now-10)
			addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
			peerID, leaseExp := tc.setup(st, kl, kp)
			// Use the same dest_node_id string for wire comparison across all cases except node_itself.
			destStr := peerID.String()
			iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
			defer iss.Close()

			req := &controlv1.RelayTokenRequest{
				RequestId:   7,
				RelayId:     relayID.String(),
				DestNodeIds: []string{destStr},
			}
			resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, leaseExp, req)
			if err != nil {
				t.Fatalf("unexpected error for refusal case %s: %v", tc.name, err)
			}
			if err := controlproto.ValidateRelayTokenResponseMatchesRequest(req, resp); err != nil {
				t.Fatalf("ValidateRelayTokenResponseMatchesRequest: %v", err)
			}
			if len(resp.Results) != 1 || len(resp.Results[0].Token) != 0 {
				t.Fatalf("expected single empty token, got %+v", resp.Results)
			}
			if peerID == dstID {
				wire, err := proto.Marshal(resp)
				if err != nil {
					t.Fatal(err)
				}
				if refWire == nil {
					refWire = wire
				} else if !bytes.Equal(wire, refWire) {
					t.Fatalf("refusal wire shape differs for %s: got %x, want %x", tc.name, wire, refWire)
				}
			}
		})
	}
}

func TestIssueRelayTokens_ClaimsAndVerifierAdmit(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	srcMach := makeTestPubKey(0x30)
	srcPub := makeTestPubKey(0x10)
	dstPub := makeTestPubKey(0x20)
	now := testNowUnix
	lease := now + 1800
	kp := makeTestKeyPair(t, 0x31)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	setupActive(st, kl, relayID, kp, now-100)
	addActiveSourceNode(st, netID, srcID, srcMach)
	st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
		NetworkID:        netID,
		SourceNodeID:     srcID,
		SourceNodePubKey: srcPub,
		SourceKeyExpires: now + 7200,
		DestNodeID:       dstID,
		DestNodePubKey:   dstPub,
		DestKeyExpires:   now + 7200,
	}

	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	}
	resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("IssueRelayTokens: %v", err)
	}
	if err := controlproto.ValidateRelayTokenResponseMatchesRequest(req, resp); err != nil {
		t.Fatalf("response validation: %v", err)
	}
	tokWire := resp.Results[0].Token
	parsed, err := relaytoken.Parse(tokWire)
	if err != nil {
		t.Fatalf("relaytoken.Parse: %v", err)
	}
	c := parsed.Claims
	if c.Version != relaytoken.Version ||
		c.KeyID != kp.id ||
		c.ControllerID != testControllerID ||
		c.RelayID != relayID.String() ||
		c.NetworkID != netID.String() ||
		c.SourceNodeID != srcID.String() ||
		c.SourceMachinePubKey != srcMach ||
		c.SourceNodePubKey != srcPub ||
		c.DestNodeID != dstID.String() ||
		c.DestNodePubKey != dstPub ||
		c.TransportScope != relaytoken.TransportScopeTCPTLS ||
		c.IssuedAt != now ||
		c.NotBefore != now ||
		c.ExpiresAt != now+relaytoken.MaxTokenTTLSeconds ||
		c.SessionMax != lease {
		t.Fatalf("unexpected claims")
	}

	verifier := relaytoken.NewVerifier()
	if err := verifier.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      relayID.String(),
		ControllerID: testControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: kp.id, PublicKey: kp.pub}},
	}); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	adm, err := verifier.AdmitWithProof(tokWire, time.Unix(now+5, 0), acceptProof)
	if err != nil {
		t.Fatalf("AdmitWithProof: %v", err)
	}
	if adm.KeyID != kp.id || adm.NetworkID != netID.String() || adm.SourceNodeID != srcID.String() ||
		adm.SourceMachinePubKey != srcMach || adm.DestNodeID != dstID.String() || adm.SessionMax != lease {
		t.Fatalf("unexpected admission")
	}

	// Second call mints a distinct TokenID.
	req.RequestId = 2
	resp2, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("second IssueRelayTokens: %v", err)
	}
	parsed2, err := relaytoken.Parse(resp2.Results[0].Token)
	if err != nil {
		t.Fatalf("second Parse: %v", err)
	}
	if parsed2.Claims.TokenID == c.TokenID {
		t.Fatal("expected distinct TokenID per issued token")
	}
}

func TestIssueRelayTokens_SessionMaxBounds(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	exp := now + relaytoken.MaxTokenTTLSeconds

	cases := []struct {
		name      string
		lease     int64
		srcKeyExp int64
		dstKeyExp int64
		wantEmpty bool
		wantMax   int64
	}{
		{"lease_bound", now + 1000, now + 9000, now + 9000, false, now + 1000},
		{"lease_exact_expires_at", exp, now + 9000, now + 9000, false, exp},
		{"lease_below_expires_at_refused", exp - 1, now + 9000, now + 9000, true, 0},
		{"src_key_bound", now + 9000, now + 1500, now + 9000, false, now + 1200},
		{"src_key_exact_expires_at", now + 9000, exp + 300, now + 9000, false, exp},
		{"src_key_below_expires_at_refused", now + 9000, exp + 299, now + 9000, true, 0},
		{"dst_key_bound", now + 9000, now + 9000, now + 1400, false, now + 1100},
		{"dst_key_exact_expires_at", now + 9000, now + 9000, exp + 300, false, exp},
		{"dst_key_below_expires_at_refused", now + 9000, now + 9000, exp + 299, true, 0},
		{"day_cap_bound", now + 200000, now + 200000, now + 200000, false, now + relaytoken.MaxSessionSeconds},
		{"overflow_safe_day_cap", math.MaxInt64, math.MaxInt64, math.MaxInt64, false, now + relaytoken.MaxSessionSeconds},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := makeTestKeyPair(t, 0x41)
			st := newFakeStore()
			kl := newFakeKeyLoader()
			setupActive(st, kl, relayID, kp, now-10)
			addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
			st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
				NetworkID:        netID,
				SourceNodeID:     srcID,
				SourceNodePubKey: makeTestPubKey(0x01),
				SourceKeyExpires: tc.srcKeyExp,
				DestNodeID:       dstID,
				DestNodePubKey:   makeTestPubKey(0x02),
				DestKeyExpires:   tc.dstKeyExp,
			}
			iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
			defer iss.Close()

			req := &controlv1.RelayTokenRequest{
				RequestId:   1,
				RelayId:     relayID.String(),
				DestNodeIds: []string{dstID.String()},
			}
			resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, tc.lease, req)
			if err != nil {
				t.Fatalf("IssueRelayTokens: %v", err)
			}
			tok := resp.Results[0].Token
			if tc.wantEmpty {
				if len(tok) != 0 {
					t.Fatalf("expected empty token, got %d bytes", len(tok))
				}
				return
			}
			parsed, err := relaytoken.Parse(tok)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if parsed.Claims.SessionMax != tc.wantMax {
				t.Fatalf("SessionMax = %d, want %d", parsed.Claims.SessionMax, tc.wantMax)
			}
		})
	}
}

func TestIssueRelayTokens_KeyCachingRotationRetireCompromiseClose(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600

	k1 := makeTestKeyPair(t, 0x11)
	k2 := makeTestKeyPair(t, 0x22)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	st.activeRelays[relayID] = &store.Relay{RelayID: relayID, Enabled: true}
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
	st.signingKeys = []store.RelaySigningKey{
		{KeyID: k1.id, PublicKey: k1.pub, CreatedAt: now - 100, ActivateAt: now - 100},
	}
	st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
		NetworkID:        netID,
		SourceNodeID:     srcID,
		SourceNodePubKey: makeTestPubKey(0x01),
		SourceKeyExpires: now + 7200,
		DestNodeID:       dstID,
		DestNodePubKey:   makeTestPubKey(0x02),
		DestKeyExpires:   now + 7200,
	}
	kl.keys[k1.id] = k1.key
	kl.keys[k2.id] = k2.key

	curNow := now
	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(curNow, 0) }, &seqRand{})
	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	}

	// First two calls reuse cached K1 while reading metadata every call.
	for i := 1; i <= 2; i++ {
		req.RequestId = uint64(i)
		resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		p, err := relaytoken.Parse(resp.Results[0].Token)
		if err != nil || p.Claims.KeyID != k1.id {
			t.Fatalf("call %d unexpected key: err=%v", i, err)
		}
	}
	if kl.loads[k1.id] != 1 {
		t.Fatalf("expected K1 loaded once (cached), got %d", kl.loads[k1.id])
	}
	if st.keyListCalls != 2 {
		t.Fatalf("expected metadata read on every call (2), got %d", st.keyListCalls)
	}

	// Rotation to K2: K1 must stop being used and must be zeroed.
	st.signingKeys = []store.RelaySigningKey{
		{KeyID: k1.id, PublicKey: k1.pub, CreatedAt: now - 100, ActivateAt: now - 100, VerifyUntil: i64(now + 600)},
		{KeyID: k2.id, PublicKey: k2.pub, CreatedAt: now, ActivateAt: now},
	}
	req.RequestId = 3
	resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("rotation call: %v", err)
	}
	p, err := relaytoken.Parse(resp.Results[0].Token)
	if err != nil || p.Claims.KeyID != k2.id {
		t.Fatalf("expected K2 after rotation, err=%v", err)
	}
	if _, ok := k1.key.PublicKey(); ok {
		t.Fatal("replaced key K1 was not zeroed")
	}

	// Compromise K2 with no replacement: empty tokens immediately and K2 zeroed.
	st.signingKeys[1].RetiredAt = i64(now)
	st.signingKeys[1].CompromisedAt = i64(now)
	// K1 still has verify_until > now, so Select falls back to K1; also retire K1 so no key is active.
	st.signingKeys[0].RetiredAt = i64(now)
	req.RequestId = 4
	resp, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("compromised call returned error: %v", err)
	}
	if len(resp.Results[0].Token) != 0 {
		t.Fatal("expected empty token when all keys retired/compromised")
	}
	if _, ok := k2.key.PublicKey(); ok {
		t.Fatal("evicted key K2 was not zeroed")
	}

	// Re-activate fresh K3 and verify Close zeroes it and refuses subsequent calls.
	k3 := makeTestKeyPair(t, 0x33)
	st.signingKeys = []store.RelaySigningKey{
		{KeyID: k3.id, PublicKey: k3.pub, CreatedAt: now, ActivateAt: now},
	}
	kl.keys[k3.id] = k3.key
	req.RequestId = 5
	resp, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil || len(resp.Results[0].Token) == 0 {
		t.Fatalf("K3 call failed: %v", err)
	}
	iss.Close()
	iss.Close() // idempotent
	if _, ok := k3.key.PublicKey(); ok {
		t.Fatal("cached key K3 was not zeroed on Close")
	}
	req.RequestId = 6
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrClosed) || resp != nil {
		t.Fatalf("call after Close = (%v, %v), want (nil, ErrClosed)", resp, err)
	}
}

func TestIssueRelayTokens_KeyMetadataPaginationAndCompromisedFallback(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600

	k1 := makeTestKeyPair(t, 0x51)
	k2 := makeTestKeyPair(t, 0x62)
	kOld := makeTestKeyPair(t, 0x73)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	st.activeRelays[relayID] = &store.Relay{RelayID: relayID, Enabled: true}
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
	st.signingKeyPage = 1
	st.signingKeys = []store.RelaySigningKey{
		{KeyID: kOld.id, PublicKey: kOld.pub, CreatedAt: now - 500, ActivateAt: now - 500, RetiredAt: i64(now - 200)},
		{KeyID: k1.id, PublicKey: k1.pub, CreatedAt: now - 100, ActivateAt: now - 100},
		{KeyID: k2.id, PublicKey: k2.pub, CreatedAt: now - 50, ActivateAt: now - 50, RetiredAt: i64(now), CompromisedAt: i64(now)},
	}
	kl.keys[k1.id] = k1.key
	kl.keys[k2.id] = k2.key
	st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
		NetworkID:        netID,
		SourceNodeID:     srcID,
		SourceNodePubKey: makeTestPubKey(0x01),
		SourceKeyExpires: now + 7200,
		DestNodeID:       dstID,
		DestNodePubKey:   makeTestPubKey(0x02),
		DestKeyExpires:   now + 7200,
	}

	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	}
	resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("IssueRelayTokens: %v", err)
	}
	p, err := relaytoken.Parse(resp.Results[0].Token)
	if err != nil || p.Claims.KeyID != k1.id {
		t.Fatalf("expected active K1 across paginated keys (ignoring compromised K2), err=%v", err)
	}
	if kl.loads[k2.id] != 0 {
		t.Fatalf("compromised K2 must never be loaded, loads=%d", kl.loads[k2.id])
	}
}

func TestIssueRelayTokens_KeyMismatchAndLoadFailure(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600

	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	}

	t.Run("loader_returns_wrong_key", func(t *testing.T) {
		k1 := makeTestKeyPair(t, 0x11)
		wrong := makeTestKeyPair(t, 0x99)
		st := newFakeStore()
		kl := newFakeKeyLoader()
		setupActive(st, kl, relayID, k1, now-10)
		addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
		kl.keys[k1.id] = wrong.key

		iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
		defer iss.Close()

		resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
		if !errors.Is(err, relayissue.ErrKeyMismatch) || resp != nil {
			t.Fatalf("got (%v, %v), want (nil, ErrKeyMismatch)", resp, err)
		}
		if _, ok := wrong.key.PublicKey(); ok {
			t.Fatal("mismatched loaded key was not zeroed")
		}
	})

	t.Run("metadata_public_key_mismatch", func(t *testing.T) {
		k1 := makeTestKeyPair(t, 0x12)
		other := makeTestKeyPair(t, 0x88)
		st := newFakeStore()
		kl := newFakeKeyLoader()
		st.activeRelays[relayID] = &store.Relay{RelayID: relayID, Enabled: true}
		addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
		st.signingKeys = []store.RelaySigningKey{
			{KeyID: k1.id, PublicKey: other.pub, CreatedAt: now - 10, ActivateAt: now - 10},
		}
		kl.keys[k1.id] = k1.key

		iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
		defer iss.Close()

		resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
		if !errors.Is(err, relayissue.ErrKeyMismatch) || resp != nil {
			t.Fatalf("got (%v, %v), want (nil, ErrKeyMismatch)", resp, err)
		}
	})

	t.Run("cache_evicted_when_metadata_corrupted_after_load", func(t *testing.T) {
		k1 := makeTestKeyPair(t, 0x13)
		other := makeTestKeyPair(t, 0x77)
		st := newFakeStore()
		kl := newFakeKeyLoader()
		setupActive(st, kl, relayID, k1, now-10)
		addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
		st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
			NetworkID:        netID,
			SourceNodeID:     srcID,
			SourceNodePubKey: makeTestPubKey(0x01),
			SourceKeyExpires: now + 7200,
			DestNodeID:       dstID,
			DestNodePubKey:   makeTestPubKey(0x02),
			DestKeyExpires:   now + 7200,
		}

		iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
		defer iss.Close()

		if _, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); err != nil {
			t.Fatalf("initial call failed: %v", err)
		}
		// Corrupt stored public key for same key_id.
		st.signingKeys[0].PublicKey = other.pub
		if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrKeyMismatch) || resp != nil {
			t.Fatalf("got (%v, %v), want (nil, ErrKeyMismatch)", resp, err)
		}
		if _, ok := k1.key.PublicKey(); ok {
			t.Fatal("cached key was not zeroed after metadata mismatch")
		}
	})

	t.Run("loader_returns_error", func(t *testing.T) {
		k1 := makeTestKeyPair(t, 0x14)
		st := newFakeStore()
		kl := newFakeKeyLoader()
		setupActive(st, kl, relayID, k1, now-10)
		addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
		kl.err = relaykey.ErrInvalidFile

		iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
		defer iss.Close()

		if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrKeyLoad) || resp != nil {
			t.Fatalf("got (%v, %v), want (nil, ErrKeyLoad)", resp, err)
		}
	})

	t.Run("loader_returns_zero_key", func(t *testing.T) {
		k1 := makeTestKeyPair(t, 0x15)
		st := newFakeStore()
		kl := newFakeKeyLoader()
		setupActive(st, kl, relayID, k1, now-10)
		addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
		kl.keys[k1.id] = relaykey.Key{}

		iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
		defer iss.Close()

		if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrKeyMismatch) || resp != nil {
			t.Fatalf("got (%v, %v), want (nil, ErrKeyMismatch)", resp, err)
		}
	})
}

func TestIssueRelayTokens_StoreFailureMidListAndErrors(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600
	kp := makeTestKeyPair(t, 0x55)

	peers := make([]store.ID, 5)
	peerStrs := make([]string, 5)
	for i := range peers {
		peers[i] = makeTestID(t, byte(0x30+i))
		peerStrs[i] = peers[i].String()
	}

	st := newFakeStore()
	kl := newFakeKeyLoader()
	setupActive(st, kl, relayID, kp, now-10)
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
	for _, p := range peers {
		st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: p}] = &store.RelayTokenEligibility{
			NetworkID:        netID,
			SourceNodeID:     srcID,
			SourceNodePubKey: makeTestPubKey(0x01),
			SourceKeyExpires: now + 7200,
			DestNodeID:       p,
			DestNodePubKey:   makeTestPubKey(0x02),
			DestKeyExpires:   now + 7200,
		}
	}
	st.eligErr[peers[2]] = errors.New("boom mid list")

	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{RequestId: 1, RelayId: relayID.String(), DestNodeIds: peerStrs}
	resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("mid-list store failure got (%v, %v), want (nil, ErrStore)", resp, err)
	}

	// Clear mid-list error and test GetActiveRelay error.
	delete(st.eligErr, peers[2])
	st.relayErr = store.ErrBusy
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("GetActiveRelay failure got (%v, %v), want (nil, ErrStore)", resp, err)
	}
	st.relayErr = nil

	// ListRelaySigningKeys error on page 2.
	st.signingKeyPage = 1
	st.signingKeys = append(st.signingKeys, store.RelaySigningKey{KeyID: [8]byte{9}, PublicKey: makeTestPubKey(0x99), CreatedAt: now - 5, ActivateAt: now - 5, RetiredAt: i64(now)})
	st.keyListErr = store.ErrStorage
	st.keyListErrPage = 2
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("ListRelaySigningKeys page 2 failure got (%v, %v), want (nil, ErrStore)", resp, err)
	}
	st.keyListErr = nil
	st.signingKeys = st.signingKeys[:1]

	// Random source failure.
	badRandIss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, errReader{err: io.ErrUnexpectedEOF})
	defer badRandIss.Close()
	if resp, err := badRandIss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrRandom) || resp != nil {
		t.Fatalf("random failure got (%v, %v), want (nil, ErrRandom)", resp, err)
	}

	// Invalid clock.
	badClockIss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(0, 0) }, &seqRand{})
	defer badClockIss.Close()
	if resp, err := badClockIss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrClock) || resp != nil {
		t.Fatalf("zero clock got (%v, %v), want (nil, ErrClock)", resp, err)
	}

	// Zero or mismatched stored machine key / node identity fails closed with ErrStore.
	st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}].Node.MachinePubKey = [32]byte{}
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("zero machine key got (%v, %v), want (nil, ErrStore)", resp, err)
	}
	st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}].Node.MachinePubKey = makeTestPubKey(0xaa)
	st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}].Node.NetworkID = makeTestID(t, 0x99)
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("mismatched node network got (%v, %v), want (nil, ErrStore)", resp, err)
	}
	st.nodes[nodeLookupKey{netID: netID, nodeID: srcID}].Node.NetworkID = netID
	st.nodeErr = store.ErrBusy
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("GetNode failure got (%v, %v), want (nil, ErrStore)", resp, err)
	}
	st.nodeErr = nil

	// Mismatched eligibility record from store.
	st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: peers[0]}].NetworkID = makeTestID(t, 0x99)
	if resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req); !errors.Is(err, relayissue.ErrStore) || resp != nil {
		t.Fatalf("mismatched eligibility got (%v, %v), want (nil, ErrStore)", resp, err)
	}
}

func TestIssueRelayTokens_Max49PeersAndOrder(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600
	kp := makeTestKeyPair(t, 0x61)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	setupActive(st, kl, relayID, kp, now-10)
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))

	destStrs := make([]string, controlproto.MaxRelayTokenPeers)
	eligible := make(map[string]bool, controlproto.MaxRelayTokenPeers)
	for i := 0; i < controlproto.MaxRelayTokenPeers; i++ {
		pid := makeTestID(t, byte(i+0x80))
		destStrs[i] = pid.String()
		if i%2 == 0 {
			eligible[destStrs[i]] = true
			st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: pid}] = &store.RelayTokenEligibility{
				NetworkID:        netID,
				SourceNodeID:     srcID,
				SourceNodePubKey: makeTestPubKey(0x01),
				SourceKeyExpires: now + 7200,
				DestNodeID:       pid,
				DestNodePubKey:   makeTestPubKey(byte(i)),
				DestKeyExpires:   now + 7200,
			}
		}
	}

	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, rand.Reader)
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{
		RequestId:   99,
		RelayId:     relayID.String(),
		DestNodeIds: destStrs,
	}
	resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	if err != nil {
		t.Fatalf("49-peer IssueRelayTokens: %v", err)
	}
	if err := controlproto.ValidateRelayTokenResponseMatchesRequest(req, resp); err != nil {
		t.Fatalf("ValidateRelayTokenResponseMatchesRequest: %v", err)
	}

	v := relaytoken.NewVerifier()
	if err := v.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      relayID.String(),
		ControllerID: testControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: kp.id, PublicKey: kp.pub}},
	}); err != nil {
		t.Fatal(err)
	}
	for i, res := range resp.Results {
		if eligible[res.DestNodeId] {
			adm, err := v.AdmitWithProof(res.Token, time.Unix(now+1, 0), acceptProof)
			if err != nil {
				t.Fatalf("peer %d AdmitWithProof: %v", i, err)
			}
			if adm.DestNodeID != res.DestNodeId {
				t.Fatalf("peer %d DestNodeID mismatch", i)
			}
		} else if len(res.Token) != 0 {
			t.Fatalf("ineligible peer %d got non-empty token", i)
		}
	}

	// 50 peers and duplicate peer are rejected as ErrInvalidRequest.
	tooMany := &controlv1.RelayTokenRequest{
		RequestId:   100,
		RelayId:     relayID.String(),
		DestNodeIds: append(append([]string(nil), destStrs...), makeTestID(t, 0x05).String()),
	}
	if _, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, tooMany); !errors.Is(err, relayissue.ErrInvalidRequest) {
		t.Fatalf("50 peers err = %v, want ErrInvalidRequest", err)
	}
	dupReq := &controlv1.RelayTokenRequest{
		RequestId:   101,
		RelayId:     relayID.String(),
		DestNodeIds: []string{destStrs[0], destStrs[0]},
	}
	if _, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, dupReq); !errors.Is(err, relayissue.ErrInvalidRequest) {
		t.Fatalf("dup peer err = %v, want ErrInvalidRequest", err)
	}
}

func TestIssueRelayTokens_ConcurrentCalls(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600
	kp := makeTestKeyPair(t, 0x71)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	// The issuer zeroes a key that it loaded for nothing, so each call needs its
	// own copy, as relaykey.Dir gives.
	kl.hook = func([relaykey.KeyIDSize]byte) (relaykey.Key, error) { return makeTestKeyPair(t, 0x71).key, nil }
	setupActive(st, kl, relayID, kp, now-10)
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
	st.eligibility[eligKey{netID: netID, srcID: srcID, dstID: dstID}] = &store.RelayTokenEligibility{
		NetworkID:        netID,
		SourceNodeID:     srcID,
		SourceNodePubKey: makeTestPubKey(0x01),
		SourceKeyExpires: now + 7200,
		DestNodeID:       dstID,
		DestNodePubKey:   makeTestPubKey(0x02),
		DestKeyExpires:   now + 7200,
	}

	// Barrier verifies Issuer does not hold a global lock across store lookups.
	var arrived atomic.Int32
	bothIn := make(chan struct{})
	st.eligHook = func(ctx context.Context, _ store.ID) error {
		if arrived.Add(1) == 2 {
			close(bothIn)
		}
		select {
		case <-bothIn:
			return nil
		case <-time.After(3 * time.Second):
			return errors.New("concurrent store lookups blocked")
		}
	}

	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, rand.Reader)
	defer iss.Close()

	v := relaytoken.NewVerifier()
	if err := v.SetState(relaytoken.State{
		Revision:     1,
		RelayID:      relayID.String(),
		ControllerID: testControllerID,
		Keys:         []relaytoken.VerificationKey{{KeyID: kp.id, PublicKey: kp.pub}},
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			req := &controlv1.RelayTokenRequest{
				RequestId:   uint64(n + 1),
				RelayId:     relayID.String(),
				DestNodeIds: []string{dstID.String()},
			}
			resp, err := iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
			if err != nil {
				errs <- err
				return
			}
			if _, err := v.AdmitWithProof(resp.Results[0].Token, time.Unix(now+1, 0), acceptProof); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent error: %v", err)
	}
}

func TestIssueRelayTokens_ErrorCanaryScan(t *testing.T) {
	netID := makeTestID(t, 0x11)
	srcID := makeTestID(t, 0x22)
	dstID := makeTestID(t, 0x33)
	relayID := makeTestID(t, 0x55)
	now := testNowUnix
	lease := now + 3600
	kp := makeTestKeyPair(t, 0x81)

	canary := "SYNTH" + "_ISSUE_" + "CANARY_9f3a"
	keyHex := hex.EncodeToString(kp.id[:])
	canaries := []string{
		canary,
		netID.String(),
		srcID.String(),
		dstID.String(),
		relayID.String(),
		keyHex,
	}

	checkNoCanary := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", name)
		}
		msg := err.Error()
		for _, c := range canaries {
			if strings.Contains(msg, c) {
				t.Fatalf("%s: error leaked %q in %q", name, c, msg)
			}
		}
	}

	// Config error canary.
	_, err := relayissue.New(relayissue.Config{
		Store:        newFakeStore(),
		Keys:         newFakeKeyLoader(),
		ControllerID: canary + "\x00",
	})
	checkNoCanary("config", err)

	st := newFakeStore()
	kl := newFakeKeyLoader()
	setupActive(st, kl, relayID, kp, now-10)
	addActiveSourceNode(st, netID, srcID, makeTestPubKey(0xaa))
	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, &seqRand{})
	defer iss.Close()

	req := &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     relayID.String(),
		DestNodeIds: []string{dstID.String()},
	}

	// Invalid request with canary.
	_, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, &controlv1.RelayTokenRequest{
		RequestId:   1,
		RelayId:     canary,
		DestNodeIds: []string{dstID.String()},
	})
	checkNoCanary("invalid_request", err)

	// Store error with canary and IDs.
	st.relayErr = errors.New("db failed " + canary + " " + relayID.String() + " " + dstID.String())
	_, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	checkNoCanary("relay_store_error", err)
	st.relayErr = nil

	st.keyListErr = errors.New("keys failed " + canary + " " + keyHex)
	_, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	checkNoCanary("keys_store_error", err)
	st.keyListErr = nil

	kl.err = errors.New("open failed " + canary + " " + keyHex)
	_, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	checkNoCanary("key_load_error", err)
	kl.err = nil

	st.eligErr[dstID] = errors.New("elig failed " + canary + " " + srcID.String() + " " + dstID.String())
	_, err = iss.IssueRelayTokens(context.Background(), netID, srcID, lease, req)
	checkNoCanary("elig_store_error", err)
}

func TestCheckKeys_RequiresActiveAndPendingFiles(t *testing.T) {
	const now = int64(1770000000)
	active, pending := makeTestKeyPair(t, 0x31), makeTestKeyPair(t, 0x32)
	activeMeta := store.RelaySigningKey{KeyID: active.id, PublicKey: active.pub, CreatedAt: now - 10, ActivateAt: now - 10}
	pendingMeta := store.RelaySigningKey{KeyID: pending.id, PublicKey: pending.pub, CreatedAt: now, ActivateAt: now + 60}
	retiredMeta := pendingMeta
	retiredMeta.ActivateAt = now - 20
	retiredMeta.RetiredAt = i64(now - 5)

	for _, tc := range []struct {
		name  string
		metas []store.RelaySigningKey
		files []testKeyPair
		want  error
	}{
		{"no keys yet", nil, nil, nil},
		{"active present", []store.RelaySigningKey{activeMeta}, []testKeyPair{active}, nil},
		{"active missing", []store.RelaySigningKey{activeMeta}, nil, relayissue.ErrKeyLoad},
		{"pending missing", []store.RelaySigningKey{activeMeta, pendingMeta}, []testKeyPair{active}, relayissue.ErrKeyLoad},
		{"both present", []store.RelaySigningKey{activeMeta, pendingMeta}, []testKeyPair{active, pending}, nil},
		{"retired file gone", []store.RelaySigningKey{activeMeta, retiredMeta}, []testKeyPair{active}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, kl := newFakeStore(), newFakeKeyLoader()
			st.signingKeys = tc.metas
			for _, f := range tc.files {
				pair := makeTestKeyPair(t, map[[relaykey.KeyIDSize]byte]byte{active.id: 0x31, pending.id: 0x32}[f.id])
				kl.keys[f.id] = pair.key
			}
			iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, nil)
			defer iss.Close()
			if err := iss.CheckKeys(t.Context()); !errors.Is(err, tc.want) {
				t.Fatalf("CheckKeys() = %v, want %v", err, tc.want)
			}
		})
	}

	st, kl := newFakeStore(), newFakeKeyLoader()
	st.signingKeys = []store.RelaySigningKey{activeMeta}
	kl.keys[active.id] = makeTestKeyPair(t, 0x32).key
	iss := newTestIssuer(t, st, kl, func() time.Time { return time.Unix(now, 0) }, nil)
	defer iss.Close()
	if err := iss.CheckKeys(t.Context()); !errors.Is(err, relayissue.ErrKeyMismatch) {
		t.Fatalf("CheckKeys() with another key's file = %v, want ErrKeyMismatch", err)
	}
}
