package netmap

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type pollRepository struct {
	store.Repository
	positions   []int64
	fail        bool
	readErr     error
	observed    chan struct{}
	snapshotErr error
}

func (r *pollRepository) ReadNetworkSnapshotForNode(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
	return nil, r.snapshotErr
}

func (r *pollRepository) LatestOutboxCommitPos(context.Context) (int64, error) { return 10, nil }
func (r *pollRepository) ListOutboxEventsAfter(_ context.Context, pos int64, limit int) ([]store.OutboxEvent, error) {
	r.positions = append(r.positions, pos)
	if r.observed != nil {
		r.observed <- struct{}{}
	}
	if r.fail {
		if r.readErr != nil {
			return nil, r.readErr
		}
		return nil, errors.New("synthetic read failure")
	}
	if pos == 10 {
		return []store.OutboxEvent{{CommitPos: 11}, {CommitPos: 12}}, nil
	}
	return nil, nil
}

func TestAB11_AB21_RunRetriesPollFailure(t *testing.T) {
	pollErr := errors.New("synthetic read failure")
	r := &pollRepository{fail: true, readErr: pollErr}
	ticks := make(chan time.Time, 1)
	intervals := make(chan time.Duration, 1)
	stops := make(chan struct{}, 20)
	var created atomic.Int32
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7, NewTicker: func(d time.Duration) (<-chan time.Time, func()) {
		created.Add(1)
		intervals <- d
		return ticks, func() { stops <- struct{}{} }
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run cancellation = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not stop after cancellation")
			return
		}
		// ADR-103 / AB-05: earlier retry stops cannot mask a leaked final ticker.
		if got, want := len(stops), int(created.Load()); got != want {
			t.Errorf("stopped %d tickers, want %d", got, want)
		}
	})
	for i, seconds := range []int{1, 1, 2, 4, 8, 16, 30, 30, 1, 1} {
		select {
		case d := <-intervals:
			if d != time.Duration(seconds)*time.Second {
				t.Fatalf("interval %d = %v, want %ds", i, d, seconds)
			}
		case err := <-done:
			done <- err
			t.Fatalf("poll failure terminated publisher: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("poller did not schedule retry")
		}
		if i == 7 {
			r.fail = false
		}
		if i == 8 {
			r.fail = true
		}
		if i == 9 {
			break
		}
		ticks <- time.Time{}
	}
}

func TestPollOnceAdvancesOnlyAfterSuccessfulRead(t *testing.T) {
	r := &pollRepository{fail: true}
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.PollOnce(t.Context()); err == nil {
		t.Fatal("lost read error")
	}
	if h.lastPolledPos != 10 {
		t.Fatal("failed read advanced cursor")
	}
	r.fail = false
	if err := h.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := h.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h.lastPolledPos != 12 || len(r.positions) != 3 || r.positions[2] != 12 {
		t.Fatalf("cursor=%d positions=%v", h.lastPolledPos, r.positions)
	}
}

func TestRunPollsOnOneSecondTickerAndStops(t *testing.T) {
	r := &pollRepository{observed: make(chan struct{}, 1)}
	ticks := make(chan time.Time, 1)
	stopped := make(chan struct{})
	var stopOnce sync.Once
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7, NewTicker: func(d time.Duration) (<-chan time.Time, func()) {
		if d != time.Second {
			t.Errorf("interval=%v, want ADR-070 1s", d)
		}
		return ticks, func() { stopOnce.Do(func() { close(stopped) }) }
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	ticks <- time.Time{}
	select {
	case <-r.observed:
	case <-time.After(5 * time.Second):
		t.Fatal("poller did not read outbox")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("poller did not stop")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("ticker not stopped")
	}
}

func fixtureID(t *testing.T, s string) store.ID {
	t.Helper()
	id, err := store.ParseID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCompileDirectedGrantAndReplacement(t *testing.T) {
	network := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	a := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	b := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	g := fixtureID(t, "44444444-4444-4444-8444-444444444444")
	record := func(id store.ID, last byte) store.NodeRecord {
		v6 := [16]byte{0xfd, 0x12}
		v6[15] = last
		return store.NodeRecord{Node: store.Node{NodeID: id, NetworkID: network, State: store.NodeStateActive, Endpoint: "198.51.100.2:51820"}, ActiveKey: store.NodePublicKey{NodePubKey: [32]byte{last}, ExpiresAt: 200000}, Allocation: store.AddressAllocation{IPv4: [4]byte{100, 64, 0, last}, IPv6: v6}}
	}
	ra, rb := record(a, 1), record(b, 2)
	for _, tc := range []struct {
		name       string
		self, peer store.NodeRecord
		initiate   bool
		inbound    *store.ID
	}{
		{"initiator", ra, rb, true, nil}, {"receiver", rb, ra, false, &g},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &store.NetmapSnapshotInput{Recipient: tc.self, Peers: []store.PeerSnapshot{{Node: tc.peer.Node, ActiveKey: tc.peer.ActiveKey, Allocation: tc.peer.Allocation, MayInitiateEcho: tc.initiate, InboundGrantID: tc.inbound}}}
			snap, err := compileSnapshotView(in, 1000)
			if err != nil {
				t.Fatal(err)
			}
			if err := controlproto.ValidateStrictP1Snapshot(snap, network.String(), tc.self.Node.NodeID.String()); err != nil {
				t.Fatal(err)
			}
			if len(snap.Peers) != 1 || snap.Peers[0].MayInitiateEcho != tc.initiate {
				t.Fatal("directional initiation permission changed")
			}
			wantGrants := 0
			if tc.inbound != nil {
				wantGrants = 1
			}
			if len(snap.InboundGrants) != wantGrants {
				t.Fatal("incorrect inbound grant direction")
			}
			in.Peers = nil
			next, err := compileSnapshotView(in, 1000)
			if err != nil {
				t.Fatal(err)
			}
			delta := compileDelta(snap, next)
			if len(delta.GetRemovePeerIds()) != 1 {
				t.Fatal("revoked peer survived")
			}
			if wantGrants == 1 && (delta.FilterUpdate == nil || !delta.FilterUpdate.ReplaceAll || len(delta.FilterUpdate.Grants) != 0) {
				t.Fatal("revoked grant survived full replacement")
			}
			if compileDelta(next, next) != nil {
				t.Fatal("identical view produced delta")
			}
		})
	}
}

func TestSnapshotLeaseBoundaries(t *testing.T) {
	for _, tc := range []struct {
		expiry, want int64
		reject       bool
	}{{200000, 87400, false}, {1400, 1100, false}, {1300, 0, true}, {1299, 0, true}, {300, 0, true}, {0, 0, true}, {math.MinInt64, 0, true}} {
		_, expires, err := computeSnapshotLease(1000, tc.expiry)
		if (err != nil) != tc.reject || expires != tc.want {
			t.Fatalf("expiry=%d result=%d err=%v", tc.expiry, expires, err)
		}
	}
}

func makeHubTestRecord(network, id store.ID, octet byte, state store.NodeState, expiresAt int64, endpoint string) store.NodeRecord {
	v6 := [16]byte{0xfd, 0x12}
	v6[15] = octet
	return store.NodeRecord{
		Node: store.Node{
			NodeID:    id,
			NetworkID: network,
			State:     state,
			Endpoint:  endpoint,
		},
		ActiveKey: store.NodePublicKey{
			NodePubKey: [32]byte{octet},
			ExpiresAt:  expiresAt,
		},
		Allocation: store.AddressAllocation{
			IPv4: [4]byte{100, 64, 0, octet},
			IPv6: v6,
		},
	}
}

func TestCompileSnapshotView_ReciprocalVisibilityAndBounds(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	netOther := fixtureID(t, "99999999-9999-4999-8999-999999999999")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	idB := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	idC := fixtureID(t, "44444444-4444-4444-8444-444444444444")
	grantAB := fixtureID(t, "55555555-5555-4555-8555-555555555555")

	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	recB := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")
	recC := makeHubTestRecord(netA, idC, 3, store.NodeStateActive, 200000, "")

	// Ungranted peer C must be stripped even if supplied in input (AB-12 defense-in-depth).
	snapA, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers: []store.PeerSnapshot{
			{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: true},
			{Node: recC.Node, ActiveKey: recC.ActiveKey, Allocation: recC.Allocation, MayInitiateEcho: false, InboundGrantID: nil},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapA.Peers) != 1 || snapA.Peers[0].GetNodeId() != idB.String() {
		t.Fatalf("snapA peers = %+v, want only B", snapA.Peers)
	}
	if !slices.Equal(snapA.Peers[0].GetAllowedIps(), []string{"100.64.0.2/32", "fd12::2/128"}) {
		t.Fatalf("AllowedIps = %v, want exact host prefixes", snapA.Peers[0].GetAllowedIps())
	}
	if len(snapA.InboundGrants) != 0 {
		t.Fatalf("snapA inbound grants = %d, want 0", len(snapA.InboundGrants))
	}

	// Receiver B sees A with may_initiate_echo=false and inbound grant with exact source_ips.
	snapB, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recB,
		Peers: []store.PeerSnapshot{
			{Node: recA.Node, ActiveKey: recA.ActiveKey, Allocation: recA.Allocation, MayInitiateEcho: false, InboundGrantID: &grantAB},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapB.Peers) != 1 || snapB.Peers[0].GetMayInitiateEcho() {
		t.Fatalf("snapB peers = %+v, want A with may_initiate_echo=false", snapB.Peers)
	}
	if len(snapB.InboundGrants) != 1 || snapB.InboundGrants[0].GetSourceNodeId() != idA.String() {
		t.Fatalf("snapB inbound grants = %+v, want A->B", snapB.InboundGrants)
	}
	if !slices.Equal(snapB.InboundGrants[0].GetSourceIps(), []string{"100.64.0.1/32", "fd12::1/128"}) {
		t.Fatalf("grant SourceIps = %v", snapB.InboundGrants[0].GetSourceIps())
	}

	// Inactive or expired peers are omitted.
	recDisabled := makeHubTestRecord(netA, idB, 2, store.NodeStateDisabled, 200000, "")
	recExpired := makeHubTestRecord(netA, idC, 3, store.NodeStateActive, 1000, "")
	snapFiltered, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers: []store.PeerSnapshot{
			{Node: recDisabled.Node, ActiveKey: recDisabled.ActiveKey, Allocation: recDisabled.Allocation, MayInitiateEcho: true},
			{Node: recExpired.Node, ActiveKey: recExpired.ActiveKey, Allocation: recExpired.Allocation, MayInitiateEcho: true},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapFiltered.Peers) != 0 {
		t.Fatalf("inactive/expired peers survived: %+v", snapFiltered.Peers)
	}

	// Cross-network peer and self-in-peers must fail closed.
	foreign := makeHubTestRecord(netOther, idB, 2, store.NodeStateActive, 200000, "")
	if _, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers:     []store.PeerSnapshot{{Node: foreign.Node, ActiveKey: foreign.ActiveKey, Allocation: foreign.Allocation, MayInitiateEcho: true}},
	}, 1000); status.Code(err) != codes.Internal {
		t.Fatalf("cross-network peer err = %v, want codes.Internal", err)
	}
	if _, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers:     []store.PeerSnapshot{{Node: recA.Node, ActiveKey: recA.ActiveKey, Allocation: recA.Allocation, MayInitiateEcho: true}},
	}, 1000); status.Code(err) != codes.Internal {
		t.Fatalf("self-in-peers err = %v, want codes.Internal", err)
	}

	// 49 peers succeed, 50 peers fail closed (ADR-046).
	peers50 := make([]store.PeerSnapshot, 0, controlproto.MaxPeersPerView+1)
	for i := 1; i <= controlproto.MaxPeersPerView+1; i++ {
		pid := fixtureID(t, fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012x", i))
		pr := makeHubTestRecord(netA, pid, byte(i+1), store.NodeStateActive, 200000, "")
		peers50 = append(peers50, store.PeerSnapshot{Node: pr.Node, ActiveKey: pr.ActiveKey, Allocation: pr.Allocation, MayInitiateEcho: true})
	}
	if _, err := compileSnapshotView(&store.NetmapSnapshotInput{Recipient: recA, Peers: peers50[:controlproto.MaxPeersPerView]}, 1000); err != nil {
		t.Fatalf("49 peers failed: %v", err)
	}
	if _, err := compileSnapshotView(&store.NetmapSnapshotInput{Recipient: recA, Peers: peers50}, 1000); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("50 peers err = %v, want FailedPrecondition", err)
	}
}

func TestCompileSnapshotViewAndDelta_Determinism(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	idB := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	idC := fixtureID(t, "44444444-4444-4444-8444-444444444444")
	gB := fixtureID(t, "55555555-5555-4555-8555-555555555555")
	gC := fixtureID(t, "66666666-6666-4666-8666-666666666666")

	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	recB := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")
	recC := makeHubTestRecord(netA, idC, 3, store.NodeStateActive, 200000, "198.51.100.3:51820")

	snap1, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers: []store.PeerSnapshot{
			{Node: recC.Node, ActiveKey: recC.ActiveKey, Allocation: recC.Allocation, MayInitiateEcho: true, InboundGrantID: &gC},
			{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: false, InboundGrantID: &gB},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	snap2, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers: []store.PeerSnapshot{
			{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: false, InboundGrantID: &gB},
			{Node: recC.Node, ActiveKey: recC.ActiveKey, Allocation: recC.Allocation, MayInitiateEcho: true, InboundGrantID: &gC},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if snap1.Peers[0].GetNodeId() != idB.String() || snap1.Peers[1].GetNodeId() != idC.String() {
		t.Fatalf("peers not deterministically sorted by node_id: %+v", snap1.Peers)
	}
	if compileDelta(snap1, snap2) != nil {
		t.Fatal("reordered identical inputs produced non-nil delta")
	}

	// Endpoint-only change emits UpsertPeers without FilterUpdate or SelfUpdate, preserving AuthorizationDigest.
	recBNewEP := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "203.0.113.99:51820")
	snap3, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers: []store.PeerSnapshot{
			{Node: recBNewEP.Node, ActiveKey: recBNewEP.ActiveKey, Allocation: recBNewEP.Allocation, MayInitiateEcho: false, InboundGrantID: &gB},
			{Node: recC.Node, ActiveKey: recC.ActiveKey, Allocation: recC.Allocation, MayInitiateEcho: true, InboundGrantID: &gC},
		},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	epDelta := compileDelta(snap1, snap3)
	if epDelta == nil || epDelta.GetSelfUpdate() != nil || epDelta.GetFilterUpdate() != nil ||
		len(epDelta.GetRemovePeerIds()) != 0 || len(epDelta.GetUpsertPeers()) != 1 ||
		epDelta.GetUpsertPeers()[0].GetNodeId() != idB.String() {
		t.Fatalf("unexpected endpoint-only delta: %+v", epDelta)
	}
	auth1, err := netmapdigest.AuthorizationDigest(snap1)
	if err != nil {
		t.Fatal(err)
	}
	auth3, err := netmapdigest.AuthorizationDigest(snap3)
	if err != nil {
		t.Fatal(err)
	}
	if auth1 != auth3 {
		t.Fatal("endpoint-only change altered AuthorizationDigest")
	}
}

type staticSnapshotRepo struct {
	store.Repository
	snap *store.NetmapSnapshotInput
}

func (r *staticSnapshotRepo) LatestOutboxCommitPos(context.Context) (int64, error) { return 0, nil }
func (r *staticSnapshotRepo) ReadNetworkSnapshotForNode(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
	return r.snap, nil
}

func TestApplyEvent_EpochRolloverRevisionAndExpiryGuards(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	idB := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	recB := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "")

	nowUnix := int64(1000)
	repo := &staticSnapshotRepo{}
	h, err := NewHub(HubConfig{
		Repo:         repo,
		HistoryEpoch: 10,
		Now:          func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	prevSnap, err := compileSnapshotView(&store.NetmapSnapshotInput{Recipient: recA}, nowUnix)
	if err != nil {
		t.Fatal(err)
	}
	firstEpoch, err := h.claimEpoch()
	if err != nil {
		t.Fatal(err)
	}
	nextEpoch := firstEpoch + 1

	// 1. Sequence rollover at math.MaxUint64 rotates history_epoch and aborts stream (ADR-030).
	repo.snap = &store.NetmapSnapshotInput{
		Recipient:          recA,
		Peers:              []store.PeerSnapshot{{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: true}},
		PolicyRevision:     2,
		HighWaterCommitPos: 2,
	}
	sub := &subscriberState{
		networkID: netA, nodeID: idA, historyEpoch: firstEpoch, seq: math.MaxUint64,
		highWaterCommitPos: 1, policyRevision: 1, lastView: prevSnap, initialized: true,
	}
	if err := h.applyEventToSubscriberLocked(t.Context(), sub, store.OutboxEvent{CommitPos: 2, NetworkID: netA}); status.Code(err) != codes.Aborted {
		t.Fatalf("MaxUint64 rollover err = %v, want codes.Aborted", err)
	}
	if h.currentEpoch() != nextEpoch {
		t.Fatalf("epoch after rollover = %d, want %d", h.currentEpoch(), nextEpoch)
	}

	// 2. Policy revision regression returns codes.Internal.
	repo.snap.PolicyRevision = 1
	sub2 := &subscriberState{
		networkID: netA, nodeID: idA, historyEpoch: nextEpoch, seq: 1,
		highWaterCommitPos: 1, policyRevision: 3, lastView: prevSnap, initialized: true,
	}
	if err := h.applyEventToSubscriberLocked(t.Context(), sub2, store.OutboxEvent{CommitPos: 2, NetworkID: netA}); status.Code(err) != codes.Internal {
		t.Fatalf("revision regression err = %v, want codes.Internal", err)
	}

	// 3. Same policy_revision with altered authorization fails closed with codes.Aborted (ADR-051).
	repo.snap.PolicyRevision = 3
	sub3 := &subscriberState{
		networkID: netA, nodeID: idA, historyEpoch: nextEpoch, seq: 1,
		highWaterCommitPos: 1, policyRevision: 3, lastView: prevSnap, initialized: true,
	}
	if err := h.applyEventToSubscriberLocked(t.Context(), sub3, store.OutboxEvent{CommitPos: 2, NetworkID: netA}); status.Code(err) != codes.Aborted {
		t.Fatalf("same-revision auth mutation err = %v, want codes.Aborted", err)
	}

	// 4. Recipient key within 5-minute expiry margin terminates stream with PermissionDenied.
	recExpiring := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, nowUnix+300, "")
	repo.snap = &store.NetmapSnapshotInput{Recipient: recExpiring, PolicyRevision: 4, HighWaterCommitPos: 3}
	sub4 := &subscriberState{
		networkID: netA, nodeID: idA, historyEpoch: nextEpoch, seq: 1,
		highWaterCommitPos: 1, policyRevision: 3, lastView: prevSnap, initialized: true,
	}
	if err := h.applyEventToSubscriberLocked(t.Context(), sub4, store.OutboxEvent{CommitPos: 3, NetworkID: netA}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expiring recipient err = %v, want PermissionDenied", err)
	}
}

func TestPollOnce_CancellationDoesNotAdvanceCursor(t *testing.T) {
	r := &pollRepository{}
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := h.PollOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("PollOnce(canceled) = %v, want context.Canceled", err)
	}
	if h.lastPolledPos != 10 {
		t.Fatalf("canceled PollOnce advanced cursor to %d", h.lastPolledPos)
	}
}

func TestStreamNetmap_RejectsUnnegotiatedOrUnsupportedSessionVersion(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	repo := &staticSnapshotRepo{
		snap: &store.NetmapSnapshotInput{
			Recipient:          recA,
			PolicyRevision:     1,
			HighWaterCommitPos: 0,
		},
	}
	h, err := NewHub(HubConfig{
		Repo:         repo,
		HistoryEpoch: 7,
		Now:          func() time.Time { return time.Unix(1000, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	req := &controlv1.SubscribeNetmapRequest{
		ProtocolMajor: controlproto.SupportedProtocolMajor,
		ProtocolMinor: controlproto.SupportedProtocolMinor,
	}
	// Pass a non-nil SubscriberSender; version validation must fail before any enqueue/send.
	dummySender := &transport.SubscriberSender{}
	for _, tc := range []struct {
		name string
		ver  controlproto.ProtocolVersion
	}{
		{"zero_unnegotiated", controlproto.ProtocolVersion{}},
		{"unsupported_minor", controlproto.ProtocolVersion{Major: 1, Minor: 7}},
		{"unsupported_major", controlproto.ProtocolVersion{Major: 2, Minor: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &transport.AuthenticatedSession{
				StreamID:        1,
				NetworkID:       netA.String(),
				NodeID:          idA.String(),
				SelectedVersion: tc.ver,
			}
			err := h.StreamNetmap(t.Context(), sess, req, dummySender)
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("StreamNetmap(%+v) err = %v (code %s), want FailedPrecondition", tc.ver, err, status.Code(err))
			}
		})
	}
}

func TestCompileDelta_DetectsAdditivePeerViewField(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	idB := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	recB := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")

	prev, err := compileSnapshotView(&store.NetmapSnapshotInput{
		Recipient: recA,
		Peers:     []store.PeerSnapshot{{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: true}},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	next := proto.Clone(prev).(*controlv1.NetmapSnapshot)
	// Simulate an additive compatible protobuf field (field 99 varint 1) on PeerView.
	next.Peers[0].ProtoReflect().SetUnknown([]byte{0x98, 0x06, 0x01})

	delta := compileDelta(prev, next)
	if delta == nil || len(delta.GetUpsertPeers()) != 1 {
		t.Fatalf("compileDelta dropped PeerView change with additive field: %+v", delta)
	}
}

func TestOutboxFloor_TracksPollerAndSubscribers(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	idB := fixtureID(t, "33333333-3333-4333-8333-333333333333")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")

	h := &Hub{
		subs: make(map[store.ID]*subscriberState),
	}
	if floor, ok := h.OutboxFloor(); ok || floor != 0 {
		t.Fatalf("uninitialized OutboxFloor() = (%d, %v), want (0, false)", floor, ok)
	}

	h.posInit = true
	h.lastPolledPos = 20
	if floor, ok := h.OutboxFloor(); !ok || floor != 20 {
		t.Fatalf("poller-only OutboxFloor() = (%d, %v), want (20, true)", floor, ok)
	}

	// Uninitialized subscriber (between registration and snapshot) defers pruning.
	pending := &subscriberState{networkID: netA, nodeID: idA}
	h.subs[idA] = pending
	if floor, ok := h.OutboxFloor(); ok || floor != 0 {
		t.Fatalf("pending subscriber OutboxFloor() = (%d, %v), want (0, false)", floor, ok)
	}

	// Stalled subscriber behind the poller pins the floor at its last delivered pos.
	pending.floorSet = true
	pending.floorPos = 10
	if floor, ok := h.OutboxFloor(); !ok || floor != 10 {
		t.Fatalf("stalled subscriber OutboxFloor() = (%d, %v), want (10, true)", floor, ok)
	}

	// Lowest subscriber wins across multiple subscribers.
	subB := &subscriberState{networkID: netA, nodeID: idB, floorSet: true, floorPos: 7}
	h.subs[idB] = subB
	if floor, ok := h.OutboxFloor(); !ok || floor != 7 {
		t.Fatalf("two-subscriber OutboxFloor() = (%d, %v), want (7, true)", floor, ok)
	}

	// Poll unavailable fails closed.
	h.pollUnavailable = true
	if floor, ok := h.OutboxFloor(); ok || floor != 0 {
		t.Fatalf("unavailable OutboxFloor() = (%d, %v), want (0, false)", floor, ok)
	}
	h.pollUnavailable = false

	// Failing delta send must not advance floorPos; succeeding send advances it.
	delete(h.subs, idB)
	const nowUnix = int64(1000)
	prevSnap, err := compileSnapshotView(&store.NetmapSnapshotInput{Recipient: recA}, nowUnix)
	if err != nil {
		t.Fatal(err)
	}
	recB := makeHubTestRecord(netA, idB, 2, store.NodeStateActive, 200000, "198.51.100.2:51820")
	repo := &staticSnapshotRepo{
		snap: &store.NetmapSnapshotInput{
			Recipient:      recA,
			Peers:          []store.PeerSnapshot{{Node: recB.Node, ActiveKey: recB.ActiveKey, Allocation: recB.Allocation, MayInitiateEcho: true}},
			PolicyRevision: 2,
		},
	}
	h.repo = repo
	h.now = func() time.Time { return time.Unix(nowUnix, 0).UTC() }
	pending.protocolMajor = controlproto.SupportedProtocolMajor
	pending.protocolMinor = controlproto.SupportedProtocolMinor
	pending.historyEpoch = 1<<32 | 1
	pending.seq = 1
	pending.policyRevision = 1
	pending.highWaterCommitPos = 10
	pending.lastView = prevSnap
	pending.initialized = true
	pending.sendFn = func(*controlv1.NetmapEnvelope) error { return errors.New("stalled send") }

	if err := h.applyEventToSubscriberLocked(t.Context(), pending, store.OutboxEvent{CommitPos: 15, NetworkID: netA}); err == nil {
		t.Fatal("expected send failure")
	}
	if floor, ok := h.OutboxFloor(); !ok || floor != 10 {
		t.Fatalf("floor after failed send = (%d, %v), want (10, true)", floor, ok)
	}

	pending.highWaterCommitPos = 10
	pending.sendFn = func(*controlv1.NetmapEnvelope) error { return nil }
	if err := h.applyEventToSubscriberLocked(t.Context(), pending, store.OutboxEvent{CommitPos: 15, NetworkID: netA}); err != nil {
		t.Fatalf("applyEventToSubscriberLocked() = %v", err)
	}
	if floor, ok := h.OutboxFloor(); !ok || floor != 15 {
		t.Fatalf("floor after delivered send = (%d, %v), want (15, true)", floor, ok)
	}
}

func TestOutboxFloor_ConcurrentRegistrationLosesNoEvent(t *testing.T) {
	netA := fixtureID(t, "11111111-1111-4111-8111-111111111111")
	idA := fixtureID(t, "22222222-2222-4222-8222-222222222222")
	recA := makeHubTestRecord(netA, idA, 1, store.NodeStateActive, 200000, "")
	const iterations = 200

	for i := range iterations {
		var mu sync.Mutex
		var nextPos int64 = 10
		var events []store.OutboxEvent
		var snapshotHW int64
		var prunedFloor atomic.Int64
		prunedFloor.Store(-1)

		repo := &concurrentOutboxRepo{
			readSnap: func(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error) {
				mu.Lock()
				hw := nextPos
				snapshotHW = hw
				mu.Unlock()
				return &store.NetmapSnapshotInput{
					Recipient:          recA,
					PolicyRevision:     1,
					HighWaterCommitPos: hw,
				}, nil
			},
			listAfter: func(_ context.Context, _ store.ID, after int64, _ int) ([]store.OutboxEvent, error) {
				mu.Lock()
				defer mu.Unlock()
				var out []store.OutboxEvent
				for _, ev := range events {
					if ev.CommitPos > after {
						out = append(out, ev)
					}
				}
				return out, nil
			},
			latest: func(context.Context) (int64, error) {
				mu.Lock()
				defer mu.Unlock()
				return nextPos, nil
			},
		}

		h, err := NewHub(HubConfig{
			Repo:         repo,
			HistoryEpoch: 7,
			Now:          func() time.Time { return time.Unix(1000, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}

		sub := &subscriberState{
			networkID:     netA,
			nodeID:        idA,
			protocolMajor: controlproto.SupportedProtocolMajor,
			protocolMinor: controlproto.SupportedProtocolMinor,
			historyEpoch:  h.currentEpoch(),
			cancel:        func() {},
			sendFn:        func(*controlv1.NetmapEnvelope) error { return nil },
		}

		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			sub.mu.Lock()
			h.subsMu.Lock()
			h.subs[idA] = sub
			h.subsMu.Unlock()
			err := h.initializeSubscriberLocked(t.Context(), sub)
			sub.mu.Unlock()
			if err != nil {
				t.Errorf("iter %d init: %v", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if floor, ok := h.OutboxFloor(); ok {
				prunedFloor.Store(floor)
			}
		}()
		close(start)
		wg.Wait()

		// A floor returned during registration must never exceed the subscriber's
		// snapshot high-water mark.
		if f := prunedFloor.Load(); f >= 0 && f > snapshotHW {
			t.Fatalf("iter %d: OutboxFloor=%d exceeded subscriber snapshot HighWaterCommitPos=%d", i, f, snapshotHW)
		}
	}
}

type concurrentOutboxRepo struct {
	store.Repository
	readSnap  func(context.Context, store.ID, store.ID) (*store.NetmapSnapshotInput, error)
	listAfter func(context.Context, store.ID, int64, int) ([]store.OutboxEvent, error)
	latest    func(context.Context) (int64, error)
}

func (r *concurrentOutboxRepo) ReadNetworkSnapshotForNode(ctx context.Context, netID, nodeID store.ID) (*store.NetmapSnapshotInput, error) {
	return r.readSnap(ctx, netID, nodeID)
}

func (r *concurrentOutboxRepo) ListOutboxAfter(ctx context.Context, netID store.ID, after int64, limit int) ([]store.OutboxEvent, error) {
	return r.listAfter(ctx, netID, after, limit)
}

func (r *concurrentOutboxRepo) LatestOutboxCommitPos(ctx context.Context) (int64, error) {
	return r.latest(ctx)
}
