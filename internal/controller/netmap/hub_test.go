package netmap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
)

type pollRepository struct {
	store.Repository
	positions []int64
	fail      bool
	observed  chan struct{}
}

func (r *pollRepository) LatestOutboxCommitPos(context.Context) (int64, error) { return 10, nil }
func (r *pollRepository) ListOutboxEventsAfter(_ context.Context, pos int64, limit int) ([]store.OutboxEvent, error) {
	r.positions = append(r.positions, pos)
	if r.observed != nil {
		r.observed <- struct{}{}
	}
	if r.fail {
		return nil, errors.New("synthetic read failure")
	}
	if pos == 10 {
		return []store.OutboxEvent{{CommitPos: 11}, {CommitPos: 12}}, nil
	}
	return nil, nil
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
	h, err := NewHub(HubConfig{Repo: r, HistoryEpoch: 7, NewTicker: func(d time.Duration) (<-chan time.Time, func()) {
		if d != time.Second {
			t.Errorf("interval=%v, want ADR-070 1s", d)
		}
		return ticks, func() { close(stopped) }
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
	}{{200000, 87400, false}, {1400, 1100, false}, {1300, 0, true}, {1299, 0, true}} {
		_, expires, err := computeSnapshotLease(1000, tc.expiry)
		if (err != nil) != tc.reject || expires != tc.want {
			t.Fatalf("expiry=%d result=%d err=%v", tc.expiry, expires, err)
		}
	}
}
