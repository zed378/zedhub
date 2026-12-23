package netmap

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const pathsNow = int64(1770000000)

type pathsFixture struct {
	t     *testing.T
	ctx   context.Context
	db    *sqlite.Store
	hub   *Hub
	net   store.ID
	a, b  store.ID
	relay store.ID
}

// newPathsFixture has one relay and, when granted, one grant between a and b.
func newPathsFixture(t *testing.T, granted bool) *pathsFixture {
	t.Helper()
	ctx := context.Background()
	db, netID, a, b := setupRelayMapDB(t, pathsNow)
	f := &pathsFixture{t: t, ctx: ctx, db: db, net: netID, a: a, b: b, relay: fixtureID(t, "dddddddd-dddd-4ddd-8ddd-dddddddddddd")}
	if _, err := db.AddRelay(ctx, store.CreateRelayParams{
		RelayID: f.relay, Name: "relay-1", Hostname: "relay-1.zhlab.test", TLSServerName: "relay-1.zhlab.test",
		TCPPort: 443, UDPSTUNPort: 3478, IPv4Addr: &[4]byte{198, 51, 100, 10}, IdentityPubKey: [32]byte{0xaa}, NowUnix: pathsNow,
		Audit: store.AuditInput{
			Actor: "host command: admin relay add", Action: store.AuditActionRelayAdd, TargetType: "relay",
			TargetID: &f.relay, Outcome: "success", MetadataJSON: "{}", OccurredAt: pathsNow,
		},
	}); err != nil {
		t.Fatal(err)
	}
	if granted {
		f.grant()
	}
	hub, err := NewHub(HubConfig{Repo: db, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(pathsNow, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	f.hub = hub
	f.poll()
	return f
}

func (f *pathsFixture) grant() {
	f.t.Helper()
	id := fixtureID(f.t, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	if _, err := f.db.CreateEchoGrant(f.ctx, store.CreateEchoGrantParams{
		GrantID: id, NetworkID: f.net, SourceNodeID: f.a, DestNodeID: f.b, CreatedAt: pathsNow, CreatedBy: "host command: admin grant add",
		Audit: store.AuditInput{
			Actor: "host command: admin grant add", Action: "grant.create", TargetType: "echo_grant",
			TargetID: &id, Outcome: "success", MetadataJSON: "{}", OccurredAt: pathsNow,
		},
	}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pathsFixture) poll() {
	f.t.Helper()
	if err := f.hub.PollOnce(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

// subscribe returns the stream ID, the envelopes and the first snapshot.
func (f *pathsFixture) subscribe(node store.ID, minor uint32) (uint64, chan *controlv1.NetmapEnvelope, *controlv1.NetmapSnapshot) {
	f.t.Helper()
	ch := make(chan *controlv1.NetmapEnvelope, 64)
	sub := &subscriberState{
		networkID: f.net, nodeID: node, streamID: uint64(minor) + 1,
		protocolMajor: 1, protocolMinor: minor, cancel: func() {},
		sendFn: func(env *controlv1.NetmapEnvelope) error { ch <- env; return nil },
	}
	sub.mu.Lock()
	defer sub.mu.Unlock()
	f.hub.subsMu.Lock()
	epoch, err := f.hub.claimEpoch()
	sub.historyEpoch = epoch
	f.hub.subs[node] = sub
	f.hub.subsMu.Unlock()
	if err == nil {
		err = f.hub.initializeSubscriberLocked(f.ctx, sub)
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return sub.streamID, ch, recvEnv(f.t, ch).GetSnapshot()
}

func wantQuiet(t *testing.T, ch <-chan *controlv1.NetmapEnvelope) {
	t.Helper()
	// PollOnce sends before it returns, so nothing can still be on its way.
	select {
	case env := <-ch:
		t.Fatalf("unexpected envelope: %v", env)
	default:
	}
}

func onlyPeer(t *testing.T, env *controlv1.NetmapEnvelope) *controlv1.PeerView {
	t.Helper()
	peers := env.GetDelta().GetUpsertPeers()
	if len(peers) != 1 {
		t.Fatalf("delta has %d upserted peers, want 1", len(peers))
	}
	return peers[0]
}

func reflexive(addrs ...string) []*controlv1.PublishedCandidate {
	var out []*controlv1.PublishedCandidate
	for _, a := range addrs {
		out = append(out, &controlv1.PublishedCandidate{AddrPort: a, Class: controlv1.CandidateClass_CANDIDATE_CLASS_REFLEXIVE})
	}
	return out
}

func local(addrs ...string) []*controlv1.PublishedCandidate {
	out := reflexive(addrs...)
	for _, c := range out {
		c.Class = controlv1.CandidateClass_CANDIDATE_CLASS_LOCAL
	}
	return out
}

func TestPaths_ReachAuthorizedPeerOnly(t *testing.T) {
	for _, granted := range []bool{true, false} {
		t.Run(fmt.Sprintf("granted=%t", granted), func(t *testing.T) {
			f := newPathsFixture(t, granted)
			streamA, chA, _ := f.subscribe(f.a, 1)
			_, chB, _ := f.subscribe(f.b, 1)
			if !f.hub.SetHomeRelay(f.net, f.a, streamA, f.relay.String()) {
				t.Fatal("known relay refused")
			}
			if n := f.hub.PublishCandidates(f.net, f.a, streamA, reflexive("198.18.4.7:41641")); n != 1 {
				t.Fatalf("kept %d candidates, want 1", n)
			}
			f.poll()
			// The publisher learns nothing about itself.
			wantQuiet(t, chA)
			if !granted {
				// AB-12: without a grant b must not learn that a exists.
				wantQuiet(t, chB)
				return
			}
			env := recvEnv(t, chB)
			peer := onlyPeer(t, env)
			if peer.GetHomeRelayId() != f.relay.String() || !slices.Equal(peer.GetCandidates(), []string{"198.18.4.7:41641"}) {
				t.Fatalf("peer paths = %q %v", peer.GetHomeRelayId(), peer.GetCandidates())
			}
			// Later subscribers get the values with the first snapshot.
			_, _, snap := f.subscribe(f.b, 1)
			if got := snap.GetPeers(); len(got) != 1 || got[0].GetHomeRelayId() != f.relay.String() || len(got[0].GetCandidates()) != 1 {
				t.Fatalf("snapshot peers = %v", got)
			}
		})
	}
}

// AB-05: however often a node changes its paths, a peer gets one delta per poll.
func TestAB05_PathChurnIsOneDeltaPerPoll(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	_, chB, _ := f.subscribe(f.b, 1)
	for i := range 50 {
		if n := f.hub.PublishCandidates(f.net, f.a, stream, reflexive(fmt.Sprintf("198.18.4.7:%d", 40000+i))); n != 1 {
			t.Fatalf("publish %d kept %d", i, n)
		}
	}
	f.poll()
	if got := onlyPeer(t, recvEnv(t, chB)).GetCandidates(); !slices.Equal(got, []string{"198.18.4.7:40049"}) {
		t.Fatalf("candidates = %v, want the last ones", got)
	}
	wantQuiet(t, chB)

	// The same values again are no change.
	f.hub.PublishCandidates(f.net, f.a, stream, reflexive("198.18.4.7:40049"))
	f.poll()
	wantQuiet(t, chB)
}

// AB-08: a node cannot send its peers to a relay that is not in its map.
func TestAB08_UnknownHomeRelayRefused(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	_, chB, _ := f.subscribe(f.b, 1)
	if f.hub.SetHomeRelay(f.net, f.a, stream, "cccccccc-cccc-4ccc-8ccc-cccccccccccc") {
		t.Fatal("unknown relay accepted")
	}
	f.poll()
	wantQuiet(t, chB)

	if !f.hub.SetHomeRelay(f.net, f.a, stream, f.relay.String()) || !f.hub.SetHomeRelay(f.net, f.a, stream, "") {
		t.Fatal("known relay or clearing refused")
	}
	f.poll()
	wantQuiet(t, chB)
}

// AB-07: peers are never asked to probe an address that is not a real host path.
func TestAB07_ForbiddenCandidatesDropped(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	_, chB, _ := f.subscribe(f.b, 1)
	cands := append(local("192.168.1.20:41641"), reflexive(
		"127.0.0.1:41641", "224.0.0.1:41641", "169.254.1.1:41641", "0.0.0.0:41641",
		"100.64.55.2:41641", "[fd12:3456:55::2]:41641", "not an address", "198.18.4.7:41641")...)
	if n := f.hub.PublishCandidates(f.net, f.a, stream, cands); n != 2 {
		t.Fatalf("kept %d candidates, want 2", n)
	}
	f.poll()
	got := onlyPeer(t, recvEnv(t, chB)).GetCandidates()
	if !slices.Equal(got, []string{"192.168.1.20:41641", "198.18.4.7:41641"}) {
		t.Fatalf("candidates = %v", got)
	}
}

func TestPaths_AdminEndpointCountsTowardLimit(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	_, _, view := f.subscribe(f.b, 1)
	var addrs []string
	for i := range 8 {
		addrs = append(addrs, fmt.Sprintf("198.18.4.%d:41641", i+1))
	}
	if n := f.hub.PublishCandidates(f.net, f.a, stream, reflexive(addrs...)); n != 8 {
		t.Fatalf("kept %d, want 8", n)
	}
	peer := view.GetPeers()[0]
	peer.Endpoints = []string{"198.18.4.1:41641"}
	f.hub.addPaths(view, f.net, 1)
	if got := peer.GetCandidates(); len(got) != 7 || slices.Contains(got, "198.18.4.1:41641") {
		t.Fatalf("candidates next to an admin endpoint = %v, want the 7 others", got)
	}
}

func TestPaths_Protocol10NeitherSendsNorReceives(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	stream10, chB, _ := f.subscribe(f.b, 0)
	if f.hub.SetHomeRelay(f.net, f.b, stream10, f.relay.String()) {
		t.Fatal("home relay stored from a 1.0 stream")
	}
	f.hub.SetHomeRelay(f.net, f.a, stream, f.relay.String())
	f.hub.PublishCandidates(f.net, f.a, stream, reflexive("198.18.4.7:41641"))
	f.poll()
	wantQuiet(t, chB)
}

func TestPaths_EndWithTheirStream(t *testing.T) {
	f := newPathsFixture(t, true)
	stream, _, _ := f.subscribe(f.a, 1)
	_, chB, _ := f.subscribe(f.b, 1)
	f.hub.SetHomeRelay(f.net, f.a, stream, f.relay.String())
	f.poll()
	recvEnv(t, chB)

	// A new stream replaces the old one, whose late messages must not count.
	f.hub.subsMu.Lock()
	old := f.hub.subs[f.a]
	f.hub.subs[f.a] = &subscriberState{networkID: f.net, nodeID: f.a, streamID: stream + 1, protocolMinor: 1, cancel: func() {}}
	f.hub.subsMu.Unlock()
	if f.hub.SetHomeRelay(f.net, f.a, old.streamID, "") || f.hub.SetHomeRelay(store.ID{9}, f.a, stream+1, "") {
		t.Fatal("a replaced stream or another network changed the paths")
	}
	if f.hub.SetHomeRelay(f.net, f.a, stream+1, "") {
		t.Fatal("paths accepted before the first snapshot")
	}
	f.poll()
	wantQuiet(t, chB)
}

// The policy event and the path delta must stay separate changes: a path delta
// keeps the policy revision and the authorized peers.
// Peers get no delta when a stream ends, so the first publish of the next stream
// has to correct what they still hold, also when it is empty.
func TestPaths_EmptyFirstPublishClearsOldStream(t *testing.T) {
	f := newPathsFixture(t, true)
	_, chB, _ := f.subscribe(f.b, 1)
	streamA, _, _ := f.subscribe(f.a, 1)
	if !f.hub.SetHomeRelay(f.net, f.a, streamA, f.relay.String()) {
		t.Fatal("known relay refused")
	}
	f.hub.PublishCandidates(f.net, f.a, streamA, reflexive("198.18.4.7:41641"))
	f.poll()
	if p := onlyPeer(t, recvEnv(t, chB)); len(p.GetCandidates()) != 1 || p.GetHomeRelayId() == "" {
		t.Fatalf("peer view = %v, want one candidate and a home relay", p)
	}

	streamA, _, _ = f.subscribe(f.a, 1)
	f.poll()
	wantQuiet(t, chB)
	f.hub.PublishCandidates(f.net, f.a, streamA, nil)
	f.poll()
	if p := onlyPeer(t, recvEnv(t, chB)); len(p.GetCandidates()) != 0 || p.GetHomeRelayId() != "" {
		t.Fatalf("peer view = %v, want no candidates and no home relay", p)
	}
	f.hub.PublishCandidates(f.net, f.a, streamA, nil)
	f.poll()
	wantQuiet(t, chB)
}

func TestPaths_DeltaKeepsPolicyRevision(t *testing.T) {
	f := newPathsFixture(t, false)
	stream, _, _ := f.subscribe(f.a, 1)
	_, chB, _ := f.subscribe(f.b, 1)
	f.hub.SetHomeRelay(f.net, f.a, stream, f.relay.String())
	f.poll()
	wantQuiet(t, chB)

	f.grant()
	f.poll()
	granted := recvEnv(t, chB)
	if onlyPeer(t, granted).GetHomeRelayId() != f.relay.String() {
		t.Fatal("a peer that became visible has no home relay")
	}
	f.hub.SetHomeRelay(f.net, f.a, stream, "")
	f.poll()
	path := recvEnv(t, chB)
	if path.GetPolicyRevision() != granted.GetPolicyRevision() || path.GetBaseSeq() != granted.GetSeq() {
		t.Fatalf("path delta: revision %d base %d, want %d and %d", path.GetPolicyRevision(), path.GetBaseSeq(), granted.GetPolicyRevision(), granted.GetSeq())
	}
	if onlyPeer(t, path).GetHomeRelayId() != "" || len(path.GetDelta().GetRemovePeerIds()) != 0 {
		t.Fatalf("path delta = %v", path.GetDelta())
	}
}
