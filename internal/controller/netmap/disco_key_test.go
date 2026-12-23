package netmap

import (
	"bytes"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func discoAudit(action, target string, id *store.ID, now int64) store.AuditInput {
	return store.AuditInput{Actor: "test", Action: action, TargetType: target, TargetID: id, Outcome: "success", MetadataJSON: "{}", OccurredAt: now}
}

// AB-12, ADR-167, ADR-173: a registered key reaches authorized peers on 1.1
// streams only, and never a node without a grant.
func TestAB12_DiscoKeyVisibleToAuthorized11PeersOnly(t *testing.T) {
	const nowUnix = int64(1770000000)
	s, netID, nodeA, nodeB := setupRelayMapDB(t, nowUnix)
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x09}, 32)
	set := func() {
		t.Helper()
		p := store.SetNodeDiscoKeyParams{NetworkID: netID, NodeID: nodeA, NowUnix: nowUnix + 1, Audit: discoAudit("node.disco_key.set", "node", &nodeA, nowUnix+1)}
		copy(p.DiscoPubKey[:], key)
		if changed, err := s.SetNodeDiscoKey(t.Context(), p); err != nil || !changed {
			t.Fatalf("SetNodeDiscoKey: changed=%t err=%v", changed, err)
		}
	}
	sent := make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, t.Context(), hub, netID, nodeB, 1, sent)()
	recvEnv(t, sent)

	// Without a grant, B learns nothing about the key of A.
	set()
	if err := hub.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case env := <-sent:
		t.Fatalf("ungranted node got an update: %+v", env)
	default:
	}

	grant := fixtureID(t, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	if _, err := s.CreateEchoGrant(t.Context(), store.CreateEchoGrantParams{
		GrantID: grant, NetworkID: netID, SourceNodeID: nodeA, DestNodeID: nodeB, CreatedAt: nowUnix + 2,
		CreatedBy: "test", Audit: discoAudit("grant.create", "echo_grant", &grant, nowUnix+2),
	}); err != nil {
		t.Fatal(err)
	}
	if err := hub.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	peers := recvEnv(t, sent).GetDelta().GetUpsertPeers()
	if len(peers) != 1 || !bytes.Equal(peers[0].GetDiscoPublicKey(), key) {
		t.Fatalf("granted 1.1 peer did not get the disco key: %+v", peers)
	}

	in, err := s.ReadNetworkSnapshotForNode(t.Context(), netID, nodeB)
	if err != nil {
		t.Fatal(err)
	}
	view10, err := compileSnapshotViewForVersion(in, nowUnix+2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(view10.GetPeers()) != 1 || len(view10.GetPeers()[0].GetDiscoPublicKey()) != 0 {
		t.Fatal("a 1.0 view carries a disco key")
	}
}

func TestNetmap_LateDiscoKeyReachesPeerAsDelta(t *testing.T) {
	const nowUnix = int64(1770000000)
	s, netID, nodeA, nodeB := setupRelayMapDB(t, nowUnix)
	grant := fixtureID(t, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	if _, err := s.CreateEchoGrant(t.Context(), store.CreateEchoGrantParams{
		GrantID: grant, NetworkID: netID, SourceNodeID: nodeA, DestNodeID: nodeB, CreatedAt: nowUnix,
		CreatedBy: "test", Audit: discoAudit("grant.create", "echo_grant", &grant, nowUnix),
	}); err != nil {
		t.Fatal(err)
	}
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	sent10, sent11 := make(chan *controlv1.NetmapEnvelope, 8), make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, t.Context(), hub, netID, nodeA, 0, sent10)()
	defer startSubDirect(t, t.Context(), hub, netID, nodeB, 1, sent11)()
	first := recvEnv(t, sent11)
	recvEnv(t, sent10)

	for i, node := range []store.ID{nodeA, nodeB} {
		p := store.SetNodeDiscoKeyParams{NetworkID: netID, NodeID: node, NowUnix: nowUnix + 1, Audit: discoAudit("node.disco_key.set", "node", &node, nowUnix+1)}
		p.DiscoPubKey[0] = byte(9 + i)
		if _, err := s.SetNodeDiscoKey(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	if err := hub.PollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	env := recvEnv(t, sent11)
	peers := env.GetDelta().GetUpsertPeers()
	if len(peers) != 1 || len(peers[0].GetDiscoPublicKey()) != 32 || env.GetPolicyRevision() <= first.GetPolicyRevision() {
		t.Fatalf("late key: revision %d -> %d, peers %+v", first.GetPolicyRevision(), env.GetPolicyRevision(), peers)
	}
	select {
	case env := <-sent10:
		t.Fatalf("1.0 stream got an update for a disco key: %+v", env)
	default:
	}
}

// ADR-174: the authorization digest does not see disco keys, so the hub checks them itself.
func TestDiscoKeysChanged(t *testing.T) {
	view := func(id string, key byte) *controlv1.NetmapSnapshot {
		p := &controlv1.PeerView{NodeId: id}
		if key != 0 {
			p.DiscoPublicKey = bytes.Repeat([]byte{key}, 32)
		}
		return &controlv1.NetmapSnapshot{Peers: []*controlv1.PeerView{p}}
	}
	for _, tc := range []struct {
		name       string
		prev, next *controlv1.NetmapSnapshot
		want       bool
	}{
		{"same", view("a", 1), view("a", 1), false},
		{"changed", view("a", 1), view("a", 2), true},
		{"added to known peer", view("a", 0), view("a", 1), true},
		{"dropped", view("a", 1), view("a", 0), true},
		{"new peer", view("a", 1), view("b", 2), false},
	} {
		if got := discoKeysChanged(tc.prev, tc.next); got != tc.want {
			t.Errorf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}
