package netmap

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// A publication reaches connected agents as a delta: only the destination gets
// the inbound grant, and an empty policy withdraws both (P3-05).
func TestPolicyOutboxCutover(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, a, b := setupRelayMapDB(t, nowUnix)
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	sentA, sentB := make(chan *controlv1.NetmapEnvelope, 8), make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, ctx, hub, netID, a, 1, sentA)()
	defer startSubDirect(t, ctx, hub, netID, b, 1, sentB)()
	for _, sent := range []chan *controlv1.NetmapEnvelope{sentA, sentB} {
		if n := len(recvEnv(t, sent).GetSnapshot().GetPeers()); n != 0 {
			t.Fatalf("%d peers without a grant", n)
		}
	}
	publish := func(rules string) {
		t.Helper()
		id, err := store.NewID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: netID, DocumentID: id, UserID: store.ID{1}, Actor: "user:test", NowUnix: nowUnix,
			Document: fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[%s],"tests":[]}`, rules)}); err != nil {
			t.Fatal(err)
		}
		if err := hub.PollOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	publish(fmt.Sprintf(`{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}`, a, b))

	da, db := recvEnv(t, sentA).GetDelta(), recvEnv(t, sentB).GetDelta()
	if len(da.GetUpsertPeers()) != 1 || !da.GetUpsertPeers()[0].GetMayInitiateEcho() || len(da.GetFilterUpdate().GetGrants()) != 0 {
		t.Fatalf("a may ping b, but got %+v", da)
	}
	if len(db.GetUpsertPeers()) != 1 || db.GetUpsertPeers()[0].GetMayInitiateEcho() || len(db.GetFilterUpdate().GetGrants()) != 1 ||
		db.GetFilterUpdate().GetGrants()[0].GetSourceNodeId() != a.String() {
		t.Fatalf("b must only accept a, but got %+v", db)
	}
	publish("")
	if d := recvEnv(t, sentA).GetDelta(); len(d.GetRemovePeerIds()) != 1 {
		t.Fatalf("a keeps the peer: %+v", d)
	}
	if d := recvEnv(t, sentB).GetDelta(); len(d.GetRemovePeerIds()) != 1 || !d.GetFilterUpdate().GetReplaceAll() || len(d.GetFilterUpdate().GetGrants()) != 0 {
		t.Fatalf("b keeps the peer or its grant: %+v", d)
	}
}

func echoBoth() []store.PeerPermission {
	return []store.PeerPermission{{Protocol: "echo"}, {IPv6: true, Protocol: "echo"}}
}

func policyInput(t *testing.T, peers ...store.PeerSnapshot) *store.NetmapSnapshotInput {
	t.Helper()
	node := func(n byte) (store.Node, store.NodePublicKey, store.AddressAllocation) {
		return store.Node{NodeID: store.ID{6: 0x40, 8: 0x80, 15: n}, NetworkID: store.ID{6: 0x40, 8: 0x80, 14: 1}, State: store.NodeStateActive},
			store.NodePublicKey{NodePubKey: [32]byte{n}, ExpiresAt: 1000 + int64(n)},
			store.AddressAllocation{IPv4: [4]byte{100, 64, 0, n}, IPv6: [16]byte{0: 0xfd, 15: n}}
	}
	in := &store.NetmapSnapshotInput{PolicyActive: true, PolicyRevision: 3}
	in.Recipient.Node, in.Recipient.ActiveKey, in.Recipient.Allocation = node(1)
	for i := range peers {
		peers[i].Node, peers[i].ActiveKey, peers[i].Allocation = node(byte(i + 2))
	}
	in.Peers = peers
	return in
}

// An agent gets all its rules or none: older agents cannot be told about TCP,
// UDP or a single address family (ADR-202).
func TestAB10_PolicyFilterByVersion(t *testing.T) {
	grant := store.ID{6: 0x40, 8: 0x80, 13: 7}
	echo := store.PeerSnapshot{MayInitiateEcho: true, InboundGrantID: &grant, Inbound: echoBoth(), Outbound: echoBoth()}
	web := []store.PeerPermission{{Protocol: "tcp", Ports: []store.PortSpan{{From: 443, To: 443}, {From: 8000, To: 8002}}}}
	for name, tc := range map[string]struct {
		peers   []store.PeerSnapshot
		old     int // peers on 1.0 and 1.1
		in, out int // rules on 1.2
	}{
		"echo":            {[]store.PeerSnapshot{echo}, 1, 2, 2},
		"nothing":         {nil, 0, 0, 0},
		"tcp inbound":     {[]store.PeerSnapshot{{Inbound: web}}, 0, 1, 0},
		"tcp and echo":    {[]store.PeerSnapshot{echo, {Outbound: web}}, 0, 2, 3},
		"one echo family": {[]store.PeerSnapshot{echo, {Inbound: echoBoth()[:1]}}, 0, 3, 2},
	} {
		in := policyInput(t, tc.peers...)
		for minor := range uint32(3) {
			v, err := compileSnapshotViewForVersion(in, 500, minor)
			if err != nil {
				t.Fatalf("%s on 1.%d: %v", name, minor, err)
			}
			if err := controlproto.ValidateStrictP1SnapshotForVersion(v, v.GetSelf().GetNetworkId(), v.GetSelf().GetNodeId(), minor); err != nil {
				t.Errorf("%s on 1.%d: %v", name, minor, err)
			}
			if minor < 2 {
				if v.PolicyFilter != nil || len(v.Peers) != tc.old || len(v.InboundGrants) != tc.old {
					t.Errorf("%s on 1.%d: %+v", name, minor, v)
				}
				continue
			}
			f := v.GetPolicyFilter()
			if f == nil || len(v.Peers) != len(tc.peers) || len(v.InboundGrants) != 0 || len(f.InboundRules) != tc.in || len(f.OutboundRules) != tc.out {
				t.Errorf("%s on 1.2: %+v", name, v)
			}
		}
	}

	// The rules of a peer leave five minutes before its key ends (ADR-045).
	v, err := compileSnapshotViewForVersion(policyInput(t, echo, store.PeerSnapshot{Inbound: web}), 702, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Peers) != 1 || len(v.PolicyFilter.InboundRules) != 1 || len(v.PolicyFilter.OutboundRules) != 0 {
		t.Errorf("after the expiry of a peer: %+v", v)
	}
	r := v.PolicyFilter.InboundRules[0]
	if r.GetPeerNodeId() != v.Peers[0].GetNodeId() || r.GetFamily() != controlv1.AddressFamily_ADDRESS_FAMILY_IPV4 ||
		r.GetProtocol() != controlv1.RuleProtocol_RULE_PROTOCOL_TCP || len(r.GetDestinationPorts()) != 2 ||
		r.GetDestinationPorts()[1].GetFromPort() != 8000 || r.GetDestinationPorts()[1].GetToPort() != 8002 {
		t.Errorf("rule %+v", r)
	}
	// The rules follow the order of the peer IDs, whatever the store returns.
	in := policyInput(t, store.PeerSnapshot{Inbound: web}, store.PeerSnapshot{Inbound: web})
	slices.Reverse(in.Peers)
	if v, err = compileSnapshotViewForVersion(in, 500, 2); err != nil || v.PolicyFilter.InboundRules[0].GetPeerNodeId() >= v.PolicyFilter.InboundRules[1].GetPeerNodeId() {
		t.Errorf("order of the rules: %+v, %v", v, err)
	}
	twice := []store.PeerPermission{{Protocol: "echo"}, {Protocol: "echo"}}
	if v, err = compileSnapshotViewForVersion(policyInput(t, store.PeerSnapshot{Inbound: twice, InboundGrantID: &grant}), 500, 1); err != nil || len(v.Peers) != 0 {
		t.Errorf("one family twice on 1.1: %+v, %v", v, err)
	}
	// Without a policy the echo grants decide and there is no filter.
	in = policyInput(t, store.PeerSnapshot{MayInitiateEcho: true})
	in.PolicyActive = false
	if v, err = compileSnapshotViewForVersion(in, 500, 2); err != nil || v.PolicyFilter != nil || len(v.Peers) != 1 {
		t.Errorf("echo grants on 1.2: %+v, %v", v, err)
	}
}

func TestPolicyFilterDelta(t *testing.T) {
	compile := func(active bool, peers ...store.PeerSnapshot) *controlv1.NetmapSnapshot {
		in := policyInput(t, peers...)
		in.PolicyActive = active
		v, err := compileSnapshotViewForVersion(in, 500, 2)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tcp := func(port uint16) store.PeerSnapshot {
		return store.PeerSnapshot{Inbound: []store.PeerPermission{{Protocol: "tcp", Ports: []store.PortSpan{{From: port, To: port}}}}}
	}
	legacy, a, b, empty := compile(false), compile(true, tcp(1)), compile(true, tcp(2)), compile(true)
	// A database that lost its policy must not look like "nothing changed".
	sub := &subscriberState{protocolMajor: 1, protocolMinor: 2, seq: 1, lastView: a, sendFn: func(*controlv1.NetmapEnvelope) error { t.Error("sent"); return nil }}
	if err := (&Hub{}).sendDeltaLocked(sub, legacy, 9, time.Unix(500, 0)); err == nil || sub.policyRevision == 9 {
		t.Errorf("a vanished filter: %v", err)
	}
	if d := compileDelta(a, a); d != nil {
		t.Errorf("no change gave %+v", d)
	}
	if d := compileDelta(a, b); d == nil || len(d.UpsertPeers) != 0 || d.GetPolicyFilterUpdate().GetInboundRules()[0].GetDestinationPorts()[0].GetFromPort() != 2 {
		t.Errorf("changed port: %+v", d)
	}
	// An empty filter is a decision and must be sent, also as the first one.
	for name, from := range map[string]*controlv1.NetmapSnapshot{"last rule removed": a, "first policy": legacy} {
		if d := compileDelta(from, empty); d == nil || d.PolicyFilterUpdate == nil || len(d.PolicyFilterUpdate.InboundRules) != 0 {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// The same with the real store: from the stored document to the messages of both
// protocol versions.
func TestAB12_StoredPolicyReachesAgents(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	path := filepath.Join(t.TempDir(), "hub.db")
	s, netID, a, b := setupRelayMapDBAt(t, path, nowUnix)
	subscribe := func(node store.ID, minor uint32) (*Hub, chan *controlv1.NetmapEnvelope) {
		t.Helper()
		hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
		if err != nil {
			t.Fatal(err)
		}
		sent := make(chan *controlv1.NetmapEnvelope, 8)
		t.Cleanup(startSubDirect(t, ctx, hub, netID, node, minor, sent))
		return hub, sent
	}
	hub, sent := subscribe(b, 2)
	if v := recvEnv(t, sent).GetSnapshot(); v == nil || v.PolicyFilter != nil {
		t.Fatalf("a filter without a policy: %+v", v)
	}
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: netID, DocumentID: id, UserID: store.ID{1}, Actor: "user:test", NowUnix: nowUnix,
		Document: fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, a, b)}); err != nil {
		t.Fatal(err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	env := recvEnv(t, sent)
	d := env.GetDelta()
	if len(d.GetUpsertPeers()) != 1 || len(d.GetPolicyFilterUpdate().GetInboundRules()) != 2 || len(d.GetPolicyFilterUpdate().GetOutboundRules()) != 0 || len(d.GetFilterUpdate().GetGrants()) != 0 {
		t.Fatalf("delta of the first policy: %+v", d)
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, 2); err != nil {
		t.Errorf("delta: %v", err)
	}

	// No publication accepts TCP before P3-07, so the test writes the document.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, `UPDATE policy_revisions SET document = ?`,
		fmt.Sprintf(`{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"tcp","destinationPorts":[22]}],"tests":[]}`, a, b)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		node    store.ID
		minor   uint32
		peers   int
		in, out int
	}{{a, 1, 0, 0, 0}, {b, 0, 0, 0, 0}, {a, 2, 1, 0, 2}, {b, 2, 1, 2, 0}} {
		_, sent := subscribe(tc.node, tc.minor)
		v := recvEnv(t, sent).GetSnapshot()
		if v == nil || len(v.Peers) != tc.peers || len(v.InboundGrants) != 0 || (v.PolicyFilter != nil) != (tc.minor == 2) ||
			len(v.PolicyFilter.GetInboundRules()) != tc.in || len(v.PolicyFilter.GetOutboundRules()) != tc.out {
			t.Errorf("node %s on 1.%d: %+v", tc.node, tc.minor, v)
		}
	}
}

// An agent refuses other content under the policy revision it knows. An upgrade
// or a downgrade of the agent must therefore move the revision (ADR-203).
func TestAB10_ProtocolChangeMovesRevision(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, a, b := setupRelayMapDB(t, nowUnix)
	hub, err := NewHub(HubConfig{Repo: s, HistoryEpoch: 5, Now: func() time.Time { return time.Unix(nowUnix, 0).UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{NetworkID: netID, DocumentID: id, UserID: store.ID{1}, Actor: "user:test", NowUnix: nowUnix,
		Document: fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"echo","destinationPorts":[]}],"tests":[]}`, a, b)}); err != nil {
		t.Fatal(err)
	}
	digests := map[uint64][32]byte{}
	last := uint64(0)
	for i, step := range []struct {
		minor uint32
		moves bool
	}{{1, true}, {0, false}, {2, true}, {2, false}, {1, true}} {
		sent := make(chan *controlv1.NetmapEnvelope, 8)
		cancel := startSubDirect(t, ctx, hub, netID, b, step.minor, sent)
		env := recvEnv(t, sent)
		cancel()
		if (env.PolicyRevision > last) != step.moves || env.PolicyRevision < last {
			t.Errorf("step %d on 1.%d: revision %d after %d", i, step.minor, env.PolicyRevision, last)
		}
		last = env.PolicyRevision
		digest, err := netmapdigest.AuthorizationDigestForVersion(env.GetSnapshot(), step.minor)
		if err != nil {
			t.Fatal(err)
		}
		if old, ok := digests[last]; ok && old != digest {
			t.Errorf("step %d: two digests for revision %d", i, last)
		}
		digests[last] = digest
	}
}
