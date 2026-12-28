package sqlite_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func newX25519Pub(t *testing.T) [32]byte {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.X25519().GenerateKey: %v", err)
	}
	return [32]byte(priv.PublicKey().Bytes())
}

func enrollRotatableNode(t *testing.T, s *sqlite.Store, netID store.ID, name string, serial byte, discoKey *[32]byte, now int64, tags ...store.ID) store.NodeRecord {
	t.Helper()
	_, token, err := createTaggedCredential(t, s, netID, now, tags...)
	if err != nil {
		t.Fatalf("createTaggedCredential: %v", err)
	}
	params := makeNodeNameEnrollmentParams(t, netID, token, name, serial, now)
	params.NodePubKey = newX25519Pub(t)
	params.DiscoPubKey = discoKey
	res, err := s.EnrollNode(context.Background(), params)
	if err != nil {
		t.Fatalf("EnrollNode(%s): %v", name, err)
	}
	return res.Node
}

func rotateParams(netID, nodeID store.ID, machine, nodePub [32]byte, discoPub *[32]byte, now int64) store.RotateNodeKeyParams {
	return store.RotateNodeKeyParams{
		NetworkID:     netID,
		NodeID:        nodeID,
		MachinePubKey: machine,
		NodePubKey:    nodePub,
		DiscoPubKey:   discoPub,
		NowUnix:       now,
		Audit:         testAudit(store.AuditActionNodeKeyRotate, "node", &nodeID, now),
	}
}

func TestAB13_RotateNodeKey_KeepsExpiry(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addNetwork(t, s, "rotate-net", "100.64.90.0/24", "fd00:90::/48")
	alice := addUser(t, s, "alice", memberOf(netID))
	tagID := mustID(t)
	if _, err := s.CreateTag(ctx, store.CreateTagParams{
		TagID: tagID, NetworkID: netID, Name: "srv", NowUnix: t0,
		Audit: testAudit("tag.create", "tag", &tagID, t0),
	}); err != nil {
		t.Fatal(err)
	}

	disco1 := newX25519Pub(t)
	owned := enrollRotatableNode(t, s, netID, "owned", 1, &disco1, t0)
	if _, err := s.SetNodeOwner(ctx, store.SetNodeOwnerParams{
		NetworkID: netID, NodeID: owned.Node.NodeID, UserID: alice, NowUnix: t0 + 1,
		Audit: testAudit("node.owner.set", "node", &owned.Node.NodeID, t0+1),
	}); err != nil {
		t.Fatal(err)
	}
	origExpires := owned.ActiveKey.ExpiresAt
	nodeID := owned.Node.NodeID
	machine := owned.Node.MachinePubKey

	revBefore := countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:])
	auditBefore := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE network_id = ?`, netID[:])
	outboxBefore := countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netID[:])
	revocBefore := countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ?`, nodeID[:])

	node2, disco2 := newX25519Pub(t), newX25519Pub(t)
	got, err := s.RotateNodeKey(ctx, rotateParams(netID, nodeID, machine, node2, &disco2, t0+100))
	if err != nil {
		t.Fatalf("RotateNodeKey(owned): %v", err)
	}
	if got.Node.NodeID != nodeID ||
		got.Node.NetworkID != netID ||
		got.Node.MachinePubKey != machine ||
		got.Node.Name != owned.Node.Name ||
		got.Node.State != store.NodeStateActive ||
		got.Node.CreatedAt != owned.Node.CreatedAt ||
		got.Node.UpdatedAt != t0+100 ||
		got.Node.OwnerUserID == nil || *got.Node.OwnerUserID != alice ||
		len(got.TagIDs) != 0 ||
		got.Allocation != owned.Allocation {
		t.Fatalf("owned node metadata changed: got %+v, orig %+v", got, owned)
	}
	if got.ActiveKey.KeyID == owned.ActiveKey.KeyID ||
		got.ActiveKey.NodePubKey != node2 ||
		got.ActiveKey.DiscoPubKey == nil || *got.ActiveKey.DiscoPubKey != disco2 ||
		got.ActiveKey.CreatedAt != t0+100 ||
		got.ActiveKey.ExpiresAt != origExpires ||
		got.ActiveKey.SupersededAt != nil {
		t.Fatalf("rotated key unexpected: got %+v, want expires %d", got.ActiveKey, origExpires)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM node_public_keys WHERE key_id = ? AND superseded_at = ?`, owned.ActiveKey.KeyID[:], t0+100); n != 1 {
		t.Fatalf("old key was not marked superseded at %d", t0+100)
	}
	if rev := countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:]); rev != revBefore+1 {
		t.Fatalf("policy_revision = %d, want %d", rev, revBefore+1)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE network_id = ?`, netID[:]); n != auditBefore+1 {
		t.Fatalf("audit count = %d, want %d", n, auditBefore+1)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE target_id = ? AND action = ?`, nodeID[:], store.AuditActionNodeKeyRotate); n != 1 {
		t.Fatalf("rotate audit count = %d, want 1", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netID[:]); n != outboxBefore+1 {
		t.Fatalf("outbox count = %d, want %d", n, outboxBefore+1)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ? AND scope_node_id = ? AND change_kind = ?`, netID[:], nodeID[:], store.NodeKeyRotateChangeKind); n != 1 {
		t.Fatalf("rotate outbox count = %d, want 1", n)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ?`, nodeID[:]); n != revocBefore+1 {
		t.Fatalf("revocation count = %d, want %d", n, revocBefore+1)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ? AND reason = ?`, nodeID[:], string(store.RelayRevocationKeyRotated)); n != 1 {
		t.Fatalf("key_rotated revocation count = %d, want 1", n)
	}

	// Retry with the exact same current node key and disco key writes nothing.
	stateBefore := dumpJoinState(t, s)
	auditBefore = countRows(t, s, `SELECT COUNT(*) FROM audit_events`)
	outboxBefore = countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox`)
	revocBefore = countRows(t, s, `SELECT COUNT(*) FROM relay_revocations`)
	revBefore = countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:])

	retried, err := s.RotateNodeKey(ctx, rotateParams(netID, nodeID, machine, node2, &disco2, t0+150))
	if err != nil {
		t.Fatalf("retry RotateNodeKey: %v", err)
	}
	if retried.ActiveKey.KeyID != got.ActiveKey.KeyID ||
		retried.ActiveKey.NodePubKey != node2 ||
		retried.ActiveKey.ExpiresAt != origExpires ||
		retried.Node.UpdatedAt != t0+100 {
		t.Fatalf("retry returned unexpected record: %+v", retried)
	}
	if countRows(t, s, `SELECT COUNT(*) FROM audit_events`) != auditBefore ||
		countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox`) != outboxBefore ||
		countRows(t, s, `SELECT COUNT(*) FROM relay_revocations`) != revocBefore ||
		countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:]) != revBefore ||
		dumpJoinState(t, s) != stateBefore {
		t.Fatal("retry modified database state")
	}

	// Keeping the same disco key on a new node key succeeds and keeps expiry.
	node3 := newX25519Pub(t)
	keptDisco, err := s.RotateNodeKey(ctx, rotateParams(netID, nodeID, machine, node3, &disco2, t0+200))
	if err != nil {
		t.Fatalf("RotateNodeKey keeping disco key: %v", err)
	}
	if keptDisco.ActiveKey.NodePubKey != node3 ||
		keptDisco.ActiveKey.DiscoPubKey == nil || *keptDisco.ActiveKey.DiscoPubKey != disco2 ||
		keptDisco.ActiveKey.ExpiresAt != origExpires {
		t.Fatalf("rotate keeping disco key = %+v", keptDisco.ActiveKey)
	}

	// Rotating to a nil disco key clears it and keeps expiry; repeating it writes nothing.
	node4 := newX25519Pub(t)
	cleared, err := s.RotateNodeKey(ctx, rotateParams(netID, nodeID, machine, node4, nil, t0+250))
	if err != nil {
		t.Fatalf("RotateNodeKey nil disco: %v", err)
	}
	if cleared.ActiveKey.DiscoPubKey != nil || cleared.ActiveKey.ExpiresAt != origExpires {
		t.Fatalf("rotate nil disco = %+v", cleared.ActiveKey)
	}
	stateBefore = dumpJoinState(t, s)
	if retryNil, err := s.RotateNodeKey(ctx, rotateParams(netID, nodeID, machine, node4, nil, t0+260)); err != nil || retryNil.ActiveKey.KeyID != cleared.ActiveKey.KeyID {
		t.Fatalf("retry nil disco = %+v, %v", retryNil, err)
	}
	if dumpJoinState(t, s) != stateBefore {
		t.Fatal("retry with nil disco modified database state")
	}

	// Tagged node keeps its exact tags, nil owner, ID, addresses, and expiry.
	tagged := enrollRotatableNode(t, s, netID, "tagged", 2, nil, t0, tagID)
	nodeT := newX25519Pub(t)
	gotT, err := s.RotateNodeKey(ctx, rotateParams(netID, tagged.Node.NodeID, tagged.Node.MachinePubKey, nodeT, nil, t0+100))
	if err != nil {
		t.Fatalf("RotateNodeKey(tagged): %v", err)
	}
	if gotT.Node.NodeID != tagged.Node.NodeID ||
		gotT.Allocation != tagged.Allocation ||
		gotT.Node.OwnerUserID != nil ||
		!slices.Equal(gotT.TagIDs, []store.ID{tagID}) ||
		gotT.ActiveKey.NodePubKey != nodeT ||
		gotT.ActiveKey.ExpiresAt != tagged.ActiveKey.ExpiresAt {
		t.Fatalf("tagged node mismatch: got %+v, orig %+v", gotT, tagged)
	}
}

func TestRotateNodeKey_RefusesReusedAndInvalidKeys(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addNetwork(t, s, "refuse-net", "100.64.91.0/24", "fd00:91::/48")
	otherNet := addNetwork(t, s, "other-net", "100.64.92.0/24", "fd00:92::/48")

	discoA, discoB, discoJoin := newX25519Pub(t), newX25519Pub(t), newX25519Pub(t)
	a := enrollRotatableNode(t, s, netID, "node-a", 1, &discoA, t0)
	b := enrollRotatableNode(t, s, netID, "node-b", 2, &discoB, t0)

	// Rotate A once so a.ActiveKey.NodePubKey is superseded.
	aNew := newX25519Pub(t)
	aCur, err := s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, a.Node.MachinePubKey, aNew, &discoA, t0+10))
	if err != nil {
		t.Fatal(err)
	}

	// Open join request claiming both a node key and a disco key in netID.
	joinNodeKey := newX25519Pub(t)
	jrParams := makeJoinParams(t, netID, "jr-op", randBytes32(t), joinNodeKey, randBytes32(t), t0+11)
	jrParams.DiscoPubKey = &discoJoin
	if _, err := createJoin(ctx, s, jrParams); err != nil {
		t.Fatal(err)
	}

	before := dumpJoinState(t, s)
	otherDisco := newX25519Pub(t)
	conflicts := []struct {
		name  string
		node  [32]byte
		disco *[32]byte
	}{
		{"same current node key with different disco", aCur.ActiveKey.NodePubKey, &otherDisco},
		{"same current node key dropping disco", aCur.ActiveKey.NodePubKey, nil},
		{"reused own old superseded key", a.ActiveKey.NodePubKey, &discoA},
		{"current key of another node", b.ActiveKey.NodePubKey, &discoA},
		{"node key of open join request", joinNodeKey, &discoA},
		{"disco key of another active node", newX25519Pub(t), &discoB},
		{"disco key of open join request", newX25519Pub(t), &discoJoin},
	}
	for _, tc := range conflicts {
		_, err := s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, a.Node.MachinePubKey, tc.node, tc.disco, t0+20))
		wantErr(t, tc.name, err, store.ErrConflict)
	}
	if dumpJoinState(t, s) != before {
		t.Fatal("a refused key changed database state")
	}

	// Superseded key of another node.
	c := enrollRotatableNode(t, s, netID, "node-c", 3, nil, t0)
	cOld := c.ActiveKey.NodePubKey
	if _, err := s.RotateNodeKey(ctx, rotateParams(netID, c.Node.NodeID, c.Node.MachinePubKey, newX25519Pub(t), nil, t0+15)); err != nil {
		t.Fatal(err)
	}
	before = dumpJoinState(t, s)
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, a.Node.MachinePubKey, cOld, &discoA, t0+22))
	wantErr(t, "superseded key of another node", err, store.ErrConflict)

	// Invalid keys: zero, low-order u=1, low-order u=p-1, and non-canonical high bit.
	lowOrderPMinus1 := [32]byte{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	}
	highBit := newX25519Pub(t)
	highBit[31] |= 0x80
	for name, bad := range map[string][32]byte{
		"zero":     {},
		"u=1":      {1},
		"u=p-1":    lowOrderPMinus1,
		"high-bit": highBit,
	} {
		_, err = s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, a.Node.MachinePubKey, bad, &discoA, t0+23))
		wantErr(t, "bad node key "+name, err, store.ErrInvalidInput)
		_, err = s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, a.Node.MachinePubKey, newX25519Pub(t), &bad, t0+23))
		wantErr(t, "bad disco key "+name, err, store.ErrInvalidInput)
	}

	// Wrong machine key, other network, and unknown node return ErrNotFound.
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, a.Node.NodeID, randBytes32(t), newX25519Pub(t), &discoA, t0+24))
	wantErr(t, "wrong machine key", err, store.ErrNotFound)
	_, err = s.RotateNodeKey(ctx, rotateParams(otherNet, a.Node.NodeID, a.Node.MachinePubKey, newX25519Pub(t), &discoA, t0+24))
	wantErr(t, "other network", err, store.ErrNotFound)
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, mustID(t), a.Node.MachinePubKey, newX25519Pub(t), &discoA, t0+24))
	wantErr(t, "unknown node", err, store.ErrNotFound)

	if dumpJoinState(t, s) != before {
		t.Fatal("refused rotations changed database state")
	}

	// Same current key with nil stored disco vs non-nil param -> ErrConflict.
	d := enrollRotatableNode(t, s, netID, "node-d", 4, nil, t0)
	beforeD := dumpJoinState(t, s)
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, d.Node.NodeID, d.Node.MachinePubKey, d.ActiveKey.NodePubKey, &otherDisco, t0+25))
	wantErr(t, "same current node key adding disco", err, store.ErrConflict)
	if dumpJoinState(t, s) != beforeD {
		t.Fatal("refused disco addition changed database state")
	}
}

func TestAB13_RotateNodeKey_StatesAndExpiryMargin(t *testing.T) {
	ctx := context.Background()
	s := newAccountStore(t)
	netID := addNetwork(t, s, "state-net", "100.64.93.0/24", "fd00:93::/48")

	// Expiry margin boundary.
	marginNode := enrollRotatableNode(t, s, netID, "margin", 1, nil, t0)
	end := marginNode.ActiveKey.ExpiresAt
	lastUsable := end - store.KeyExpiryMarginSeconds - 1
	rotated, err := s.RotateNodeKey(ctx, rotateParams(netID, marginNode.Node.NodeID, marginNode.Node.MachinePubKey, newX25519Pub(t), nil, lastUsable))
	if err != nil {
		t.Fatalf("rotate 1s before margin: %v", err)
	}
	if rotated.ActiveKey.ExpiresAt != end {
		t.Fatalf("rotate before margin changed expiry: got %d, want %d", rotated.ActiveKey.ExpiresAt, end)
	}

	before := dumpJoinState(t, s)
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, marginNode.Node.NodeID, marginNode.Node.MachinePubKey, newX25519Pub(t), nil, end-store.KeyExpiryMarginSeconds))
	wantErr(t, "at 5-minute margin", err, store.ErrInvalidTransition)
	_, err = s.RotateNodeKey(ctx, rotateParams(netID, marginNode.Node.NodeID, marginNode.Node.MachinePubKey, newX25519Pub(t), nil, end+1))
	wantErr(t, "past expiry", err, store.ErrInvalidTransition)
	if dumpJoinState(t, s) != before {
		t.Fatal("refused rotation near expiry changed state")
	}

	// Disabled, expired, and removed nodes are refused with ErrInvalidTransition.
	for i, state := range []store.NodeState{store.NodeStateDisabled, store.NodeStateExpired, store.NodeStateRemoved} {
		n := enrollRotatableNode(t, s, netID, string(state)+"-node", byte(10+i), nil, t0)
		if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
			NetworkID: netID, NodeID: n.Node.NodeID, ToState: state, NowUnix: t0 + 5,
			Audit: testAudit(stateAction[state], "node", &n.Node.NodeID, t0+5),
		}); err != nil {
			t.Fatal(err)
		}
		stateSnap := dumpJoinState(t, s)
		_, err := s.RotateNodeKey(ctx, rotateParams(netID, n.Node.NodeID, n.Node.MachinePubKey, newX25519Pub(t), nil, t0+10))
		wantErr(t, "state "+string(state), err, store.ErrInvalidTransition)
		if dumpJoinState(t, s) != stateSnap {
			t.Fatalf("refused rotation in state %s changed database state", state)
		}
	}
}

func TestRotateNodeKey_ConcurrentRotationsLeaveOneCurrentKey(t *testing.T) {
	ctx := t.Context()
	s := newAccountStore(t)
	netID := addNetwork(t, s, "race-net", "100.64.94.0/24", "fd00:94::/48")
	n := enrollRotatableNode(t, s, netID, "race-node", 1, nil, t0)
	origExpires := n.ActiveKey.ExpiresAt
	keyA, keyB := newX25519Pub(t), newX25519Pub(t)

	revBefore := countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:])
	auditBefore := countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE network_id = ?`, netID[:])
	outboxBefore := countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netID[:])
	revocBefore := countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ?`, n.Node.NodeID[:])

	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, key := range [][32]byte{keyA, keyB} {
		wg.Add(1)
		go func(k [32]byte) {
			defer wg.Done()
			<-start
			_, err := s.RotateNodeKey(ctx, rotateParams(netID, n.Node.NodeID, n.Node.MachinePubKey, k, nil, t0+30))
			errs <- err
		}(key)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent RotateNodeKey: %v", err)
		}
	}

	if cur := countRows(t, s, `SELECT COUNT(*) FROM node_public_keys WHERE node_id = ? AND superseded_at IS NULL`, n.Node.NodeID[:]); cur != 1 {
		t.Fatalf("current key count = %d, want 1", cur)
	}
	if total := countRows(t, s, `SELECT COUNT(*) FROM node_public_keys WHERE node_id = ?`, n.Node.NodeID[:]); total != 3 {
		t.Fatalf("total key count = %d, want 3", total)
	}
	after, err := s.GetNode(ctx, netID, n.Node.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if (after.ActiveKey.NodePubKey != keyA && after.ActiveKey.NodePubKey != keyB) || after.ActiveKey.ExpiresAt != origExpires {
		t.Fatalf("surviving active key unexpected: %+v, want expiry %d", after.ActiveKey, origExpires)
	}
	if countRows(t, s, `SELECT policy_revision FROM networks WHERE network_id = ?`, netID[:]) != revBefore+2 ||
		countRows(t, s, `SELECT COUNT(*) FROM audit_events WHERE network_id = ?`, netID[:]) != auditBefore+2 ||
		countRows(t, s, `SELECT COUNT(*) FROM netmap_outbox WHERE network_id = ?`, netID[:]) != outboxBefore+2 ||
		countRows(t, s, `SELECT COUNT(*) FROM relay_revocations WHERE node_id = ?`, n.Node.NodeID[:]) != revocBefore+2 {
		t.Fatal("concurrent rotations did not record two full changes")
	}
}

// A key change that fails at any step leaves the old key, its revision and the
// audit log as they were, also after a restart (AC-18, hard rule 8).
func TestAB13_RotateNodeKey_FaultsLeaveNothing(t *testing.T) {
	ctx := t.Context()
	cfg := sqlite.Config{Path: filepath.Join(t.TempDir(), "rotate.db")}
	s, err := sqlite.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	netID := addNetwork(t, s, "rotate-net", "100.64.90.0/24", "fd00:90::/48")
	disco := newX25519Pub(t)
	node := enrollRotatableNode(t, s, netID, "node-1", 1, &disco, t0)
	next, nextDisco := newX25519Pub(t), newX25519Pub(t)
	rotate := func() error {
		_, err := s.RotateNodeKey(ctx, rotateParams(netID, node.Node.NodeID, node.Node.MachinePubKey, next, &nextDisco, t0+100))
		return err
	}
	before := allRows(t, s)
	for _, step := range []sqlite.FaultStep{sqlite.FaultRevisionBump, sqlite.FaultAuditInsert, sqlite.FaultOutboxInsert, sqlite.FaultCommit} {
		s.SetFaultHookForTesting(step)
		if err := rotate(); !errors.Is(err, store.ErrStorage) {
			t.Fatalf("%s: error %v, want the injected one", step, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = sqlite.Open(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(allRows(t, s), before) {
			t.Fatalf("%s: rows changed", step)
		}
	}
	if err := rotate(); err != nil {
		t.Fatalf("without a failure: %v", err)
	}
}
