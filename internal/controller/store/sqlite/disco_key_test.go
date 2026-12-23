package sqlite_test

import (
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func enrollDiscoTestNode(t *testing.T, s *sqlite.Store, netID store.ID, name string, serial byte, now int64, disco *[32]byte) store.NodeRecord {
	t.Helper()
	params := makeNodeNameEnrollmentParams(t, netID, createNodeNameTestCredential(t, s, netID, now), name, serial, now+1)
	params.DiscoPubKey = disco
	res, err := s.EnrollNode(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}
	return res.Node
}

func discoParams(netID, nodeID store.ID, key [32]byte, now int64) store.SetNodeDiscoKeyParams {
	return store.SetNodeDiscoKeyParams{
		NetworkID: netID, NodeID: nodeID, DiscoPubKey: key, NowUnix: now,
		Audit: testAudit("node.disco_key.set", "node", &nodeID, now),
	}
}

// ADR-173: a node without a key registers it once, with audit, revision and
// outbox; the same key again writes nothing and another key is refused.
func TestSetNodeDiscoKeyRegistersOnce(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	node := enrollDiscoTestNode(t, s, netID, "phase1", 1, now, nil)
	id := node.Node.NodeID
	pos, err := s.LatestOutboxCommitPos(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.GetNetwork(t.Context(), netID)
	if err != nil {
		t.Fatal(err)
	}

	key := randBytes32(t)
	changed, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, id, key, now+2))
	if err != nil || !changed {
		t.Fatalf("first registration: changed=%t err=%v", changed, err)
	}
	got, err := s.GetNode(t.Context(), netID, id)
	if err != nil || got.ActiveKey.DiscoPubKey == nil || *got.ActiveKey.DiscoPubKey != key || got.ActiveKey.KeyID != node.ActiveKey.KeyID {
		t.Fatalf("stored key missing or on another key row: err=%v", err)
	}
	after, err := s.GetNetwork(t.Context(), netID)
	if err != nil || after.PolicyRevision != before.PolicyRevision+1 {
		t.Fatalf("policy revision %d -> %d, err=%v", before.PolicyRevision, after.PolicyRevision, err)
	}
	events, err := s.ListOutboxAfter(t.Context(), netID, pos, 10)
	if err != nil || len(events) != 1 || events[0].ChangeKind != "node.disco_key.set" || events[0].PolicyRevision != after.PolicyRevision {
		t.Fatalf("outbox events = %+v, err=%v", events, err)
	}

	state := enrollmentState(t, s)
	if changed, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, id, key, now+3)); err != nil || changed {
		t.Fatalf("same key again: changed=%t err=%v", changed, err)
	}
	if changed, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, id, randBytes32(t), now+4)); !errors.Is(err, store.ErrConflict) || changed {
		t.Fatalf("other key: changed=%t err=%v, want ErrConflict", changed, err)
	}
	if !reflect.DeepEqual(state, enrollmentState(t, s)) {
		t.Fatal("a repeated or refused registration changed stored state")
	}
}

func TestSetNodeDiscoKeyRefusals(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	node := enrollDiscoTestNode(t, s, netID, "target", 1, now, nil).Node.NodeID
	expiry := now + 1 + 86400

	for _, tc := range []struct {
		name   string
		params store.SetNodeDiscoKeyParams
		want   error
	}{
		{"zero key", discoParams(netID, node, [32]byte{}, now+2), store.ErrInvalidInput},
		{"unknown node", discoParams(netID, mustID(t), randBytes32(t), now+2), store.ErrNotFound},
		{"foreign network", discoParams(mustID(t), node, randBytes32(t), now+2), store.ErrNotFound},
		{"expired node key", discoParams(netID, node, randBytes32(t), expiry), store.ErrInvalidTransition},
	} {
		state := enrollmentState(t, s)
		if changed, err := s.SetNodeDiscoKey(t.Context(), tc.params); !errors.Is(err, tc.want) || changed {
			t.Errorf("%s: changed=%t err=%v, want %v", tc.name, changed, err, tc.want)
		}
		if !reflect.DeepEqual(state, enrollmentState(t, s)) {
			t.Errorf("%s: changed stored state", tc.name)
		}
	}

	if _, err := s.TransitionNodeState(t.Context(), store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: node, ToState: store.NodeStateDisabled, NowUnix: now + 3,
		Audit: testAudit("node.disable", "node", &node, now+3),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, node, randBytes32(t), now+4)); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("disabled node: err=%v, want ErrInvalidTransition", err)
	}
}

// AB-06, AB-12: a peer knows the disco keys of its peers. Claiming one of them
// must fail, or every node that sees both would refuse its netmap.
func TestAB06_DiscoKeyOfAnotherNodeRefused(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	key := randBytes32(t)
	victim := enrollDiscoTestNode(t, s, netID, "victim", 1, now, &key).Node.NodeID
	attacker := enrollDiscoTestNode(t, s, netID, "attacker", 2, now, nil).Node.NodeID

	enroll := makeNodeNameEnrollmentParams(t, netID, createNodeNameTestCredential(t, s, netID, now), "clone", 3, now+2)
	enroll.DiscoPubKey = &key
	state := enrollmentState(t, s)
	if _, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, attacker, key, now+2)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("registration with a copied key: err=%v, want ErrConflict", err)
	}
	if _, err := s.EnrollNode(t.Context(), enroll); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("enrollment with a copied key: err=%v, want ErrConflict", err)
	}
	if !reflect.DeepEqual(state, enrollmentState(t, s)) {
		t.Fatal("a refused key changed stored state or consumed a credential")
	}

	// A removed node is in no netmap any more, so its key blocks nobody.
	if _, err := s.TransitionNodeState(t.Context(), store.TransitionNodeStateParams{
		NetworkID: netID, NodeID: victim, ToState: store.NodeStateRemoved, NowUnix: now + 3,
		Audit: testAudit("node.remove", "node", &victim, now+3),
	}); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.SetNodeDiscoKey(t.Context(), discoParams(netID, attacker, key, now+4)); err != nil || !changed {
		t.Fatalf("key of a removed node: changed=%t err=%v", changed, err)
	}
}

func TestSetNodeDiscoKeyConcurrentFirstRegistration(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	node := enrollDiscoTestNode(t, s, netID, "race", 1, now, nil).Node.NodeID
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		changes int
	)
	for range 4 {
		params := discoParams(netID, node, randBytes32(t), now+2)
		wg.Go(func() {
			changed, err := s.SetNodeDiscoKey(t.Context(), params)
			if err != nil && !errors.Is(err, store.ErrConflict) {
				t.Errorf("unexpected error: %v", err)
			}
			if changed {
				mu.Lock()
				changes++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if changes != 1 {
		t.Fatalf("%d different keys were accepted, want 1", changes)
	}
}

// ADR-032, ADR-173: the retry tuple also covers a disco key that both sides know.
func TestEnrollRetryChecksDiscoKey(t *testing.T) {
	s, netID, now := openNodeNameTestStore(t)
	token := createNodeNameTestCredential(t, s, netID, now)
	key, other := randBytes32(t), randBytes32(t)
	params := makeNodeNameEnrollmentParams(t, netID, token, "retry", 1, now+1)
	params.DiscoPubKey = &key
	first, err := s.EnrollNode(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}
	state := enrollmentState(t, s)
	for _, tc := range []struct {
		name  string
		disco *[32]byte
		want  error
	}{
		{"same", &key, nil},
		{"absent", nil, nil},
		{"different", &other, store.ErrConflict},
	} {
		params.DiscoPubKey = tc.disco
		res, err := s.EnrollNode(t.Context(), params)
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: err=%v, want %v", tc.name, err, tc.want)
		}
		if err == nil && (!res.Replayed || res.Node.Node.NodeID != first.Node.Node.NodeID || *res.Node.ActiveKey.DiscoPubKey != key) {
			t.Fatalf("%s: replay returned another node or key", tc.name)
		}
	}
	zero := [32]byte{}
	params.DiscoPubKey = &zero
	if _, err := s.EnrollNode(t.Context(), params); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("zero key: err=%v, want ErrInvalidInput", err)
	}
	if !reflect.DeepEqual(state, enrollmentState(t, s)) {
		t.Fatal("a retry changed stored state")
	}
}
