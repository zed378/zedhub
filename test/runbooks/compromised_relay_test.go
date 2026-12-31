package runbooks_test

import (
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/relaytoken"
)

// TestAB08_AB09_CompromisedRelayRunbookExercise follows the compromised relay
// playbook (docs/DEVOPS/03-RUNBOOKS.md and
// docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md): disable and
// remove a compromised relay and retire its signing key as compromised, then
// verify that nodes get a relay map without it, no new token names it, and a
// second relay refuses tokens issued earlier for the compromised relay.
//
// Production change caught: leaving a disabled/removed relay in nodes' relay
// maps, issuing tokens for an inactive relay, or failing to reject a token
// whose audience relay_id or compromised signing key does not match on another
// relay.
func TestAB08_AB09_CompromisedRelayRunbookExercise(t *testing.T) {
	env := newIncidentEnv(t)
	defer env.stopController()

	netID := env.createNetwork("corp", "100.64.30.0/24")
	keyID := env.generateRelaySigningKey()
	badRelayID, _ := env.addRelay("relay-bad", "relay-bad.test")
	goodRelayID, goodRelayPriv := env.addRelay("relay-good", "relay-good.test")
	_, pak := env.createReusablePreAuthKey("corp")
	env.startController()

	nodeA := env.enrollAgent(netID, pak)
	nodeB := env.enrollAgent(netID, pak)
	env.addEchoGrant(netID, nodeA.nodeID, nodeB.nodeID)

	goodFeed, goodVerifier := env.newRelayFeedClient(goodRelayID, goodRelayPriv)
	if err := goodFeed.FetchOnce(t.Context()); err != nil {
		t.Fatalf("initial relay-good FetchOnce: %v", err)
	}

	nodeA.start(t.Context())
	defer func() { _ = nodeA.stop() }()

	baseA := nodeA.waitView(t, "baseline snapshot with both relays")
	if !viewHasRelay(baseA, badRelayID) || !viewHasRelay(baseA, goodRelayID) {
		t.Fatalf("baseline relay map missing expected relays: got %d relays", len(baseA.EffectiveView.GetRelayMap().GetRelays()))
	}

	// Issue a token naming the compromised relay before retiring it.
	oldToken := env.issueRelayToken(netID, nodeA.nodeID, nodeB.nodeID, badRelayID)
	if len(oldToken) == 0 {
		t.Fatal("expected relay token for active bad relay before retirement")
	}

	// Step 1: disable and remove the compromised relay.
	env.advance(time.Second)
	env.adminOK("admin", "relay", "disable", badRelayID.String(), "--db", env.dbPath)
	env.advance(time.Second)
	env.adminOK("admin", "relay", "remove", badRelayID.String(), "--db", env.dbPath)

	// Step 2: retire the active signing key with --compromised so zero overlap applies.
	env.advance(time.Second)
	env.adminOK("admin", "relay-key", "retire",
		"--db", env.dbPath,
		"--relay-key-dir", env.keyDirPath,
		"--key-id", keyID,
		"--compromised",
	)

	// Nodes get a relay map without the retired relay while keeping the good relay.
	afterA := nodeA.waitUntil(t, "relay map without retired relay", func(v netmap.CandidateView) bool {
		return !viewHasRelay(v, badRelayID) && viewHasRelay(v, goodRelayID)
	})
	if !viewHasPeer(afterA, nodeB.nodeID) {
		t.Fatal("nodeA lost peer after retiring compromised relay")
	}

	// No new token names the retired relay.
	if tok := env.issueRelayToken(netID, nodeA.nodeID, nodeB.nodeID, badRelayID); len(tok) != 0 {
		t.Fatal("AB-08: controller issued a new token naming the retired relay")
	}

	// After the healthy relay fetches the updated state, it refuses the token
	// issued earlier for the compromised relay.
	if err := goodFeed.FetchOnce(t.Context()); err != nil {
		t.Fatalf("post-retire relay-good FetchOnce: %v", err)
	}
	if _, err := goodVerifier.AdmitWithProof(oldToken, env.clock(), func(relaytoken.Claims) error { return nil }); !errors.Is(err, relaytoken.ErrRefused) {
		t.Fatalf("AB-08: relay-good accepted token issued before for relay-bad: err=%v, want ErrRefused", err)
	}

	// A new token issued for the healthy relay under the replacement key is accepted.
	newToken := env.issueRelayToken(netID, nodeA.nodeID, nodeB.nodeID, goodRelayID)
	if len(newToken) == 0 {
		t.Fatal("controller did not issue token for healthy relay under replacement key")
	}
	if _, err := goodVerifier.AdmitWithProof(newToken, env.clock(), func(relaytoken.Claims) error { return nil }); err != nil {
		t.Fatalf("relay-good refused valid replacement token: %v", err)
	}
}
