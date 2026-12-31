package runbooks_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/netmap"
)

// TestAB13_CompromisedNodeRunbookExercise follows the compromised node playbook
// (docs/DEVOPS/03-RUNBOOKS.md and
// docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md): disable and
// then remove a compromised node while an honest peer stays connected.
//
// Production change caught: allowing a disabled or removed node to open a
// control session, issuing a relay token for it, leaving it in peers' netmaps,
// or dropping an honest node's connection when another node is removed.
func TestAB13_CompromisedNodeRunbookExercise(t *testing.T) {
	env := newIncidentEnv(t)
	defer env.stopController()

	netID := env.createNetwork("corp", "100.64.20.0/24")
	env.generateRelaySigningKey()
	relayID, _ := env.addRelay("relay-a", "relay-a.test")
	_, pak := env.createReusablePreAuthKey("corp")
	env.startController()

	honest := env.enrollAgent(netID, pak)
	peer := env.enrollAgent(netID, pak)
	bad := env.enrollAgent(netID, pak)
	env.addEchoGrant(netID, honest.nodeID, peer.nodeID)
	env.addEchoGrant(netID, honest.nodeID, bad.nodeID)
	env.addEchoGrant(netID, bad.nodeID, honest.nodeID)

	honest.start(t.Context())
	defer func() { _ = honest.stop() }()

	baseHonest := honest.waitView(t, "baseline snapshot for honest node")
	if !viewHasPeer(baseHonest, peer.nodeID) || !viewHasPeer(baseHonest, bad.nodeID) {
		t.Fatal("baseline honest view missing expected peers")
	}
	if tok := env.issueRelayToken(netID, bad.nodeID, honest.nodeID, relayID); len(tok) == 0 {
		t.Fatal("expected relay token for active bad node before disable")
	}

	// Step 1: disable the compromised node.
	env.advance(time.Second)
	env.adminOK("admin", "node", "disable", bad.nodeID.String(), "--network", "corp", "--db", env.dbPath)

	afterDisable := honest.waitUntil(t, "honest view without disabled node", func(v netmap.CandidateView) bool {
		return v.PolicyRevision > baseHonest.PolicyRevision && !viewHasPeer(v, bad.nodeID)
	})
	if !viewHasPeer(afterDisable, peer.nodeID) {
		t.Fatal("honest node lost peer after disabling bad node")
	}
	if tok := env.issueRelayToken(netID, bad.nodeID, honest.nodeID, relayID); len(tok) != 0 {
		t.Fatal("AB-13: disabled node received a relay token")
	}
	if tok := env.issueRelayToken(netID, honest.nodeID, bad.nodeID, relayID); len(tok) != 0 {
		t.Fatal("AB-13: honest node received a relay token targeting disabled node")
	}
	badCtx, cancelBad := context.WithTimeout(t.Context(), incidentOpTimeout)
	err := bad.client.DialAndRunOnce(badCtx)
	cancelBad()
	if err == nil {
		t.Fatal("AB-13: disabled node opened a control session")
	}

	// Step 2: remove the compromised node permanently.
	env.advance(time.Second)
	env.adminOK("admin", "node", "remove", bad.nodeID.String(), "--network", "corp", "--db", env.dbPath)

	if tok := env.issueRelayToken(netID, bad.nodeID, honest.nodeID, relayID); len(tok) != 0 {
		t.Fatal("AB-13: removed node received a relay token")
	}
	badCtx, cancelBad = context.WithTimeout(t.Context(), incidentOpTimeout)
	err = bad.client.DialAndRunOnce(badCtx)
	cancelBad()
	if err == nil {
		t.Fatal("AB-13: removed node opened a control session")
	}

	// The honest node stays connected without restarting its stream.
	if peers := honest.rx.AuthorizedPeers(); len(peers) != 1 || peers[0].NodeID != peer.nodeID.String() {
		t.Fatalf("honest node peers after remove = %+v, want only %s", peers, peer.nodeID)
	}
	if err := honest.stop(); err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("honest stream stopped with: %v", err)
	}
}
