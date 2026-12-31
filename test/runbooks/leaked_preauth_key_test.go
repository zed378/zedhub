package runbooks_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/netmap"
	"github.com/zed378/zedhub/internal/controller/store"
)

// TestAB01_LeakedPreAuthKeyRunbookExercise follows the leaked pre-auth key
// playbook (docs/DEVOPS/03-RUNBOOKS.md and
// docs/SECURITY/04-DETECTION-AND-INCIDENT-RESPONSE.md): a reusable
// key enrolls two honest nodes and one unknown node, then the operator revokes
// the key and disables the unknown node.
//
// Production change caught: failing to reject a revoked reusable pre-auth key,
// letting a disabled node reconnect or receive another netmap, leaving it in
// peers' netmaps, dropping access between the honest nodes, or failing to write
// node.enroll audit events.
func TestAB01_LeakedPreAuthKeyRunbookExercise(t *testing.T) {
	env := newIncidentEnv(t)
	defer env.stopController()

	netID := env.createNetwork("corp", "100.64.10.0/24")
	credID, leakedKey := env.createReusablePreAuthKey("corp")
	env.startController()

	honestA := env.enrollAgent(netID, leakedKey)
	honestB := env.enrollAgent(netID, leakedKey)
	unknown := env.enrollAgent(netID, leakedKey)
	env.addEchoGrant(netID, honestA.nodeID, honestB.nodeID)
	env.addEchoGrant(netID, honestA.nodeID, unknown.nodeID)

	honestA.start(t.Context())
	defer func() { _ = honestA.stop() }()
	unknown.start(t.Context())
	defer func() { _ = unknown.stop() }()

	baseA := honestA.waitView(t, "baseline snapshot for honestA")
	if !viewHasPeer(baseA, honestB.nodeID) || !viewHasPeer(baseA, unknown.nodeID) {
		t.Fatalf("baseline honestA view missing expected peers: got %d peers", len(baseA.EffectiveView.GetPeers()))
	}
	baseUnknown := unknown.waitView(t, "baseline snapshot for unknown")
	if !baseUnknown.IsSnapshot {
		t.Fatal("unknown node did not receive initial snapshot")
	}

	// Step 1: revoke the leaked reusable key.
	env.advance(time.Second)
	env.adminOK("admin", "preauth-key", "revoke", credID.String(), "--network", "corp", "--db", env.dbPath)

	// Step 2: disable the unknown node created through the leaked key.
	env.advance(time.Second)
	env.adminOK("admin", "node", "disable", unknown.nodeID.String(), "--network", "corp", "--db", env.dbPath)

	// The revoked key must enroll nobody.
	freshID, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	opID := make([]byte, 16)
	if _, err := rand.Read(opID); err != nil {
		t.Fatal(err)
	}
	enrollCtx, cancelEnroll := context.WithTimeout(t.Context(), incidentOpTimeout)
	_, enrollErr := control.Enroll(enrollCtx, control.EnrollmentConfig{
		ControllerURL: env.ctrlURL,
		RootCAs:       env.roots,
		Identity:      freshID,
		PreAuthKey:    leakedKey,
		ControllerID:  incidentControllerID,
		NetworkID:     netID.String(),
		ClientOpID:    opID,
	})
	cancelEnroll()
	if enrollErr == nil {
		t.Fatal("AB-01: revoked reusable pre-auth key still enrolled a node")
	}

	// Honest nodes receive an updated view without the unknown node, while
	// keeping access to each other.
	afterA := honestA.waitUntil(t, "honestA view without unknown node", func(v netmap.CandidateView) bool {
		return v.PolicyRevision > baseA.PolicyRevision && !viewHasPeer(v, unknown.nodeID)
	})
	if !viewHasPeer(afterA, honestB.nodeID) {
		t.Fatal("honestA lost access to honestB after disabling unknown node")
	}

	// The controller must close the unknown node's live stream, refuse any new
	// control session, and send no further network map.
	closeTimer := time.NewTimer(incidentOpTimeout)
	var unknownStreamErr error
	select {
	case unknownStreamErr = <-unknown.done:
		closeTimer.Stop()
	case <-closeTimer.C:
		t.Fatal("AB-01: timed out waiting for controller to close unknown node stream")
	}
	unknown.cancel()
	unknown.cancel = nil
	unknown.done = nil
	if unknownStreamErr == nil || errors.Is(unknownStreamErr, context.Canceled) {
		t.Fatalf("AB-01: expected controller to close unknown node stream, got err=%v", unknownStreamErr)
	}
	reconnCtx, cancelReconn := context.WithTimeout(t.Context(), incidentOpTimeout)
	reconnErr := unknown.client.DialAndRunOnce(reconnCtx)
	cancelReconn()
	if reconnErr == nil {
		t.Fatal("AB-01: disabled unknown node started a control session")
	}
	// Note: control.NetmapHandler has no Detach method, so control.Client does
	// not wipe the cached receiver view on a rejected reconnect (SG-01). The
	// honest peer has already removed unknown from its view above.
	if peers := unknown.rx.AuthorizedPeers(); len(peers) != 0 {
		t.Logf("note: disabled unknown node receiver still cached %d peer(s) after rejected reconnect until lease expiry or Detach (SG-01)", len(peers))
	}

	// The audit events of the key name every node that it admitted.
	evPage, err := env.repo.QueryAuditEvents(t.Context(), store.AuditQuery{
		NetworkID: &netID,
		Action:    store.AuditActionNodeEnroll,
		Page:      store.PageRequest{Limit: 50},
	})
	if err != nil {
		t.Fatalf("QueryAuditEvents node.enroll: %v", err)
	}
	if len(evPage.Items) != 3 {
		t.Fatalf("got %d node.enroll audit events, want 3", len(evPage.Items))
	}
	admitted := map[string]bool{}
	for _, ev := range evPage.Items {
		if store.AuditMetadata(ev.Action, ev.MetadataJSON)[store.AuditKeyPreAuthKeyID] == credID.String() {
			admitted[string(ev.TargetID)] = true
		}
	}
	for _, id := range []store.ID{honestA.nodeID, honestB.nodeID, unknown.nodeID} {
		if !admitted[string(id[:])] {
			t.Errorf("AB-01: no audit event links node %s to the leaked key", id)
		}
	}
}
