package abuse

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controller/challenge"
	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type enrollGapHarness struct {
	dbPath  string
	repo    *sqlite.Store
	pep     pepper.Secret
	pepRaw  [32]byte
	netA    *store.Network
	clock   *testFakeClock
	handler *challenge.Handler
	adm     *transport.AdmissionController
	pki     abPKI
	addr    string
}

func newEnrollGapHarness(t *testing.T, ipv4Prefix string, keyLifetimeS int64) *enrollGapHarness {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	pepRaw := random32(t)
	pep := pepper.FromBytes(pepRaw)
	clock := newTestFakeClock()
	nowUnix := clock.Now().Unix()

	netAID := newID(t)
	ula, err := ipam.GenerateULA48(nil)
	if err != nil {
		t.Fatalf("GenerateULA48: %v", err)
	}
	netA, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netAID,
		Name:             "ab-gap-net",
		IPv4Prefix:       ipv4Prefix,
		IPv6ULAPrefix:    ula,
		RequireApproval:  false,
		NodeKeyLifetimeS: keyLifetimeS,
		NowUnix:          nowUnix,
		Audit:            auditFor(store.AuditActionNetworkCreate, "network", &netAID, nowUnix),
	})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	h, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "controller.test",
		Repo:         repo,
		Pepper:       pep,
		MonoNow:      clock.Now,
		WallNow:      clock.Now,
		AllocateIPs:  ipam.AllocateLowestFree,
	})
	if err != nil {
		t.Fatalf("challenge.NewHandler: %v", err)
	}

	adm := transport.NewAdmissionController(clock.Now)
	pki := newSyntheticPKI(t, "controller.test")
	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:     []tls.Certificate{pki.serverCert},
		Admission:        adm,
		ChallengeHandler: h,
		NetmapStreamer:   &mockNetmapStreamer{},
	})

	return &enrollGapHarness{
		dbPath:  dbPath,
		repo:    repo,
		pep:     pep,
		pepRaw:  pepRaw,
		netA:    netA,
		clock:   clock,
		handler: h,
		adm:     adm,
		pki:     pki,
		addr:    ln.Addr().String(),
	}
}

func (g *enrollGapHarness) issueKey(t *testing.T, netID store.ID, reusable bool, ttl time.Duration) (store.ID, preauthkey.Key) {
	t.Helper()
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	salt, tag, ver, err := store.NewPreAuthVerifierMaterial(g.pepRaw, []byte(k.WireValue()))
	if err != nil {
		t.Fatal(err)
	}
	credID := newID(t)
	nowUnix := g.clock.Now().Unix()
	if _, err := g.repo.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        reusable,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + int64(ttl/time.Second),
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauthkey.create", "preauth_credential", &credID, nowUnix),
	}); err != nil {
		t.Fatal(err)
	}
	return credID, k
}

func (g *enrollGapHarness) enrollRPC(t *testing.T, id *keys.Identity, netID store.ID, k preauthkey.Key, opID []byte) (*controlv1.SelfNode, error) {
	t.Helper()
	return runOneEnrollRPC(t, &p105Harness{
		repo:   g.repo,
		pep:    g.pep,
		pepRaw: g.pepRaw,
		netA:   g.netA,
		clock:  g.clock,
		pki:    g.pki,
		addr:   g.addr,
	}, id, netID, k, opID)
}

func (g *enrollGapHarness) authenticateRPC(t *testing.T, id *keys.Identity, netID, nodeID store.ID) error {
	t.Helper()
	client := dialControlRawConn(t, g.addr, g.pki)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.Connect(ctx)
	if err != nil {
		return err
	}
	ch, ver := rawHelloAndChallenge(t, st, id, netID, nodeID)
	auth, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    netID.String(),
		NodeID:       nodeID.String(),
	})
	if err != nil {
		return err
	}
	msg, err := auth.SignChallenge(ctx, ver, ch)
	if err != nil {
		return err
	}
	if err := st.Send(msg); err != nil {
		return err
	}
	resp, err := st.Recv()
	if err != nil {
		return err
	}
	return auth.OnAuthenticated(ctx, resp)
}

// TestAB01_AuditFailureRollsBackMutation verifies P1-05 spec §20 #10:
// an audit-insert failure rolls back pre-auth key creation, key revocation,
// live RPC enrollment, and node disable/enable/remove/rename atomically.
func TestAB01_AuditFailureRollsBackMutation(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.85.0/24", 3600)

	rawDB, err := sql.Open("sqlite", g.dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	armAuditTrigger := func() {
		t.Helper()
		if _, err := rawDB.ExecContext(ctx, `
			CREATE TRIGGER ab01_fail_enroll_audit BEFORE INSERT ON audit_events
			BEGIN
				SELECT RAISE(ABORT, 'injected audit failure');
			END;
		`); err != nil {
			t.Fatalf("create audit trigger: %v", err)
		}
	}
	disarmAuditTrigger := func() {
		t.Helper()
		if _, err := rawDB.ExecContext(ctx, `DROP TRIGGER ab01_fail_enroll_audit`); err != nil {
			t.Fatalf("drop audit trigger: %v", err)
		}
	}

	snapshotCounts := func() (creds, nodes, audits, outbox int, rev uint64) {
		t.Helper()
		cPage, err := g.repo.ListPreAuthCredentials(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
		if err != nil {
			t.Fatalf("ListPreAuthCredentials: %v", err)
		}
		nPage, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
		if err != nil {
			t.Fatalf("ListNodes: %v", err)
		}
		aPage, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
		if err != nil {
			t.Fatalf("ListAuditEvents: %v", err)
		}
		ob, err := g.repo.ListOutboxAfter(ctx, g.netA.NetworkID, 0, 200)
		if err != nil {
			t.Fatalf("ListOutboxAfter: %v", err)
		}
		netRec, err := g.repo.GetNetwork(ctx, g.netA.NetworkID)
		if err != nil {
			t.Fatalf("GetNetwork: %v", err)
		}
		return len(cPage.Items), len(nPage.Items), len(aPage.Items), len(ob), netRec.PolicyRevision
	}

	// (1) Pre-auth key creation rollback.
	armAuditTrigger()
	kCreate, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	salt, tag, ver, err := store.NewPreAuthVerifierMaterial(g.pepRaw, []byte(kCreate.WireValue()))
	if err != nil {
		t.Fatal(err)
	}
	cidFail := newID(t)
	nowUnix := g.clock.Now().Unix()
	if _, err := g.repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cidFail,
		NetworkID:       g.netA.NetworkID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        false,
		CreatedAt:       nowUnix,
		ExpiresAt:       nowUnix + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauthkey.create", "preauth_credential", &cidFail, nowUnix),
	}); err == nil {
		t.Fatal("CreatePreAuthCredential succeeded despite audit failure")
	}
	disarmAuditTrigger()
	c, n, a, o, rev := snapshotCounts()
	if c != 0 || n != 0 || a != 1 || o != 0 || rev != 0 {
		t.Fatalf("create key rollback leaked state: creds=%d nodes=%d audits=%d outbox=%d rev=%d", c, n, a, o, rev)
	}

	// Issue a valid single-use key cleanly.
	oneShotID, oneShot := g.issueKey(t, g.netA.NetworkID, false, time.Hour)

	// (2) Enrollment via live Connect RPC rolls back completely on audit failure;
	// single-use key must remain unconsumed and usable once audit recovers.
	id1, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	armAuditTrigger()
	if _, err := g.enrollRPC(t, id1, g.netA.NetworkID, oneShot, []byte("op-audit-rollback")); err == nil {
		t.Fatal("Enroll RPC succeeded despite audit failure")
	}
	disarmAuditTrigger()

	credAfterFail, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, oneShotID)
	if err != nil {
		t.Fatalf("GetPreAuthCredential: %v", err)
	}
	if credAfterFail.ConsumedAt != nil || credAfterFail.UseCount != 0 {
		t.Fatalf("single-use key mutated on rolled-back enroll: %+v", credAfterFail)
	}
	c, n, a, o, rev = snapshotCounts()
	if c != 1 || n != 0 || a != 2 || o != 0 || rev != 0 {
		t.Fatalf("enroll rollback leaked state: creds=%d nodes=%d audits=%d outbox=%d rev=%d", c, n, a, o, rev)
	}

	// Same single-use key now enrolls cleanly after trigger is removed.
	self1, err := g.enrollRPC(t, id1, g.netA.NetworkID, oneShot, []byte("op-audit-recover"))
	if err != nil {
		t.Fatalf("single-use key failed after rolled-back attempt: %v", err)
	}
	nodeID1, err := store.ParseID(self1.GetNodeId())
	if err != nil {
		t.Fatal(err)
	}

	// (3) Pre-auth key revocation rollback.
	revKeyID, revKey := g.issueKey(t, g.netA.NetworkID, true, time.Hour)
	armAuditTrigger()
	if _, err := g.repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    g.netA.NetworkID,
		CredentialID: revKeyID,
		RevokedAt:    g.clock.Now().Unix(),
		Audit:        auditFor("preauthkey.revoke", "preauth_credential", &revKeyID, g.clock.Now().Unix()),
	}); err == nil {
		t.Fatal("RevokePreAuthCredential succeeded despite audit failure")
	}
	disarmAuditTrigger()

	credUnrevoked, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, revKeyID)
	if err != nil {
		t.Fatal(err)
	}
	if credUnrevoked.RevokedAt != nil {
		t.Fatalf("key marked revoked despite audit rollback: %+v", credUnrevoked)
	}
	// Because revocation rolled back, revKey still enrolls a node cleanly.
	id2, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id2, g.netA.NetworkID, revKey, []byte("op-after-revoke-rb")); err != nil {
		t.Fatalf("key failed after rolled-back revocation: %v", err)
	}

	// (4) Node disable, enable, remove, and rename rollbacks.
	_, nodesBefore, auditsBefore, outboxBefore, revBefore := snapshotCounts()

	armAuditTrigger()
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID1,
		ToState:   store.NodeStateDisabled,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.disable", "node", &nodeID1, g.clock.Now().Unix()),
	}); err == nil {
		t.Fatal("disable succeeded despite audit failure")
	}
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID1,
		ToState:   store.NodeStateRemoved,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.remove", "node", &nodeID1, g.clock.Now().Unix()),
	}); err == nil {
		t.Fatal("remove succeeded despite audit failure")
	}
	if _, err := g.repo.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID1,
		Name:      "should-not-rename",
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.rename", "node", &nodeID1, g.clock.Now().Unix()),
	}); err == nil {
		t.Fatal("rename succeeded despite audit failure")
	}
	disarmAuditTrigger()

	gotNode1, err := g.repo.GetNode(ctx, g.netA.NetworkID, nodeID1)
	if err != nil {
		t.Fatal(err)
	}
	if gotNode1.Node.State != store.NodeStateActive || gotNode1.Node.RemovedAt != nil || gotNode1.Node.Name == "should-not-rename" {
		t.Fatalf("node mutated despite audit rollback: %+v", gotNode1.Node)
	}
	_, nodesAfter, auditsAfter, outboxAfter, revAfter := snapshotCounts()
	if nodesAfter != nodesBefore || auditsAfter != auditsBefore || outboxAfter != outboxBefore || revAfter != revBefore {
		t.Fatalf("state changed on node mutation rollbacks: before=(%d,%d,%d,%d) after=(%d,%d,%d,%d)",
			nodesBefore, auditsBefore, outboxBefore, revBefore, nodesAfter, auditsAfter, outboxAfter, revAfter)
	}

	// Disable node1 cleanly, then verify node.enable rollback leaves it disabled.
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID1,
		ToState:   store.NodeStateDisabled,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.disable", "node", &nodeID1, g.clock.Now().Unix()),
	}); err != nil {
		t.Fatalf("clean disable failed: %v", err)
	}
	armAuditTrigger()
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID1,
		ToState:   store.NodeStateActive,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.enable", "node", &nodeID1, g.clock.Now().Unix()),
	}); err == nil {
		t.Fatal("enable succeeded despite audit failure")
	}
	disarmAuditTrigger()
	gotNode1, err = g.repo.GetNode(ctx, g.netA.NetworkID, nodeID1)
	if err != nil {
		t.Fatal(err)
	}
	if gotNode1.Node.State != store.NodeStateDisabled {
		t.Fatalf("node state = %s after enable audit rollback, want disabled", gotNode1.Node.State)
	}
}

// TestAB01_PreAuthKey_IPAMExhaustionRollsBackAtomically verifies P1-05 spec §20 #9
// via the live Connect gRPC VerifyAndEnroll path.
func TestAB01_PreAuthKey_IPAMExhaustionRollsBackAtomically(t *testing.T) {
	ctx := context.Background()
	// /26 has 62 usable IPv4 addresses (.1 .. .62; .0 and .63 reserved per ADR-077).
	g := newEnrollGapHarness(t, "100.64.90.0/26", 3600)

	_, reusable := g.issueKey(t, g.netA.NetworkID, true, time.Hour)
	for i := 0; i < 61; i++ {
		if _, err := g.repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      g.netA.NetworkID,
			ClientOpID:     []byte(fmt.Sprintf("fill-%d", i)),
			MachinePubKey:  random32(t),
			NodePubKey:     random32(t),
			NodeName:       fmt.Sprintf("fill-node-%d", i),
			PresentedToken: []byte(reusable.WireValue()),
			Pepper:         g.pepRaw,
			AllocateIPs:    ipam.AllocateLowestFree,
			NowUnix:        g.clock.Now().Unix(),
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          auditFor("node.enroll", "node", nil, g.clock.Now().Unix()),
		}); err != nil {
			t.Fatalf("fill EnrollNode[%d]: %v", i, err)
		}
	}
	// 62nd node via live RPC claims the final .62 host address.
	id62, _ := keys.Generate()
	self62, err := g.enrollRPC(t, id62, g.netA.NetworkID, reusable, []byte("fill-62"))
	if err != nil {
		t.Fatalf("62nd live enrollRPC failed: %v", err)
	}
	if self62.GetAddresses()[0] != "100.64.90.62/32" {
		t.Fatalf("62nd node IPv4 = %s, want 100.64.90.62/32", self62.GetAddresses()[0])
	}

	// Issue a single-use key and record committed baseline before attempting the 63rd join.
	suID, suKey := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	netBefore, err := g.repo.GetNetwork(ctx, g.netA.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	auditsBefore, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	outboxBefore, err := g.repo.LatestOutboxCommitPos(ctx)
	if err != nil {
		t.Fatal(err)
	}

	id63, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id63, g.netA.NetworkID, suKey, []byte("overflow-63")); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("63rd enroll err = %v, want FailedPrecondition", err)
	}

	nodesAfter, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodesAfter.Items) != 62 {
		t.Fatalf("node count = %d after pool exhaustion, want 62", len(nodesAfter.Items))
	}
	credAfter, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, suID)
	if err != nil {
		t.Fatal(err)
	}
	if credAfter.ConsumedAt != nil || credAfter.UseCount != 0 {
		t.Fatalf("single-use key consumed on IPAM exhaustion: %+v", credAfter)
	}
	netAfter, err := g.repo.GetNetwork(ctx, g.netA.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	auditsAfter, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	outboxAfter, err := g.repo.LatestOutboxCommitPos(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if netAfter.PolicyRevision != netBefore.PolicyRevision || len(auditsAfter.Items) != len(auditsBefore.Items) || outboxAfter != outboxBefore {
		t.Fatalf("exhaustion mutated revision/audit/outbox: before=(%d,%d,%d) after=(%d,%d,%d)",
			netBefore.PolicyRevision, len(auditsBefore.Items), outboxBefore,
			netAfter.PolicyRevision, len(auditsAfter.Items), outboxAfter)
	}
}

// TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation verifies P1-05 spec §20 #5:
// a reusable key admits multiple distinct nodes before expiry/revocation, then fails closed
// while already-enrolled nodes remain active.
func TestAB01_PreAuthKey_ReusableRespectsExpiryAndRevocation(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.91.0/24", 3600)

	// Part 1: Expiry boundary on reusable key.
	expID, expKey := g.issueKey(t, g.netA.NetworkID, true, 10*time.Second)
	id1, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id1, g.netA.NetworkID, expKey, []byte("re-exp-1")); err != nil {
		t.Fatalf("reusable enroll 1 before expiry: %v", err)
	}
	g.clock.Advance(9 * time.Second) // 1s before expiry
	id2, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id2, g.netA.NetworkID, expKey, []byte("re-exp-2")); err != nil {
		t.Fatalf("reusable enroll 2 at expires_at-1: %v", err)
	}
	g.clock.Advance(1 * time.Second) // exact expires_at boundary
	id3, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id3, g.netA.NetworkID, expKey, []byte("re-exp-3")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("reusable enroll at exact expiry err = %v, want Unauthenticated", err)
	}
	credExp, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, expID)
	if err != nil {
		t.Fatal(err)
	}
	if credExp.UseCount != 2 {
		t.Fatalf("expired reusable UseCount = %d, want 2", credExp.UseCount)
	}

	// Part 2: Revocation on reusable key blocks future joins, keeps prior nodes active.
	revID, revKey := g.issueKey(t, g.netA.NetworkID, true, time.Hour)
	id4, _ := keys.Generate()
	self4, err := g.enrollRPC(t, id4, g.netA.NetworkID, revKey, []byte("re-rev-1"))
	if err != nil {
		t.Fatalf("reusable enroll before revoke 1: %v", err)
	}
	id5, _ := keys.Generate()
	self5, err := g.enrollRPC(t, id5, g.netA.NetworkID, revKey, []byte("re-rev-2"))
	if err != nil {
		t.Fatalf("reusable enroll before revoke 2: %v", err)
	}

	if _, err := g.repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    g.netA.NetworkID,
		CredentialID: revID,
		RevokedAt:    g.clock.Now().Unix(),
		Audit:        auditFor("preauthkey.revoke", "preauth_credential", &revID, g.clock.Now().Unix()),
	}); err != nil {
		t.Fatalf("RevokePreAuthCredential: %v", err)
	}

	id6, _ := keys.Generate()
	if _, err := g.enrollRPC(t, id6, g.netA.NetworkID, revKey, []byte("re-rev-3")); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked reusable enroll err = %v, want Unauthenticated", err)
	}
	credRev, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, revID)
	if err != nil {
		t.Fatal(err)
	}
	if credRev.UseCount != 2 {
		t.Fatalf("revoked reusable UseCount = %d, want 2", credRev.UseCount)
	}

	// Nodes enrolled prior to revocation remain active and authenticate cleanly.
	n4, _ := store.ParseID(self4.GetNodeId())
	n5, _ := store.ParseID(self5.GetNodeId())
	if err := g.authenticateRPC(t, id4, g.netA.NetworkID, n4); err != nil {
		t.Fatalf("previously enrolled node4 failed auth after key revocation: %v", err)
	}
	if err := g.authenticateRPC(t, id5, g.netA.NetworkID, n5); err != nil {
		t.Fatalf("previously enrolled node5 failed auth after key revocation: %v", err)
	}
}

// TestAB01_PreAuthKey_SingleUseConcurrentRace verifies P1-05 spec §20 #4 over live
// Connect gRPC ENROLL RPCs against real SQLite WAL.
func TestAB01_PreAuthKey_SingleUseConcurrentRace(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.92.0/24", 3600)
	credID, oneShot := g.issueKey(t, g.netA.NetworkID, false, time.Hour)

	const racers = 12
	var wins atomic.Int32
	errs := make([]error, racers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id, err := keys.Generate()
			if err != nil {
				errs[idx] = err
				return
			}
			<-start
			_, errs[idx] = g.enrollRPC(t, id, g.netA.NetworkID, oneShot, []byte(fmt.Sprintf("single-race-%d", idx)))
			if errs[idx] == nil {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("concurrent live single-use wins = %d, want 1", wins.Load())
	}
	for i, e := range errs {
		if e != nil && status.Code(e) != codes.Unauthenticated {
			t.Fatalf("loser[%d] err = %v, want Unauthenticated", i, e)
		}
	}
	nodes, err := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes.Items) != 1 {
		t.Fatalf("nodes count = %d, want 1", len(nodes.Items))
	}
	cred, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, credID)
	if err != nil {
		t.Fatal(err)
	}
	if cred.ConsumedAt == nil || cred.UseCount != 1 {
		t.Fatalf("unexpected single-use credential state: %+v", cred)
	}
}

// TestAB01_P105_EnrollRetryBoundaryAfterKeyExpiryDisabledRemovedAndRevoked covers
// U108 F2 and P1-05 spec §20 #7 for exact ADR-032 client_op_id retries.
func TestAB01_P105_EnrollRetryBoundaryAfterKeyExpiryDisabledRemovedAndRevoked(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.93.0/24", 3600)

	// 1. Active node retry succeeds at expires_at-1 and fails at exact expires_at.
	_, k1 := g.issueKey(t, g.netA.NetworkID, false, 24*time.Hour)
	id1, _ := keys.Generate()
	op1 := []byte("retry-expiry-op-1")
	self1, err := g.enrollRPC(t, id1, g.netA.NetworkID, k1, op1)
	if err != nil {
		t.Fatalf("initial enroll 1: %v", err)
	}
	g.clock.Advance(3599 * time.Second)
	self1Retry, err := g.enrollRPC(t, id1, g.netA.NetworkID, k1, op1)
	if err != nil || self1Retry.GetNodeId() != self1.GetNodeId() {
		t.Fatalf("retry before node-key expiry failed: self=%+v err=%v", self1Retry, err)
	}
	g.clock.Advance(1 * time.Second) // exact node key expiry (3600s)
	if _, err := g.enrollRPC(t, id1, g.netA.NetworkID, k1, op1); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("retry at exact node-key expiry err = %v, want FailedPrecondition", err)
	}

	// 2. Exact client_op_id retry after disable/remove fails closed.
	_, k2 := g.issueKey(t, g.netA.NetworkID, false, 24*time.Hour)
	id2, _ := keys.Generate()
	op2 := []byte("retry-lifecycle-op-2")
	self2, err := g.enrollRPC(t, id2, g.netA.NetworkID, k2, op2)
	if err != nil {
		t.Fatalf("initial enroll 2: %v", err)
	}
	nodeID2, _ := store.ParseID(self2.GetNodeId())
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID2,
		ToState:   store.NodeStateDisabled,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.disable", "node", &nodeID2, g.clock.Now().Unix()),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.enrollRPC(t, id2, g.netA.NetworkID, k2, op2); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("exact retry on disabled node err = %v, want FailedPrecondition", err)
	}
	if _, err := g.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: g.netA.NetworkID,
		NodeID:    nodeID2,
		ToState:   store.NodeStateRemoved,
		NowUnix:   g.clock.Now().Unix(),
		Audit:     auditFor("node.remove", "node", &nodeID2, g.clock.Now().Unix()),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.enrollRPC(t, id2, g.netA.NetworkID, k2, op2); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("exact retry on removed node err = %v, want FailedPrecondition", err)
	}

	// 3. Exact client_op_id retry after credential revocation fails closed.
	k3ID, k3 := g.issueKey(t, g.netA.NetworkID, true, 24*time.Hour)
	id3, _ := keys.Generate()
	op3 := []byte("retry-revoked-op-3")
	if _, err := g.enrollRPC(t, id3, g.netA.NetworkID, k3, op3); err != nil {
		t.Fatalf("initial enroll 3: %v", err)
	}
	if _, err := g.repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    g.netA.NetworkID,
		CredentialID: k3ID,
		RevokedAt:    g.clock.Now().Unix(),
		Audit:        auditFor("preauthkey.revoke", "preauth_credential", &k3ID, g.clock.Now().Unix()),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.enrollRPC(t, id3, g.netA.NetworkID, k3, op3); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("exact retry with revoked credential err = %v, want Unauthenticated", err)
	}
}

// TestAB02_Challenge_WireGuardNodeKeyRejected verifies P1-07 spec §20 #6 (ADR-005):
// possession of a Curve25519 WireGuard node key cannot satisfy Ed25519 machine-key
// authentication or enrollment.
func TestAB02_Challenge_WireGuardNodeKeyRejected(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.94.0/24", 3600)
	suID, suKey := g.issueKey(t, g.netA.NetworkID, false, time.Hour)
	_, reKey := g.issueKey(t, g.netA.NetworkID, true, time.Hour)

	enrolledID, _ := keys.Generate()
	self, err := g.enrollRPC(t, enrolledID, g.netA.NetworkID, reKey, []byte("wg-rej-seed"))
	if err != nil {
		t.Fatalf("seed enroll failed: %v", err)
	}
	nodeID, _ := store.ParseID(self.GetNodeId())
	enrolledPub := enrolledID.PublicKeys()

	wgPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var wgPub [32]byte
	copy(wgPub[:], wgPriv.PublicKey().Bytes())
	wgDerivedEdPriv := ed25519.NewKeyFromSeed(wgPriv.Bytes())

	client := dialControlRawConn(t, g.addr, g.pki)
	rpcCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// (a) AUTHENTICATE: request challenge for enrolled machine key, sign with WG-derived key.
	st1, err := client.Connect(rpcCtx)
	if err != nil {
		t.Fatal(err)
	}
	ch1, ver1 := rawHelloAndChallenge(t, st1, enrolledID, g.netA.NetworkID, nodeID)
	var n1 [32]byte
	var a1 [16]byte
	var e1 [16]byte
	copy(n1[:], ch1.GetNonce())
	copy(a1[:], ch1.GetAttemptId())
	copy(e1[:], ch1.GetControllerBootEpoch())
	tr1, err := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce: n1, AttemptID: a1, MachinePubKey: enrolledPub.Machine, BootEpoch: e1,
		ControllerID: ch1.GetControllerId(), NetworkID: g.netA.NetworkID.String(), NodeID: nodeID.String(),
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: ver1.Major, SelectedMinor: ver1.Minor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch1.GetAttemptId(),
				MachinePublicKey: enrolledPub.Machine[:],
				Signature:        ed25519.Sign(wgDerivedEdPriv, tr1),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        g.netA.NetworkID.String(),
				NodeId:           nodeID.String(),
				SelectedMajor:    ver1.Major,
				SelectedMinor:    ver1.Minor,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st1.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("WG-key signed AUTHENTICATE err = %v, want Unauthenticated", err)
	}

	// (b) AUTHENTICATE: present enrolled node's Curve25519 WireGuard pubkey as MachinePublicKey.
	st2, err := client.Connect(rpcCtx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MinimumMinor: 0, MaximumMajor: 1, MaximumMinor: 0},
		},
	})
	h2, _ := st2.Recv()
	ver2 := controlproto.ProtocolVersion{Major: h2.GetHello().GetSelectedMajor(), Minor: h2.GetHello().GetSelectedMinor()}
	_ = st2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: enrolledPub.Node[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        g.netA.NetworkID.String(),
				NodeId:           nodeID.String(),
			},
		},
	})
	c2Msg, err := st2.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ch2 := c2Msg.GetChallenge()
	var n2 [32]byte
	var a2 [16]byte
	var e2 [16]byte
	copy(n2[:], ch2.GetNonce())
	copy(a2[:], ch2.GetAttemptId())
	copy(e2[:], ch2.GetControllerBootEpoch())
	tr2, _ := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce: n2, AttemptID: a2, MachinePubKey: enrolledPub.Node, BootEpoch: e2,
		ControllerID: ch2.GetControllerId(), NetworkID: g.netA.NetworkID.String(), NodeID: nodeID.String(),
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
		SelectedMajor: ver2.Major, SelectedMinor: ver2.Minor,
	})
	_ = st2.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Proof{
			Proof: &controlv1.ProveMachineChallengeRequest{
				AttemptId:        ch2.GetAttemptId(),
				MachinePublicKey: enrolledPub.Node[:],
				Signature:        enrolledID.SignChallenge(tr2),
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
				NetworkId:        g.netA.NetworkID.String(),
				NodeId:           nodeID.String(),
				SelectedMajor:    ver2.Major,
				SelectedMinor:    ver2.Minor,
			},
		},
	})
	if _, err := st2.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("WG pubkey as machine_pubkey AUTHENTICATE err = %v, want Unauthenticated", err)
	}

	// (c) ENROLL: present X25519 wgPub as MachinePublicKey and sign with WG-derived seed;
	// must fail closed without consuming single-use pre-auth key or enrolling a node.
	st3, err := client.Connect(rpcCtx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MinimumMinor: 0, MaximumMajor: 1, MaximumMinor: 0},
		},
	})
	h3, _ := st3.Recv()
	ver3 := controlproto.ProtocolVersion{Major: h3.GetHello().GetSelectedMajor(), Minor: h3.GetHello().GetSelectedMinor()}
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{
			ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: wgPub[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        g.netA.NetworkID.String(),
			},
		},
	})
	c3Msg, err := st3.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ch3 := c3Msg.GetChallenge()
	var n3 [32]byte
	var a3 [16]byte
	var e3 [16]byte
	copy(n3[:], ch3.GetNonce())
	copy(a3[:], ch3.GetAttemptId())
	copy(e3[:], ch3.GetControllerBootEpoch())
	tr3, _ := controlproto.BuildChallengeTranscript(controlproto.ChallengeTranscriptParams{
		Nonce: n3, AttemptID: a3, MachinePubKey: wgPub, BootEpoch: e3,
		ControllerID: ch3.GetControllerId(), NetworkID: g.netA.NetworkID.String(), NodeID: "",
		Operation:     controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
		SelectedMajor: ver3.Major, SelectedMinor: ver3.Minor,
	})
	_ = st3.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Enroll{
			Enroll: &controlv1.EnrollRequest{
				Proof: &controlv1.ProveMachineChallengeRequest{
					AttemptId:        ch3.GetAttemptId(),
					MachinePublicKey: wgPub[:],
					Signature:        ed25519.Sign(wgDerivedEdPriv, tr3),
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        g.netA.NetworkID.String(),
					SelectedMajor:    ver3.Major,
					SelectedMinor:    ver3.Minor,
				},
				PreauthKey:    []byte(suKey.WireValue()),
				NodePublicKey: wgPub[:],
				ClientOpId:    []byte("wg-enroll-reject"),
			},
		},
	})
	if _, err := st3.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("WG key ENROLL err = %v, want Unauthenticated", err)
	}

	credAfter, err := g.repo.GetPreAuthCredential(ctx, g.netA.NetworkID, suID)
	if err != nil {
		t.Fatal(err)
	}
	if credAfter.ConsumedAt != nil || credAfter.UseCount != 0 {
		t.Fatalf("single-use key consumed on WG key rejection: %+v", credAfter)
	}
	nodesAfter, _ := g.repo.ListNodes(ctx, g.netA.NetworkID, store.PageRequest{Limit: 50})
	if len(nodesAfter.Items) != 1 {
		t.Fatalf("nodes count = %d, want 1", len(nodesAfter.Items))
	}
}

// TestAB02_Challenge_ConcurrentSubmissionRace verifies P1-07 spec §20 #3:
// racing N concurrent valid proof submissions for one attempt_id yields exactly 1 win
// for both AUTHENTICATE and ENROLL, and foreign streams racing the issuing stream fail closed.
func TestAB02_Challenge_ConcurrentSubmissionRace(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.95.0/24", 3600)
	_, suKey := g.issueKey(t, g.netA.NetworkID, false, time.Hour)

	// Part 1: Concurrent ENROLL proof submissions on same StreamID against Handler + SQLite.
	idEnroll, _ := keys.Generate()
	pubEnroll := idEnroll.PublicKeys()
	chE, err := g.handler.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        101,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pubEnroll.Machine[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
			NetworkId:        g.netA.NetworkID.String(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authEnroll, err := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     idEnroll,
		PreAuthKey:   suKey,
		ControllerID: "controller.test",
		NetworkID:    g.netA.NetworkID.String(),
		ClientOpID:   []byte("race-enroll-op"),
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollMsg, err := authEnroll.SignChallenge(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0}, chE)
	if err != nil {
		t.Fatal(err)
	}

	const racers = 16
	var enrollWins atomic.Int32
	var enrolledNodeID atomic.Value
	enrollErrs := make([]error, racers)
	startEnroll := make(chan struct{})
	var wgEnroll sync.WaitGroup
	for i := 0; i < racers; i++ {
		wgEnroll.Add(1)
		go func(idx int) {
			defer wgEnroll.Done()
			<-startEnroll
			res, eErr := g.handler.VerifyAndEnroll(ctx, transport.VerifyEnrollInput{
				StreamID:        101,
				SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
				Enroll:          enrollMsg.GetEnroll(),
			}, nil)
			enrollErrs[idx] = eErr
			if eErr == nil && res != nil && res.Self != nil {
				enrollWins.Add(1)
				enrolledNodeID.Store(res.Self.GetNodeId())
			}
		}(i)
	}
	close(startEnroll)
	wgEnroll.Wait()

	if enrollWins.Load() != 1 {
		t.Fatalf("concurrent VerifyAndEnroll wins = %d, want 1", enrollWins.Load())
	}
	for i, e := range enrollErrs {
		if e != nil && status.Code(e) != codes.Unauthenticated {
			t.Fatalf("concurrent VerifyAndEnroll loser[%d] err = %v, want Unauthenticated", i, e)
		}
	}
	nodeIDStr := enrolledNodeID.Load().(string)

	// Part 2: Concurrent AUTHENTICATE proof submissions on same StreamID against Handler + SQLite.
	chA, err := g.handler.IssueChallenge(ctx, transport.IssueChallengeInput{
		StreamID:        102,
		SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
		Request: &controlv1.IssueMachineChallengeRequest{
			MachinePublicKey: pubEnroll.Machine[:],
			Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE,
			NetworkId:        g.netA.NetworkID.String(),
			NodeId:           nodeIDStr,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	authNode, err := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     idEnroll,
		ControllerID: "controller.test",
		NetworkID:    g.netA.NetworkID.String(),
		NodeID:       nodeIDStr,
	})
	if err != nil {
		t.Fatal(err)
	}
	proofMsg, err := authNode.SignChallenge(ctx, controlproto.ProtocolVersion{Major: 1, Minor: 0}, chA)
	if err != nil {
		t.Fatal(err)
	}

	var authWins atomic.Int32
	authErrs := make([]error, racers)
	startAuth := make(chan struct{})
	var wgAuth sync.WaitGroup
	for i := 0; i < racers; i++ {
		wgAuth.Add(1)
		go func(idx int) {
			defer wgAuth.Done()
			<-startAuth
			sess, aErr := g.handler.VerifyAndConsumeProof(ctx, transport.VerifyProofInput{
				StreamID:        102,
				SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
				Proof:           proofMsg.GetProof(),
			}, nil)
			authErrs[idx] = aErr
			if aErr == nil && sess != nil {
				authWins.Add(1)
			}
		}(i)
	}
	close(startAuth)
	wgAuth.Wait()

	if authWins.Load() != 1 {
		t.Fatalf("concurrent VerifyAndConsumeProof wins = %d, want 1", authWins.Load())
	}
	for i, e := range authErrs {
		if e != nil && status.Code(e) != codes.Unauthenticated {
			t.Fatalf("concurrent VerifyAndConsumeProof loser[%d] err = %v, want Unauthenticated", i, e)
		}
	}
	if m := g.handler.Metrics(); m.AuthSucceeded != 1 || m.EnrollSucceeded != 1 {
		t.Fatalf("unexpected handler metrics after concurrent races: %+v", m)
	}

	// Part 3: Live TLS 1.3 Connect foreign streams racing against issuing stream.
	g.clock.Advance(challenge.DefaultAttemptTTL + time.Second)
	client := dialControlRawConn(t, g.addr, g.pki)
	rpcCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nodeID, _ := store.ParseID(nodeIDStr)

	stMain, err := client.Connect(rpcCtx)
	if err != nil {
		t.Fatal(err)
	}
	chLive, verLive := rawHelloAndChallenge(t, stMain, idEnroll, g.netA.NetworkID, nodeID)
	liveProof, err := authNode.SignChallenge(rpcCtx, verLive, chLive)
	if err != nil {
		t.Fatal(err)
	}

	const foreignCount = 8
	foreignErrs := make([]error, foreignCount)
	var mainErr error
	var mainResp *controlv1.ControllerMessage
	startLive := make(chan struct{})
	var wgLive sync.WaitGroup
	for i := 0; i < foreignCount; i++ {
		stF, err := client.Connect(rpcCtx)
		if err != nil {
			t.Fatal(err)
		}
		fID := idEnroll
		if i > 0 {
			// Keep idEnroll within MaxPerMachine=4 while racing 8 concurrent foreign streams.
			fID, _ = keys.Generate()
		}
		_, _ = rawHelloAndChallenge(t, stF, fID, g.netA.NetworkID, nodeID)
		wgLive.Add(1)
		go func(idx int, st controlv1.ControlService_ConnectClient) {
			defer wgLive.Done()
			<-startLive
			_ = st.Send(liveProof)
			_, foreignErrs[idx] = st.Recv()
		}(i, stF)
	}
	wgLive.Add(1)
	go func() {
		defer wgLive.Done()
		<-startLive
		if err := stMain.Send(liveProof); err != nil {
			mainErr = err
			return
		}
		mainResp, mainErr = stMain.Recv()
	}()
	close(startLive)
	wgLive.Wait()

	if mainErr != nil || mainResp.GetProofResult() == nil {
		t.Fatalf("issuing stream failed in foreign-stream race: resp=%+v err=%v", mainResp, mainErr)
	}
	for i, fErr := range foreignErrs {
		if status.Code(fErr) != codes.PermissionDenied && status.Code(fErr) != codes.Unauthenticated {
			t.Fatalf("foreign stream[%d] err = %v, want PermissionDenied/Unauthenticated", i, fErr)
		}
	}
}

// TestAB05_Challenge_UntrustedSourceHeadersIgnored verifies P1-07 spec §20 #10
// integrated with transport.Server and challenge.Handler's 32/source cap.
func TestAB05_Challenge_UntrustedSourceHeadersIgnored(t *testing.T) {
	ctx := context.Background()
	clk := newTestFakeClock()
	dbPath := filepath.Join(t.TempDir(), "src.db")
	repo, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	pki := newSyntheticPKI(t, "origin.internal")
	dialMTLS := func(addr string) controlv1.ControlServiceClient {
		cc, err := dialMTLSClient(t, addr, pki)
		if err != nil {
			t.Fatal(err)
		}
		return cc
	}

	sendChallenge := func(client controlv1.ControlServiceClient, hdrs map[string]string) error {
		md := metadata.New(hdrs)
		rpcCtx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, md), 3*time.Second)
		defer cancel()
		st, err := client.Connect(rpcCtx)
		if err != nil {
			return err
		}
		if err := st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_Hello{
				Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MinimumMinor: 0, MaximumMajor: 1, MaximumMinor: 0},
			},
		}); err != nil {
			return err
		}
		if _, err := st.Recv(); err != nil {
			return err
		}
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if err := st.Send(&controlv1.AgentMessage{
			Payload: &controlv1.AgentMessage_ChallengeRequest{
				ChallengeRequest: &controlv1.IssueMachineChallengeRequest{
					MachinePublicKey: pub,
					Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
					NetworkId:        abCtrlNetUUID,
				},
			},
		}); err != nil {
			return err
		}
		_, err = st.Recv()
		_ = st.CloseSend()
		return err
	}

	// (a) SourceAttributionNone ignores X-Forwarded-For and CF-Connecting-IP completely:
	// >32 spoofed requests cannot fill a per-source bucket or frame a victim IP.
	hNone, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "origin.internal",
		Repo:         repo,
		Pepper:       pepper.FromBytes(random32(t)),
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, lnNone := startABServer(t, transport.ServerConfig{
		Certificates:      []tls.Certificate{pki.serverCert},
		SourceAttribution: transport.SourceAttributionNone,
		Admission:         transport.NewAdmissionController(clk.Now),
		ChallengeHandler:  hNone,
		NetmapStreamer:    &mockNetmapStreamer{},
	})
	_, cNone := dialABControlClient(t, lnNone.Addr().String(), pki.caPool, "origin.internal")
	for i := 0; i < challenge.MaxPerSource+8; i++ {
		if err := sendChallenge(cNone, map[string]string{
			"x-forwarded-for":  "198.51.100.77",
			"cf-connecting-ip": "198.51.100.77",
		}); err != nil {
			t.Fatalf("SourceAttributionNone request #%d failed: %v", i, err)
		}
	}
	if m := hNone.Ledger().Metrics(); m.RejectedPerSource != 0 {
		t.Fatalf("SourceAttributionNone trusted spoofed header: RejectedPerSource=%d", m.RejectedPerSource)
	}

	// (b) Origin mTLS without mandatory tunnel + overwrite ignores CF-Connecting-IP and X-Forwarded-For.
	hUnverified, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "origin.internal",
		Repo:         repo,
		Pepper:       pepper.FromBytes(random32(t)),
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, lnUnverified := startABServer(t, transport.ServerConfig{
		Certificates:           []tls.Certificate{pki.serverCert},
		OriginMTLS:             true,
		OriginClientCAs:        pki.caPool,
		AllowedTunnelCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		MandatoryTunnelPath:    false,
		CloudflareOverwritesIP: false,
		SourceAttribution:      transport.SourceAttributionCloudflareMTLS,
		Admission:              transport.NewAdmissionController(clk.Now),
		ChallengeHandler:       hUnverified,
		NetmapStreamer:         &mockNetmapStreamer{},
	})
	cUnverified := dialMTLS(lnUnverified.Addr().String())
	for i := 0; i < challenge.MaxPerSource+4; i++ {
		if err := sendChallenge(cUnverified, map[string]string{
			"x-forwarded-for":  "203.0.113.88",
			"cf-connecting-ip": "203.0.113.88",
		}); err != nil {
			t.Fatalf("non-mandatory origin mTLS request #%d failed: %v", i, err)
		}
	}
	if m := hUnverified.Ledger().Metrics(); m.RejectedPerSource != 0 {
		t.Fatalf("non-mandatory origin mTLS trusted spoofed header: RejectedPerSource=%d", m.RejectedPerSource)
	}

	// (c) Verified Cloudflare mTLS attributes ONLY valid single CF-Connecting-IP (ignores X-Forwarded-For
	// and malformed/comma-separated CF-Connecting-IP), and enforces MaxPerSource = 32 on that bucket.
	hVerified, err := challenge.NewHandler(challenge.HandlerConfig{
		ControllerID: "origin.internal",
		Repo:         repo,
		Pepper:       pepper.FromBytes(random32(t)),
		MonoNow:      clk.Now,
		WallNow:      clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, lnVerified := startABServer(t, transport.ServerConfig{
		Certificates:           []tls.Certificate{pki.serverCert},
		OriginMTLS:             true,
		OriginClientCAs:        pki.caPool,
		AllowedTunnelCIDRs:     []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		MandatoryTunnelPath:    true,
		CloudflareOverwritesIP: true,
		SourceAttribution:      transport.SourceAttributionCloudflareMTLS,
		Admission:              transport.NewAdmissionController(clk.Now),
		ChallengeHandler:       hVerified,
		NetmapStreamer:         &mockNetmapStreamer{},
	})
	cVerified := dialMTLS(lnVerified.Addr().String())

	for i := 0; i < challenge.MaxPerSource; i++ {
		if i > 0 && i%10 == 0 {
			// Refill transport HelloChallengeBurstPerSource (40 calls = 20 streams) while keeping
			// all challenge ledger attempts well inside their 60s AttemptTTL.
			clk.Advance(2 * time.Second)
		}
		if err := sendChallenge(cVerified, map[string]string{
			"cf-connecting-ip": "203.0.113.55",
			"x-forwarded-for":  "192.0.2.99",
		}); err != nil {
			t.Fatalf("verified source request #%d failed: %v", i, err)
		}
	}
	clk.Advance(2 * time.Second)
	// 33rd attempt from 203.0.113.55 hits MaxPerSource = 32.
	if err := sendChallenge(cVerified, map[string]string{
		"cf-connecting-ip": "203.0.113.55",
		"x-forwarded-for":  "192.0.2.100",
	}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("33rd per-source request err = %v, want ResourceExhausted", err)
	}
	if m := hVerified.Ledger().Metrics(); m.RejectedPerSource != 1 {
		t.Fatalf("RejectedPerSource = %d, want 1", m.RejectedPerSource)
	}
	// The spoofed X-Forwarded-For victim (192.0.2.99) was never charged and still succeeds.
	if err := sendChallenge(cVerified, map[string]string{
		"cf-connecting-ip": "192.0.2.99",
	}); err != nil {
		t.Fatalf("innocent IP from spoofed X-Forwarded-For was framed: %v", err)
	}
	// Multi-value CF-Connecting-IP cannot frame or bypass attribution.
	if err := sendChallenge(cVerified, map[string]string{
		"cf-connecting-ip": "192.0.2.50, 198.51.100.1",
	}); err != nil {
		t.Fatalf("comma-separated CF-Connecting-IP failed unexpectedly: %v", err)
	}
}

func dialMTLSClient(t *testing.T, addr string, pki abPKI) (controlv1.ControlServiceClient, error) {
	t.Helper()
	cc, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      pki.caPool,
			Certificates: []tls.Certificate{pki.clientCert},
			ServerName:   "origin.internal",
			NextProtos:   []string{"h2"},
		})),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(controlproto.BoundedCodec{}),
			grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
			grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
		),
	)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = cc.Close() })
	return controlv1.NewControlServiceClient(cc), nil
}

// TestAB21_EnrollmentAndChallenge_CanariesNoSecretsInStorageLogsErrorsOrMetrics verifies
// P1-05 spec §20 #15 and P1-07 spec §20 #12: synthetic canaries for pre-auth tokens,
// pepper, and identity material never appear in SQLite storage, logs, errors, metrics,
// audit events, or panic recovery output.
func TestAB21_EnrollmentAndChallenge_CanariesNoSecretsInStorageLogsErrorsOrMetrics(t *testing.T) {
	ctx := context.Background()
	g := newEnrollGapHarness(t, "100.64.96.0/24", 3600)
	_, k := g.issueKey(t, g.netA.NetworkID, true, time.Hour)
	wire := k.WireValue()

	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	opCanary := []byte("SYNTHETIC_SECRET_ab21_clientop")

	// 1. Successful enrollment, ADR-032 retry, and AUTHENTICATE.
	self, err := g.enrollRPC(t, id, g.netA.NetworkID, k, opCanary)
	if err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	if _, err := g.enrollRPC(t, id, g.netA.NetworkID, k, opCanary); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	nodeID, _ := store.ParseID(self.GetNodeId())
	if err := g.authenticateRPC(t, id, g.netA.NetworkID, nodeID); err != nil {
		t.Fatalf("authenticate failed: %v", err)
	}

	// 2. Induce bad pre-auth key, bad signature, replay, and capacity exhaustion errors.
	badTokenCanary := "zhpa_SYNTHETIC_SECRET_ab21_badkey_00000000000000"
	_, parseErr := preauthkey.Parse(badTokenCanary)

	idBad, _ := keys.Generate()
	// Valid canonical wire key not in DB (looks synthetic, never inserted).
	bogusKey, _ := preauthkey.Generate()
	bogusWire := bogusKey.WireValue()
	_, bogusEnrollErr := g.enrollRPC(t, idBad, g.netA.NetworkID, bogusKey, []byte("bad-key-op"))

	// Exhaust MaxPerMachine (4) on idBad's key and collect error.
	var capErr error
	pubBad := idBad.PublicKeys()
	for i := 0; i < challenge.MaxPerMachine+1; i++ {
		_, cErr := g.handler.IssueChallenge(ctx, transport.IssueChallengeInput{
			StreamID:        uint64(500 + i),
			SelectedVersion: controlproto.ProtocolVersion{Major: 1, Minor: 0},
			Request: &controlv1.IssueMachineChallengeRequest{
				MachinePublicKey: pubBad.Machine[:],
				Operation:        controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL,
				NetworkId:        g.netA.NetworkID.String(),
			},
		})
		if i == challenge.MaxPerMachine {
			capErr = cErr
		}
	}
	if capErr == nil {
		t.Fatal("expected capacity exhaustion error")
	}

	// Simulated panic recovery path redacted via diag.Redact.
	var panicOut string
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				panicOut = diag.Redact(fmt.Sprint(rec))
			}
		}()
		panic("enroll failed token=" + wire + " bearer " + bogusWire)
	}()

	// Collect logs, formatted metrics, formatted secret holders, and errors.
	authEnroll, _ := agentctl.NewEnrollAuthenticator(agentctl.EnrollAuthenticatorConfig{
		Identity:     id,
		PreAuthKey:   k,
		ControllerID: "controller.test",
		NetworkID:    g.netA.NetworkID.String(),
		ClientOpID:   opCanary,
	})
	authMach, _ := agentctl.NewMachineAuthenticator(agentctl.MachineAuthenticatorConfig{
		Identity:     id,
		ControllerID: "controller.test",
		NetworkID:    g.netA.NetworkID.String(),
		NodeID:       nodeID.String(),
	})

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("ab21 enroll/challenge audit",
		"pepper", g.pep,
		"key", k,
		"identity", id,
		"enroll_auth", authEnroll,
		"mach_auth", authMach,
		"handler_metrics", g.handler.Metrics(),
		"ledger_metrics", g.handler.Ledger().Metrics(),
		"adm", g.adm.Snapshot(),
		"parse_err", parseErr,
		"enroll_err", bogusEnrollErr,
		"cap_err", capErr,
		"panic", panicOut,
	)

	telemetry := strings.Join([]string{
		logBuf.String(),
		fmt.Sprintf("%+v %#v", g.pep, k),
		fmt.Sprintf("%+v %#v", id, authEnroll),
		fmt.Sprintf("%+v %#v", authMach, g.handler.Metrics()),
		fmt.Sprintf("%+v %#v", g.handler.Ledger().Metrics(), g.adm.Snapshot()),
		fmt.Sprint(parseErr),
		fmt.Sprint(bogusEnrollErr),
		fmt.Sprint(capErr),
		panicOut,
	}, "\n")

	pepHex := hex.EncodeToString(g.pepRaw[:])
	pepB64 := base64.StdEncoding.EncodeToString(g.pepRaw[:])
	pepRawB64 := base64.RawURLEncoding.EncodeToString(g.pepRaw[:])
	for _, secret := range []string{
		wire,
		bogusWire,
		badTokenCanary,
		"zhpa_",
		"SYNTHETIC_SECRET_",
		string(g.pepRaw[:]),
		pepHex,
		pepB64,
		pepRawB64,
	} {
		if secret != "" && strings.Contains(telemetry, secret) {
			t.Fatal("telemetry leaked secret fragment")
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(telemetry)); err != nil {
		t.Fatal("diag.ScanForSecretPatterns flagged telemetry")
	}

	// 3. Inspect persisted SQLite database and audit rows for plaintext secrets or pepper.
	audits, err := g.repo.ListAuditEvents(ctx, &g.netA.NetworkID, store.PageRequest{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range audits.Items {
		rowText := ev.Actor + " " + ev.Action + " " + ev.MetadataJSON
		if strings.Contains(rowText, wire) || strings.Contains(rowText, "zhpa_") || strings.Contains(rowText, pepHex) {
			t.Fatal("audit event leaked secret")
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(rowText)); err != nil {
			t.Fatal("audit event failed diag scan")
		}
	}

	// Scan live SQLite DB, -wal, and -shm files BEFORE Close checkpoints the WAL (AB-21, AB-22).
	// client_op_id is excluded because enrollment_retry_bindings stores it in its primary key (ADR-032, ADR-061).
	forbiddenEncodings := func(raw []byte) [][]byte {
		if len(raw) == 0 {
			return nil
		}
		loHex := hex.EncodeToString(raw)
		return [][]byte{
			raw,
			[]byte(loHex),
			[]byte(strings.ToUpper(loHex)),
			[]byte(base64.StdEncoding.EncodeToString(raw)),
			[]byte(base64.RawStdEncoding.EncodeToString(raw)),
			[]byte(base64.URLEncoding.EncodeToString(raw)),
			[]byte(base64.RawURLEncoding.EncodeToString(raw)),
		}
	}
	var liveForbidden [][]byte
	for _, raw := range [][]byte{
		[]byte(wire),
		[]byte(bogusWire),
		[]byte(badTokenCanary),
		[]byte("zhpa_"),
		g.pepRaw[:],
	} {
		liveForbidden = append(liveForbidden, forbiddenEncodings(raw)...)
	}

	walPath := g.dbPath + "-wal"
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read uncheckpointed WAL file: %v", err)
	}
	if len(walBytes) == 0 {
		t.Fatal("expected nonempty SQLite WAL file before Close checkpoint")
	}
	shmPath := g.dbPath + "-shm"
	shmBytes, err := os.ReadFile(shmPath)
	if err != nil {
		t.Fatalf("read live SQLite SHM file: %v", err)
	}
	liveDBBytes, err := os.ReadFile(g.dbPath)
	if err != nil {
		t.Fatalf("read live SQLite DB file: %v", err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{name: "live SQLite database", data: liveDBBytes},
		{name: "uncheckpointed SQLite WAL", data: walBytes},
		{name: "live SQLite SHM", data: shmBytes},
	} {
		for _, forbidden := range liveForbidden {
			if len(forbidden) > 0 && bytes.Contains(f.data, forbidden) {
				t.Fatalf("%s contained synthetic secret/pepper bytes", f.name)
			}
		}
	}

	// Close repository cleanly (checkpoints WAL) and scan raw SQLite file bytes.
	if err := g.repo.Close(); err != nil {
		t.Fatal(err)
	}
	rawBytes, err := os.ReadFile(g.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range liveForbidden {
		if len(forbidden) > 0 && bytes.Contains(rawBytes, forbidden) {
			t.Fatal("SQLite database file contained plaintext secret/pepper bytes")
		}
	}
}

type signalLockedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	wrote chan struct{}
}

func (b *signalLockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.wrote <- struct{}{}:
	default:
	}
	return n, err
}

func (b *signalLockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestAB21_ControllerTransport_HTTPPanicLogRedactsSecret drives the real
// net/http HTTP/2 panic-recovery logging boundary configured by transport.NewServer
// (internal/controller/transport/server.go: newHTTPErrorLog / httpDiagnosticWriter, ADR-125).
func TestAB21_ControllerTransport_HTTPPanicLogRedactsSecret(t *testing.T) {
	canary := "zh" + "pa_" + "SYNTHETIC_SECRET_" + "http_panic_00000000000000"
	pki := newSyntheticPKI(t, "127.0.0.1")
	logBuf := &signalLockedBuffer{wrote: make(chan struct{}, 1)}
	panicEntered := make(chan struct{}, 1)

	_, ln := startABServer(t, transport.ServerConfig{
		Certificates:   []tls.Certificate{pki.serverCert},
		ErrorLogWriter: logBuf,
		RESTHandler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			select {
			case panicEntered <- struct{}{}:
			default:
			}
			panic("handler failure token=" + canary)
		}),
	})

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				MaxVersion: tls.VersionTLS13,
				RootCAs:    pki.caPool,
				ServerName: "127.0.0.1",
				NextProtos: []string{"h2"},
			},
			ForceAttemptHTTP2: true,
		},
		Timeout: 5 * time.Second,
	}
	defer client.CloseIdleConnections()

	var respBody bytes.Buffer
	resp, err := client.Get("https://" + ln.Addr().String() + "/api/v1/panic-canary")
	if err == nil {
		_, _ = respBody.ReadFrom(resp.Body)
		_ = resp.Body.Close()
	}

	select {
	case <-panicEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("panic handler was not reached")
	}
	select {
	case <-logBuf.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("controller ErrorLogWriter did not record recovered panic")
	}

	gotLog := logBuf.String()
	if !strings.Contains(gotLog, "event=transport_error") {
		t.Fatalf("expected fixed transport_error event in controller error log, got %q", gotLog)
	}
	for _, forbidden := range []string{canary, "zhpa_", "SYNTHETIC_SECRET_"} {
		if strings.Contains(gotLog, forbidden) {
			t.Fatal("controller panic error log leaked synthetic secret")
		}
		if strings.Contains(respBody.String(), forbidden) {
			t.Fatal("HTTP response leaked synthetic secret after panic")
		}
	}
	if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(gotLog)); err != nil {
		t.Fatal("controller panic error log failed diag scan")
	}
	if err := diag.ScanForSecretPatterns(context.Background(), bytes.NewReader(respBody.Bytes())); err != nil {
		t.Fatal("HTTP response after panic failed diag scan")
	}
}

// TestAB21_IPAM_ErrorsRedactInputAndPassDiagScan verifies that IPAM validation and
// exhaustion errors never echo caller inputs or secret patterns (AB-21, P1-04).
func TestAB21_IPAM_ErrorsRedactInputAndPassDiagScan(t *testing.T) {
	canaries := []string{
		"SYNTHETIC_SECRET_ab21_ipam_cidr",
		"zhpa_SYNTHETIC_SECRET_ab21_ipam_token",
	}
	var errs []error
	for _, c := range canaries {
		if _, err := ipam.ValidateIPv4Prefix(c); err != nil {
			errs = append(errs, err)
		} else {
			t.Fatal("ValidateIPv4Prefix accepted canary")
		}
		if _, err := ipam.ValidateIPv6ULAPrefix(c); err != nil {
			errs = append(errs, err)
		} else {
			t.Fatal("ValidateIPv6ULAPrefix accepted canary")
		}
		if _, _, err := ipam.AllocateLowestFree(c, "fd11:2233:4455::/48", nil, nil); err != nil {
			errs = append(errs, err)
		}
	}
	if _, err := ipam.GenerateULA48FromReader(bytes.NewReader(nil), nil); err != nil {
		errs = append(errs, err)
	}
	if !errors.Is(errs[0], ipam.ErrInvalidIPv4Prefix) || !errors.Is(errs[1], ipam.ErrInvalidIPv6Prefix) {
		t.Fatal("unexpected IPAM sentinel errors")
	}

	for _, e := range errs {
		msg := e.Error()
		for _, c := range canaries {
			if strings.Contains(msg, c) || strings.Contains(msg, "SYNTHETIC_SECRET_") || strings.Contains(msg, "zhpa_") {
				t.Fatal("IPAM error leaked canary input")
			}
		}
		if err := diag.ScanForSecretPatterns(context.Background(), strings.NewReader(msg)); err != nil {
			t.Fatal("IPAM error failed diag scan")
		}
	}
}
