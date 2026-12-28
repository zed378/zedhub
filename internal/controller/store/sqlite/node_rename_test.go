package sqlite_test

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func TestRenameNodeAndOptionalDiscoKey(t *testing.T) {
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	now := int64(1700000000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "rename-net",
		IPv4Prefix:       "100.64.20.0/24",
		IPv6ULAPrefix:    "fd12:3456:0020::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            testAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, err := store.NewPreAuthVerifierMaterial(pepper, tok)
	if err != nil {
		t.Fatal(err)
	}
	cid := mustID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        false,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "host command: admin preauth-key create",
		Audit:           testAudit("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	disco := randBytes32(t)
	ip4 := [4]byte{100, 64, 20, 2}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, 2
	enrolled, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("op-rename-1"),
		MachinePubKey:  randBytes32(t),
		NodePubKey:     randBytes32(t),
		DiscoPubKey:    &disco,
		NodeName:       "initial-name",
		PresentedToken: tok,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 5,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          testAudit("node.enroll", "node", nil, now+5),
	})
	if err != nil {
		t.Fatalf("EnrollNode: %v", err)
	}
	if enrolled.Node.ActiveKey.DiscoPubKey == nil || *enrolled.Node.ActiveKey.DiscoPubKey != disco {
		t.Fatalf("DiscoPubKey not persisted")
	}

	// Rename succeeds with atomic audit.
	nodeID := enrolled.Node.Node.NodeID
	renamed, err := s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: netID,
		NodeID:    nodeID,
		Name:      "web-edge-01",
		NowUnix:   now + 10,
		Audit:     testAudit("node.rename", "node", &nodeID, now+10),
	})
	if err != nil {
		t.Fatalf("RenameNode: %v", err)
	}
	if renamed.Node.Name != "web-edge-01" {
		t.Fatalf("renamed.Node.Name = %q, want web-edge-01", renamed.Node.Name)
	}

	// Audit rollback rolls back rename.
	s.SetFaultHookForTesting(sqlite.FaultAuditInsert)
	_, err = s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: netID,
		NodeID:    nodeID,
		Name:      "should-rollback",
		NowUnix:   now + 15,
		Audit:     testAudit("node.rename", "node", &nodeID, now+15),
	})
	s.SetFaultHookForTesting("")
	if err == nil {
		t.Fatal("expected audit fault error")
	}
	got, err := s.GetNode(ctx, netID, nodeID)
	if err != nil || got.Node.Name != "web-edge-01" {
		t.Fatalf("rename did not roll back: got=%+v err=%v", got, err)
	}

	// Cross-network rename fails with ErrNotFound.
	otherNet := mustID(t)
	if _, err := s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: otherNet,
		NodeID:    nodeID,
		Name:      "cross-net",
		NowUnix:   now + 20,
		Audit:     testAudit("node.rename", "node", &nodeID, now+20),
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-net RenameNode err = %v, want ErrNotFound", err)
	}

	// Removed node cannot be renamed.
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    nodeID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   now + 25,
		Audit:     testAudit("node.remove", "node", &nodeID, now+25),
	}); err != nil {
		t.Fatalf("TransitionNodeState(removed): %v", err)
	}
	if _, err := s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: netID,
		NodeID:    nodeID,
		Name:      "revived",
		NowUnix:   now + 30,
		Audit:     testAudit("node.rename", "node", &nodeID, now+30),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("removed RenameNode err = %v, want ErrInvalidTransition", err)
	}
}
