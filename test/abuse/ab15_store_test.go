package abuse

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB15_StoreCrossNetworkGrantAndRollbackAtomicity(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)

	now := int64(1700012000)
	net1 := newID(t)
	net2 := newID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        net1,
		Name:             "ab15-net1",
		IPv4Prefix:       "100.64.120.0/24",
		IPv6ULAPrefix:    "fd12:3456:0120::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            auditFor("network.create", "network", &net1, now),
	}); err != nil {
		t.Fatalf("CreateNetwork net1: %v", err)
	}
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        net2,
		Name:             "ab15-net2",
		IPv4Prefix:       "100.64.121.0/24",
		IPv6ULAPrefix:    "fd12:3456:0121::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            auditFor("network.create", "network", &net2, now),
	}); err != nil {
		t.Fatalf("CreateNetwork net2: %v", err)
	}

	enrollOne := func(nid store.ID, octet byte, name string) store.ID {
		pepper := random32(t)
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
		cid := newID(t)
		if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID:    cid,
			NetworkID:       nid,
			VerifierVersion: 1,
			Salt:            salt,
			LookupTag:       tag,
			Verifier:        ver,
			CreatedAt:       now,
			ExpiresAt:       now + 3600,
			CreatedBy:       "cli:zedhub-controller-admin",
			Audit:           auditFor("preauth_key.create", "preauth_credential", &cid, now),
		}); err != nil {
			t.Fatalf("CreatePreAuthCredential: %v", err)
		}
		ip4 := [4]byte{100, 64, 120, octet}
		var ip6 [16]byte
		ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, octet
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      nid,
			ClientOpID:     []byte("ab15-" + name),
			MachinePubKey:  random32(t),
			NodePubKey:     random32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			StaticIPv4:     &ip4,
			StaticIPv6:     &ip6,
			NowUnix:        now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          auditFor("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	n1Node := enrollOne(net1, 2, "n1-a")
	n2Node := enrollOne(net2, 2, "n2-b")

	net1Before, err := s.GetNetwork(ctx, net1)
	if err != nil {
		t.Fatalf("GetNetwork net1: %v", err)
	}
	net2Before, err := s.GetNetwork(ctx, net2)
	if err != nil {
		t.Fatalf("GetNetwork net2: %v", err)
	}
	auditsBefore, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}

	// Cross-network echo grant must fail without changing either network's policy_revision or writing audit/outbox rows.
	gid := newID(t)
	if _, err := s.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    net1,
		SourceNodeID: n1Node,
		DestNodeID:   n2Node,
		CreatedAt:    now + 2,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        auditFor("grant.create", "echo_grant", &gid, now+2),
	}); !errors.Is(err, store.ErrForeignKey) {
		t.Fatalf("cross-network grant err = %v, want ErrForeignKey", err)
	}

	net1After, err := s.GetNetwork(ctx, net1)
	if err != nil {
		t.Fatalf("GetNetwork net1 after: %v", err)
	}
	net2After, err := s.GetNetwork(ctx, net2)
	if err != nil {
		t.Fatalf("GetNetwork net2 after: %v", err)
	}
	if net1After.PolicyRevision != net1Before.PolicyRevision || net2After.PolicyRevision != net2Before.PolicyRevision {
		t.Fatal("cross-network grant failure altered policy_revision")
	}
	auditsAfter, err := s.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents after: %v", err)
	}
	if len(auditsAfter.Items) != len(auditsBefore.Items) {
		t.Fatal("failed cross-network grant wrote an audit event")
	}
}
