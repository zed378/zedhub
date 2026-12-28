// Package storetest provides the backend-agnostic Repository conformance test suite (P1-01, NFR-24).
package storetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/diag"
)

// Factory creates a fresh empty repository and returns a reopen callback that opens
// the same durable backing store after closing the previous handle.
type Factory func(t *testing.T) (repo store.Repository, reopen func(t *testing.T) store.Repository)

// RunConformance executes the full P1-01 repository behavioral conformance suite.
func RunConformance(t *testing.T, factory Factory) {
	t.Helper()

	t.Run("NetworksCRUDAndPagination", func(t *testing.T) {
		testNetworksCRUDAndPagination(t, factory)
	})
	t.Run("PreAuthSingleUseRaceAndRetry", func(t *testing.T) {
		testPreAuthSingleUseRaceAndRetry(t, factory)
	})
	t.Run("PreAuthNetworkScopedLookupTag", func(t *testing.T) {
		testPreAuthNetworkScopedLookupTag(t, factory)
	})
	t.Run("AddressUniquenessAndNoReuseAfterRemoval", func(t *testing.T) {
		testAddressUniquenessAndNoReuseAfterRemoval(t, factory)
	})
	t.Run("EchoGrantsConstraintsAndAtomicity", func(t *testing.T) {
		testEchoGrantsConstraintsAndAtomicity(t, factory)
	})
	t.Run("NetmapSnapshotCutoverAndMonotonicOutbox", func(t *testing.T) {
		testNetmapSnapshotCutoverAndMonotonicOutbox(t, factory)
	})
	t.Run("RollbackWritesNothing", func(t *testing.T) {
		testRollbackWritesNothing(t, factory)
	})
	t.Run("RetentionAndOutboxPruning", func(t *testing.T) {
		testRetentionAndOutboxPruning(t, factory)
	})
	t.Run("SecretFreeErrorsAndDiagnostics", func(t *testing.T) {
		testSecretFreeErrorsAndDiagnostics(t, factory)
	})
	t.Run("InstallationBootstrap", func(t *testing.T) {
		testInstallationBootstrap(t, factory)
	})
	t.Run("NodeEndpointAndGlobalOutbox", func(t *testing.T) {
		testNodeEndpointAndGlobalOutbox(t, factory)
	})
}

func newAudit(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "cli:zedhub-controller-admin",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: `{"source":"conformance"}`,
		OccurredAt:   now,
	}
}

func randomBytes32(t *testing.T) [32]byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func mustNewID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	return id
}

func sequentialAllocator(baseLastOctet byte) store.IPAllocator {
	return func(_ string, _ string, usedIPv4 [][4]byte, usedIPv6 [][16]byte) ([4]byte, [16]byte, error) {
		used4 := make(map[[4]byte]struct{}, len(usedIPv4))
		for _, ip := range usedIPv4 {
			used4[ip] = struct{}{}
		}
		used6 := make(map[[16]byte]struct{}, len(usedIPv6))
		for _, ip := range usedIPv6 {
			used6[ip] = struct{}{}
		}
		for i := baseLastOctet; i < 254; i++ {
			cand4 := [4]byte{100, 64, 0, i}
			var cand6 [16]byte
			cand6[0] = 0xfd
			cand6[1] = 0x12
			binary.BigEndian.PutUint16(cand6[14:16], uint16(i))
			if _, ok := used4[cand4]; !ok {
				if _, ok6 := used6[cand6]; !ok6 {
					return cand4, cand6, nil
				}
			}
		}
		return [4]byte{}, [16]byte{}, fmt.Errorf("%w: address pool exhausted", store.ErrConflict)
	}
}

func testNetworksCRUDAndPagination(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, reopen := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700000000)
	var ids []store.ID
	for i := 0; i < 3; i++ {
		id := mustNewID(t)
		ids = append(ids, id)
		net, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        id,
			Name:             fmt.Sprintf("net-%d", i),
			IPv4Prefix:       fmt.Sprintf("100.64.%d.0/24", i),
			IPv6ULAPrefix:    fmt.Sprintf("fd12:3456:%04x::/48", i+1),
			RequireApproval:  false,
			NodeKeyLifetimeS: 180 * 86400,
			NowUnix:          now + int64(i),
			Audit:            newAudit("network.create", "network", &id, now+int64(i)),
		})
		if err != nil {
			t.Fatalf("CreateNetwork(%d): %v", i, err)
		}
		if net.PolicyRevision != 0 {
			t.Fatalf("initial policy_revision = %d, want 0", net.PolicyRevision)
		}
	}

	// Duplicate name and duplicate ULA prefix must fail.
	dupID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        dupID,
		Name:             "net-0",
		IPv4Prefix:       "100.64.99.0/24",
		IPv6ULAPrefix:    "fd12:3456:0099::/48",
		NodeKeyLifetimeS: 3600,
		NowUnix:          now + 10,
		Audit:            newAudit("network.create", "network", &dupID, now+10),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate network name err = %v, want ErrConflict", err)
	}

	// Pagination order: created_at ASC, network_id ASC.
	p1, err := repo.ListNetworks(ctx, store.PageRequest{Limit: 2})
	if err != nil {
		t.Fatalf("ListNetworks p1: %v", err)
	}
	if len(p1.Items) != 2 || p1.NextCursor == "" {
		t.Fatalf("ListNetworks p1 unexpected: len=%d cursor=%q", len(p1.Items), p1.NextCursor)
	}
	p2, err := repo.ListNetworks(ctx, store.PageRequest{Limit: 2, Cursor: p1.NextCursor})
	if err != nil {
		t.Fatalf("ListNetworks p2: %v", err)
	}
	if len(p2.Items) != 1 || p2.NextCursor != "" {
		t.Fatalf("ListNetworks p2 unexpected: len=%d cursor=%q", len(p2.Items), p2.NextCursor)
	}
	if p1.Items[0].NetworkID != ids[0] || p1.Items[1].NetworkID != ids[1] || p2.Items[0].NetworkID != ids[2] {
		t.Fatal("pagination order mismatch")
	}

	// Restart durability check.
	_ = repo.Close()
	repo = reopen(t)
	defer func() { _ = repo.Close() }()

	got, err := repo.GetNetworkByName(ctx, "net-1")
	if err != nil {
		t.Fatalf("GetNetworkByName after reopen: %v", err)
	}
	if got.NetworkID != ids[1] {
		t.Fatalf("GetNetworkByName ID mismatch: got %s, want %s", got.NetworkID, ids[1])
	}

	// Audit events survived restart (3 network.create events).
	audits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	if len(audits.Items) < 3 {
		t.Fatalf("expected >= 3 audit events after reopen, got %d", len(audits.Items))
	}
}

func testPreAuthSingleUseRaceAndRetry(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, reopen := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700001000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "race-net",
		IPv4Prefix:       "100.64.10.0/24",
		IPv6ULAPrefix:    "fd12:3456:0010::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randomBytes32(t)
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatalf("rand token: %v", err)
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial: %v", err)
	}
	credID := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        false,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	// Launch N concurrent goroutines redeeming the exact same single-use credential with distinct identities.
	const workers = 12
	var successes atomic.Int32
	var winnerResult *store.EnrollResult
	var winnerMu sync.Mutex
	var winnerOpID []byte
	var winnerMachine, winnerNode [32]byte

	startCh := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			opID := []byte(fmt.Sprintf("op-%d", idx))
			mKey := randomBytes32(t)
			nKey := randomBytes32(t)
			<-startCh
			res, enrollErr := repo.EnrollNode(ctx, store.EnrollNodeParams{
				NetworkID:      netID,
				ClientOpID:     opID,
				MachinePubKey:  mKey,
				NodePubKey:     nKey,
				NodeName:       fmt.Sprintf("node-%d", idx),
				PresentedToken: token,
				Pepper:         pepper,
				AllocateIPs:    sequentialAllocator(2),
				NowUnix:        now + 5,
				RetryRetention: store.DefaultRetryRetentionSeconds,
				Audit:          newAudit("node.enroll", "node", nil, now+5),
			})
			if enrollErr == nil {
				successes.Add(1)
				winnerMu.Lock()
				winnerResult = res
				winnerOpID = opID
				winnerMachine = mKey
				winnerNode = nKey
				winnerMu.Unlock()
			} else if !errors.Is(enrollErr, store.ErrCredentialConsumed) {
				t.Errorf("single-use redemption %d: %v, want ErrCredentialConsumed", idx, enrollErr)
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	if successes.Load() != 1 {
		t.Fatalf("concurrent single-use redemption successes = %d, want exactly 1", successes.Load())
	}

	nodesPage, err := repo.ListNodes(ctx, netID, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodesPage.Items) != 1 {
		t.Fatalf("enrolled nodes count = %d, want 1", len(nodesPage.Items))
	}

	// Distinct second enrollment with consumed single-use key must be rejected.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("op-second-distinct"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "intruder",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 10,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+10),
	}); !errors.Is(err, store.ErrCredentialConsumed) {
		t.Fatalf("second distinct enrollment err = %v, want ErrCredentialConsumed", err)
	}

	// Identical committed identity-bound retry returns committed non-secret result without double consuming (ADR-032).
	retryRes, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     winnerOpID,
		MachinePubKey:  winnerMachine,
		NodePubKey:     winnerNode,
		NodeName:       "retry-ignored-name",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 15,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+15),
	})
	if err != nil {
		t.Fatalf("identity-bound retry failed: %v", err)
	}
	if !retryRes.Replayed || retryRes.Node.Node.NodeID != winnerResult.Node.Node.NodeID || retryRes.Node.Allocation.IPv4 != winnerResult.Node.Allocation.IPv4 {
		t.Fatalf("retry result mismatch: got %+v, want node %s", retryRes, winnerResult.Node.Node.NodeID)
	}

	// An exact retry never admits a node whose key has expired (AB-13).
	expiry := winnerResult.Node.ActiveKey.ExpiresAt
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     winnerOpID,
		MachinePubKey:  winnerMachine,
		NodePubKey:     winnerNode,
		NodeName:       "retry-after-expiry",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        expiry,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, expiry),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("retry with expired node key err = %v, want ErrInvalidTransition", err)
	}

	// Mismatched node_pubkey with same (client_op_id, machine_pubkey) must fail closed.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     winnerOpID,
		MachinePubKey:  winnerMachine,
		NodePubKey:     randomBytes32(t),
		NodeName:       "tampered",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 20,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+20),
	}); err == nil {
		t.Fatal("mismatched tuple retry unexpectedly succeeded")
	}

	// Close & reopen: consumed state still blocks new enrollment, even after retry retention expires (ADR-061).
	_ = repo.Close()
	repo = reopen(t)
	defer func() { _ = repo.Close() }()

	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     winnerOpID,
		MachinePubKey:  winnerMachine,
		NodePubKey:     winnerNode,
		NodeName:       "post-retention-retry",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + store.DefaultRetryRetentionSeconds + 100,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+store.DefaultRetryRetentionSeconds+100),
	}); err == nil {
		t.Fatal("expired retry binding with consumed credential unexpectedly succeeded")
	}

	// Audit count check: 1 network.create + 1 preauthkey.create + 1 node.enroll = 3.
	audits, err := repo.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	enrollAudits := 0
	for _, a := range audits.Items {
		if a.Action == "node.enroll" {
			enrollAudits++
		}
	}
	if enrollAudits != 1 {
		t.Fatalf("node.enroll audit count = %d, want 1", enrollAudits)
	}
}

func testPreAuthNetworkScopedLookupTag(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700002000)
	net1 := mustNewID(t)
	net2 := mustNewID(t)
	for i, nid := range []store.ID{net1, net2} {
		if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        nid,
			Name:             fmt.Sprintf("scope-%d", i),
			IPv4Prefix:       fmt.Sprintf("100.64.%d.0/24", i+20),
			IPv6ULAPrefix:    fmt.Sprintf("fd12:3456:%04x::/48", i+20),
			NodeKeyLifetimeS: 86400,
			NowUnix:          now,
			Audit:            newAudit("network.create", "network", &nid, now),
		}); err != nil {
			t.Fatalf("CreateNetwork(%d): %v", i, err)
		}
	}

	pepper := randomBytes32(t)
	sharedToken := make([]byte, 32)
	if _, err := rand.Read(sharedToken); err != nil {
		t.Fatalf("rand token: %v", err)
	}

	salt1, tag1, ver1, err := store.NewPreAuthVerifierMaterial(pepper, sharedToken)
	if err != nil {
		t.Fatalf("material 1: %v", err)
	}
	c1 := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    c1,
		NetworkID:       net1,
		VerifierVersion: 1,
		Salt:            salt1,
		LookupTag:       tag1,
		Verifier:        ver1,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &c1, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential net1: %v", err)
	}

	// Duplicate (network_id, lookup_tag) in the SAME network must fail.
	cDup := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cDup,
		NetworkID:       net1,
		VerifierVersion: 1,
		Salt:            salt1,
		LookupTag:       tag1,
		Verifier:        ver1,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &cDup, now),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate lookup_tag in same network err = %v, want ErrConflict", err)
	}

	// Equal synthetic tag bytes in a DIFFERENT network are permitted (ADR-062).
	c2 := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    c2,
		NetworkID:       net2,
		VerifierVersion: 1,
		Salt:            salt1,
		LookupTag:       tag1,
		Verifier:        ver1,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &c2, now),
	}); err != nil {
		t.Fatalf("equal lookup_tag in distinct network failed: %v", err)
	}

	// Cross-network Get/Revoke must fail with ErrNotFound.
	if _, err := repo.GetPreAuthCredential(ctx, net2, c1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-network GetPreAuthCredential err = %v, want ErrNotFound", err)
	}
	if _, err := repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    net2,
		CredentialID: c1,
		RevokedAt:    now + 10,
		Audit:        newAudit("preauth_key.revoke", "preauth_credential", &c1, now+10),
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-network RevokePreAuthCredential err = %v, want ErrNotFound", err)
	}

	// Revoke c1 in net1, then enrollment in net1 must fail while net2 credential remains valid.
	if _, err := repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    net1,
		CredentialID: c1,
		RevokedAt:    now + 11,
		Audit:        newAudit("preauth_key.revoke", "preauth_credential", &c1, now+11),
	}); err != nil {
		t.Fatalf("RevokePreAuthCredential net1: %v", err)
	}
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      net1,
		ClientOpID:     []byte("op-revoked"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "revoked-node",
		PresentedToken: sharedToken,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 12,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+12),
	}); !errors.Is(err, store.ErrCredentialRevoked) {
		t.Fatalf("revoked credential enroll err = %v, want ErrCredentialRevoked", err)
	}
}

func testAddressUniquenessAndNoReuseAfterRemoval(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700003000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ipam-net",
		IPv4Prefix:       "100.64.30.0/24",
		IPv6ULAPrefix:    "fd12:3456:0030::/48",
		NodeKeyLifetimeS: 3600,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randomBytes32(t)
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	salt, tag, verifier, _ := store.NewPreAuthVerifierMaterial(pepper, token)
	credID := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	// Enroll first node at fixed IP.
	ip4 := [4]byte{100, 64, 30, 2}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, 0x02

	m1 := randomBytes32(t)
	res1, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ipam-1"),
		MachinePubKey:  m1,
		NodePubKey:     randomBytes32(t),
		NodeName:       "n1",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+1),
	})
	if err != nil {
		t.Fatalf("EnrollNode n1: %v", err)
	}

	// Duplicate IPv4/IPv6 in same network must fail.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ipam-dup"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "n-dup",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 2,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+2),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate IPv4/IPv6 err = %v, want ErrConflict", err)
	}

	// Remove n1 -> tombstone retained, address never reused in P1 (ADR-031).
	n1ID := res1.Node.Node.NodeID
	removed, err := repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    n1ID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   now + 3,
		Audit:     newAudit("node.remove", "node", &n1ID, now+3),
	})
	if err != nil {
		t.Fatalf("TransitionNodeState removed: %v", err)
	}
	if removed.Node.State != store.NodeStateRemoved || removed.Node.RemovedAt == nil {
		t.Fatalf("unexpected removed node state: %+v", removed.Node)
	}

	// Reactivating removed tombstone must fail.
	if _, err := repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    n1ID,
		ToState:   store.NodeStateActive,
		NowUnix:   now + 4,
		Audit:     newAudit("node.enable", "node", &n1ID, now+4),
	}); !errors.Is(err, store.ErrInvalidTransition) {
		t.Fatalf("reactivate removed node err = %v, want ErrInvalidTransition", err)
	}

	// Trying to allocate n1's retained address to a new node must fail.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ipam-reuse"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "n2-reuse",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 5,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+5),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reusing removed node address err = %v, want ErrConflict", err)
	}

	// Re-enrolling with removed machine_pubkey must fail.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ipam-remachine"),
		MachinePubKey:  m1,
		NodePubKey:     randomBytes32(t),
		NodeName:       "n-remachine",
		PresentedToken: token,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 6,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+6),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("re-enrolling removed machine_pubkey err = %v, want ErrConflict", err)
	}

	// ADR-142 / AB-03: pruning terminal detail must not release either address.
	if _, err := repo.PruneRemovedNodes(ctx, now+store.RemovedNodeRetentionSeconds+4, store.MaxMaintenanceBatchRows); err != nil {
		t.Fatalf("PruneRemovedNodes: %v", err)
	}
	if _, err := repo.GetNode(ctx, netID, n1ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pruned detail error = %v, want ErrNotFound", err)
	}
	// Even an enrollment caller with an earlier clock cannot reuse a reservation.
	if _, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID: netID, ClientOpID: []byte("ipam-pruned-reuse"),
		MachinePubKey: randomBytes32(t), NodePubKey: randomBytes32(t), NodeName: "pruned-reuse",
		PresentedToken: token, Pepper: pepper, StaticIPv4: &ip4, StaticIPv6: &ip6,
		NowUnix: now + 7, Audit: newAudit("node.enroll", "node", nil, now+7),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reusing pruned node address error = %v, want ErrConflict", err)
	}

	// ADR-142: network IPv4 prefix remains frozen once node/reservation history exists, even after pruning.
	if _, err := repo.UpdateNetwork(ctx, store.UpdateNetworkParams{
		NetworkID:        netID,
		Name:             "ipam-net",
		IPv4Prefix:       "100.64.31.0/24",
		NodeKeyLifetimeS: 3600,
		NowUnix:          now + store.RemovedNodeRetentionSeconds + 5,
		Audit:            newAudit("network.update", "network", &netID, now+store.RemovedNodeRetentionSeconds+5),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("changing ipv4_prefix after pruned node history err = %v, want ErrConflict", err)
	}
}

func testEchoGrantsConstraintsAndAtomicity(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700004000)
	net1 := mustNewID(t)
	net2 := mustNewID(t)
	for i, nid := range []store.ID{net1, net2} {
		if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        nid,
			Name:             fmt.Sprintf("grant-net-%d", i),
			IPv4Prefix:       fmt.Sprintf("100.64.%d.0/24", i+40),
			IPv6ULAPrefix:    fmt.Sprintf("fd12:3456:%04x::/48", i+40),
			NodeKeyLifetimeS: 86400,
			NowUnix:          now,
			Audit:            newAudit("network.create", "network", &nid, now),
		}); err != nil {
			t.Fatalf("CreateNetwork(%d): %v", i, err)
		}
	}

	enrollHelper := func(nid store.ID, name string) store.ID {
		pepper := randomBytes32(t)
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
		cid := mustNewID(t)
		if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID:    cid,
			NetworkID:       nid,
			VerifierVersion: 1,
			Salt:            salt,
			LookupTag:       tag,
			Verifier:        ver,
			CreatedAt:       now,
			ExpiresAt:       now + 3600,
			CreatedBy:       "cli:zedhub-controller-admin",
			Audit:           newAudit("preauth_key.create", "preauth_credential", &cid, now),
		}); err != nil {
			t.Fatalf("CreatePreAuthCredential: %v", err)
		}
		res, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      nid,
			ClientOpID:     []byte("op-" + name),
			MachinePubKey:  randomBytes32(t),
			NodePubKey:     randomBytes32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			AllocateIPs:    sequentialAllocator(2),
			NowUnix:        now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          newAudit("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	nodeA := enrollHelper(net1, "node-a")
	nodeB := enrollHelper(net1, "node-b")
	nodeOtherNet := enrollHelper(net2, "node-other")

	// Self-grant rejected.
	selfGrantID := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      selfGrantID,
		NetworkID:    net1,
		SourceNodeID: nodeA,
		DestNodeID:   nodeA,
		CreatedAt:    now + 2,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &selfGrantID, now+2),
	}); err == nil {
		t.Fatal("self-grant unexpectedly succeeded")
	}

	// Cross-network grant rejected (composite FK).
	crossGrantID := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      crossGrantID,
		NetworkID:    net1,
		SourceNodeID: nodeA,
		DestNodeID:   nodeOtherNet,
		CreatedAt:    now + 2,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &crossGrantID, now+2),
	}); !errors.Is(err, store.ErrForeignKey) {
		t.Fatalf("cross-network grant err = %v, want ErrForeignKey", err)
	}

	netBefore, err := repo.GetNetwork(ctx, net1)
	if err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}

	// Valid A -> B grant increments policy_revision and appends outbox + audit.
	grantID := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      grantID,
		NetworkID:    net1,
		SourceNodeID: nodeA,
		DestNodeID:   nodeB,
		CreatedAt:    now + 3,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &grantID, now+3),
	}); err != nil {
		t.Fatalf("CreateEchoGrant(A->B): %v", err)
	}

	// Duplicate A -> B grant rejected.
	dupGrantID := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      dupGrantID,
		NetworkID:    net1,
		SourceNodeID: nodeA,
		DestNodeID:   nodeB,
		CreatedAt:    now + 4,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &dupGrantID, now+4),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate grant err = %v, want ErrConflict", err)
	}

	netAfterCreate, err := repo.GetNetwork(ctx, net1)
	if err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}
	if netAfterCreate.PolicyRevision != netBefore.PolicyRevision+1 {
		t.Fatalf("policy_revision after grant create = %d, want %d", netAfterCreate.PolicyRevision, netBefore.PolicyRevision+1)
	}

	// Delete grant increments policy_revision and removes grant.
	if err := repo.DeleteEchoGrant(ctx, store.DeleteEchoGrantParams{
		NetworkID:    net1,
		SourceNodeID: nodeA,
		DestNodeID:   nodeB,
		NowUnix:      now + 5,
		Audit:        newAudit("grant.revoke", "echo_grant", &grantID, now+5),
	}); err != nil {
		t.Fatalf("DeleteEchoGrant: %v", err)
	}

	netAfterDelete, err := repo.GetNetwork(ctx, net1)
	if err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}
	if netAfterDelete.PolicyRevision != netAfterCreate.PolicyRevision+1 {
		t.Fatalf("policy_revision after grant delete = %d, want %d", netAfterDelete.PolicyRevision, netAfterCreate.PolicyRevision+1)
	}
}

func testNetmapSnapshotCutoverAndMonotonicOutbox(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700005000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "netmap-net",
		IPv4Prefix:       "100.64.50.0/24",
		IPv6ULAPrefix:    "fd12:3456:0050::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randomBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	cid := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	enroll := func(name string) store.ID {
		res, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte("nm-" + name),
			MachinePubKey:  randomBytes32(t),
			NodePubKey:     randomBytes32(t),
			NodeName:       name,
			PresentedToken: tok,
			Pepper:         pepper,
			AllocateIPs:    sequentialAllocator(2),
			NowUnix:        now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          newAudit("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatalf("EnrollNode(%s): %v", name, err)
		}
		return res.Node.Node.NodeID
	}

	nodeA := enroll("A")
	nodeB := enroll("B")
	nodeC := enroll("C")

	// Grant A -> B only. C has no grants.
	gid := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netID,
		SourceNodeID: nodeA,
		DestNodeID:   nodeB,
		CreatedAt:    now + 2,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &gid, now+2),
	}); err != nil {
		t.Fatalf("CreateEchoGrant: %v", err)
	}

	snapA, err := repo.ReadNetworkSnapshotForNode(ctx, netID, nodeA)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNode(A): %v", err)
	}
	if len(snapA.Peers) != 1 || snapA.Peers[0].Node.NodeID != nodeB || !snapA.Peers[0].MayInitiateEcho || snapA.Peers[0].InboundGrantID != nil {
		t.Fatalf("unexpected snapA peers: %+v", snapA.Peers)
	}

	snapB, err := repo.ReadNetworkSnapshotForNode(ctx, netID, nodeB)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNode(B): %v", err)
	}
	if len(snapB.Peers) != 1 || snapB.Peers[0].Node.NodeID != nodeA || snapB.Peers[0].MayInitiateEcho ||
		snapB.Peers[0].InboundGrantID == nil || *snapB.Peers[0].InboundGrantID != gid {
		t.Fatalf("unexpected snapB peers (B must see A with MayInitiateEcho=false and InboundGrantID=%s): %+v", gid, snapB.Peers)
	}

	snapC, err := repo.ReadNetworkSnapshotForNode(ctx, netID, nodeC)
	if err != nil {
		t.Fatalf("ReadNetworkSnapshotForNode(C): %v", err)
	}
	if len(snapC.Peers) != 0 {
		t.Fatalf("unrelated node C saw %d peers, want 0", len(snapC.Peers))
	}

	// Concurrent writers: commit_pos stays strictly monotonic across outbox.
	const concurrentEnrolls = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	var commitPositions []int64
	for i := 0; i < concurrentEnrolls; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, enrollErr := repo.EnrollNode(ctx, store.EnrollNodeParams{
				NetworkID:      netID,
				ClientOpID:     []byte(fmt.Sprintf("conc-%d", idx)),
				MachinePubKey:  randomBytes32(t),
				NodePubKey:     randomBytes32(t),
				NodeName:       fmt.Sprintf("conc-%d", idx),
				PresentedToken: tok,
				Pepper:         pepper,
				AllocateIPs:    sequentialAllocator(2),
				NowUnix:        now + 10,
				RetryRetention: store.DefaultRetryRetentionSeconds,
				Audit:          newAudit("node.enroll", "node", nil, now+10),
			})
			if enrollErr != nil {
				t.Errorf("concurrent enroll %d: %v", idx, enrollErr)
				return
			}
			mu.Lock()
			commitPositions = append(commitPositions, res.CommitPos)
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	outbox, err := repo.ListOutboxAfter(ctx, netID, snapA.HighWaterCommitPos, 100)
	if err != nil {
		t.Fatalf("ListOutboxAfter: %v", err)
	}
	if len(outbox) != concurrentEnrolls {
		t.Fatalf("outbox events after cutover = %d, want %d", len(outbox), concurrentEnrolls)
	}
	// P1-01/ADR-051: each successful enrollment must report its own durable
	// position, regardless of the order in which concurrent callers return.
	slices.Sort(commitPositions)
	if len(commitPositions) != concurrentEnrolls {
		t.Fatalf("successful enrollment positions = %d, want %d", len(commitPositions), concurrentEnrolls)
	}
	var prev int64
	for i, ev := range outbox {
		if ev.CommitPos != commitPositions[i] {
			t.Fatalf("outbox position %d = %d, enrollment reported %d", i, ev.CommitPos, commitPositions[i])
		}
		if i > 0 && ev.CommitPos <= prev {
			t.Fatalf("outbox commit_pos not strictly increasing: %d <= %d", ev.CommitPos, prev)
		}
		prev = ev.CommitPos
	}
}

func testRollbackWritesNothing(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700006000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "rb-net",
		IPv4Prefix:       "100.64.60.0/24",
		IPv6ULAPrefix:    "fd12:3456:0060::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	beforeAudits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}

	// Failing audit validation (invalid JSON) must not create network or audit row.
	badNetID := mustNewID(t)
	badAudit := newAudit("network.create", "network", &badNetID, now+1)
	badAudit.MetadataJSON = "{not-json"
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        badNetID,
		Name:             "rb-fail",
		IPv4Prefix:       "100.64.61.0/24",
		IPv6ULAPrefix:    "fd12:3456:0061::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 1,
		Audit:            badAudit,
	}); err == nil {
		t.Fatal("CreateNetwork with invalid audit JSON succeeded")
	}

	if _, err := repo.GetNetwork(ctx, badNetID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rolled-back network lookup = %v, want ErrNotFound", err)
	}

	// Cancelled context must roll back cleanly.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := repo.CreateNetwork(cancelledCtx, store.CreateNetworkParams{
		NetworkID:        badNetID,
		Name:             "rb-cancel",
		IPv4Prefix:       "100.64.62.0/24",
		IPv6ULAPrefix:    "fd12:3456:0062::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 2,
		Audit:            newAudit("network.create", "network", &badNetID, now+2),
	}); err == nil {
		t.Fatal("CreateNetwork with cancelled context succeeded")
	}

	afterAudits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents after rollbacks: %v", err)
	}
	if len(afterAudits.Items) != len(beforeAudits.Items) {
		t.Fatalf("audit count changed across rollbacks: before=%d after=%d", len(beforeAudits.Items), len(afterAudits.Items))
	}
}

func testRetentionAndOutboxPruning(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700007000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "prune-net",
		IPv4Prefix:       "100.64.70.0/24",
		IPv6ULAPrefix:    "fd12:3456:0070::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randomBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	cid := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	res1, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("prune-1"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "p1",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now),
	})
	if err != nil {
		t.Fatalf("EnrollNode 1: %v", err)
	}
	res2, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("prune-2"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "p2",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 100,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+100),
	})
	if err != nil {
		t.Fatalf("EnrollNode 2: %v", err)
	}

	// Unknown active sequencer floor must defer pruning (ADR-061).
	if _, err := repo.PruneOutbox(ctx, store.PruneOutboxParams{
		CutoffUnix:           now + 200,
		Limit:                100,
		HasActiveSequencers:  true,
		ActiveFloorIsUnknown: true,
	}); !errors.Is(err, store.ErrPruneDeferred) {
		t.Fatalf("PruneOutbox unknown floor err = %v, want ErrPruneDeferred", err)
	}

	// Live sequencer referencing res1.CommitPos blocks deleting res1.CommitPos.
	floor := res1.CommitPos
	deleted, err := repo.PruneOutbox(ctx, store.PruneOutboxParams{
		CutoffUnix:          now + 200,
		Limit:               100,
		HasActiveSequencers: true,
		MinActiveCommitPos:  &floor,
	})
	if err != nil {
		t.Fatalf("PruneOutbox with floor: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("deleted %d rows at/above live floor, want 0", deleted)
	}

	// Safe prune below res2.CommitPos removes res1 without resetting commit_pos or policy_revision.
	deleted, err = repo.PruneOutbox(ctx, store.PruneOutboxParams{
		CutoffUnix:          now + 50,
		Limit:               100,
		HasActiveSequencers: false,
	})
	if err != nil {
		t.Fatalf("PruneOutbox safe: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}

	// Next commit_pos must be strictly greater than res2.CommitPos (AUTOINCREMENT never reuses deleted commit_pos).
	res3, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("prune-3"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "p3",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 200,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+200),
	})
	if err != nil {
		t.Fatalf("EnrollNode 3: %v", err)
	}
	if res3.CommitPos <= res2.CommitPos {
		t.Fatalf("commit_pos reused or non-monotonic after prune: got %d <= %d", res3.CommitPos, res2.CommitPos)
	}

	// Retry binding prune preserves referenced credential.
	prunedRetries, err := repo.PruneExpiredRetryBindings(ctx, now+50, 100)
	if err != nil {
		t.Fatalf("PruneExpiredRetryBindings: %v", err)
	}
	if prunedRetries != 1 {
		t.Fatalf("pruned retries = %d, want 1", prunedRetries)
	}
	if _, err := repo.GetPreAuthCredential(ctx, netID, cid); err != nil {
		t.Fatalf("referenced credential missing after retry prune: %v", err)
	}

	// Audit prune records its own audit event in the same TX.
	prunedAudits, err := repo.PruneAuditEvents(ctx, store.PruneAuditParams{
		CutoffUnix: now + 50,
		Limit:      100,
		Audit:      newAudit("audit.prune", "audit_events", nil, now+300),
	})
	if err != nil {
		t.Fatalf("PruneAuditEvents: %v", err)
	}
	if prunedAudits < 1 {
		t.Fatalf("prunedAudits = %d, want >= 1", prunedAudits)
	}
	remainingAudits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	foundPruneAudit := false
	for _, a := range remainingAudits.Items {
		if a.Action == "audit.prune" {
			foundPruneAudit = true
		}
	}
	if !foundPruneAudit {
		t.Fatal("PruneAuditEvents did not record audit.prune event")
	}
}

func testSecretFreeErrorsAndDiagnostics(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, _ := factory(t)
	defer func() { _ = repo.Close() }()

	canary := "SYNTHETIC_SECRET_" + "conformance_canary_value"
	pepper := randomBytes32(t)
	now := int64(1700008000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab21-net",
		IPv4Prefix:       "100.64.80.0/24",
		IPv6ULAPrefix:    "fd12:3456:0080::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	// Inject synthetic canary as presented pre-auth token on failing enroll path.
	_, enrollErr := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte(canary),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "canary-node",
		PresentedToken: []byte(canary),
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+1),
	})
	if enrollErr == nil {
		t.Fatal("expected enrollment failure")
	}
	if strings.Contains(enrollErr.Error(), canary) || bytes.Contains([]byte(enrollErr.Error()), []byte(canary)) {
		t.Fatal("returned error leaked synthetic canary")
	}
	scanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := diag.ScanForSecretPatterns(scanCtx, strings.NewReader(enrollErr.Error())); err != nil {
		t.Fatalf("diagnostic scanner flagged returned error: %v", err)
	}

	// Duplicate network error must not leak internal SQL keywords or table/column names.
	dupID := mustNewID(t)
	_, dupErr := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        dupID,
		Name:             "ab21-net",
		IPv4Prefix:       "100.64.81.0/24",
		IPv6ULAPrefix:    "fd12:3456:0081::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now + 2,
		Audit:            newAudit("network.create", "network", &dupID, now+2),
	})
	if dupErr == nil {
		t.Fatal("expected duplicate network error")
	}
	lower := strings.ToLower(dupErr.Error())
	for _, forbidden := range []string{"select ", "insert ", "sqlite", "unique constraint", "networks.name"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("repository error leaked SQL/driver detail %q: %v", forbidden, dupErr)
		}
	}
}

func testInstallationBootstrap(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, reopen := factory(t)
	defer func() { _ = repo.Close() }()

	if _, err := repo.GetInstallation(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("initial GetInstallation err = %v, want ErrNotFound", err)
	}

	now := int64(1700009000)

	// Invalid inputs must fail without writing bootstrap or audit state.
	if _, err := repo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: store.ID{},
		BootstrappedAt: now,
		Audit:          newAudit(store.AuditActionSystemBootstrap, "installation", nil, now),
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("zero InstallationID err = %v, want ErrInvalidInput", err)
	}

	instID := mustNewID(t)
	if _, err := repo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now,
		Audit:          newAudit("network.create", "installation", &instID, now),
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("wrong audit action err = %v, want ErrInvalidInput", err)
	}

	badAudit := newAudit(store.AuditActionSystemBootstrap, "installation", &instID, now)
	badAudit.MetadataJSON = "{invalid"
	if _, err := repo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now,
		Audit:          badAudit,
	}); !errors.Is(err, store.ErrInvalidInput) {
		t.Fatalf("invalid audit JSON err = %v, want ErrInvalidInput", err)
	}

	if _, err := repo.GetInstallation(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetInstallation after invalid attempts err = %v, want ErrNotFound", err)
	}

	// First bootstrap succeeds and writes system.bootstrap audit atomically.
	got, err := repo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: instID,
		BootstrappedAt: now,
		Audit: store.AuditInput{
			Actor:        "cli:zedhub-controller-admin",
			Action:       store.AuditActionSystemBootstrap,
			TargetType:   "installation",
			Outcome:      "success",
			MetadataJSON: `{"source":"conformance"}`,
			OccurredAt:   now,
		},
	})
	if err != nil {
		t.Fatalf("BootstrapInstallation: %v", err)
	}
	if got.InstallationID != instID || got.BootstrappedAt != now {
		t.Fatalf("unexpected Installation: got %+v, want id=%s ts=%d", got, instID, now)
	}

	readBack, err := repo.GetInstallation(ctx)
	if err != nil {
		t.Fatalf("GetInstallation: %v", err)
	}
	if readBack.InstallationID != instID || readBack.BootstrappedAt != now {
		t.Fatalf("GetInstallation mismatch: got %+v, want id=%s ts=%d", readBack, instID, now)
	}

	// Second bootstrap fails with ErrAlreadyBootstrapped without altering state or audit.
	secondID := mustNewID(t)
	if _, err := repo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
		InstallationID: secondID,
		BootstrappedAt: now + 10,
		Audit:          newAudit(store.AuditActionSystemBootstrap, "installation", &secondID, now+10),
	}); !errors.Is(err, store.ErrAlreadyBootstrapped) {
		t.Fatalf("second BootstrapInstallation err = %v, want ErrAlreadyBootstrapped", err)
	}

	// Survives close/reopen.
	_ = repo.Close()
	repo = reopen(t)
	defer func() { _ = repo.Close() }()

	afterReopen, err := repo.GetInstallation(ctx)
	if err != nil {
		t.Fatalf("GetInstallation after reopen: %v", err)
	}
	if afterReopen.InstallationID != instID || afterReopen.BootstrappedAt != now {
		t.Fatalf("Installation changed after reopen: got %+v, want id=%s ts=%d", afterReopen, instID, now)
	}

	audits, err := repo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditEvents: %v", err)
	}
	bootstrapAudits := 0
	for _, a := range audits.Items {
		if a.Action == store.AuditActionSystemBootstrap {
			bootstrapAudits++
			if a.NetworkID != nil {
				t.Fatalf("system.bootstrap audit must have nil NetworkID, got %v", *a.NetworkID)
			}
			if a.TargetType != "installation" {
				t.Fatalf("system.bootstrap TargetType = %q, want installation", a.TargetType)
			}
			if !bytes.Equal(a.TargetID, instID.Bytes()) {
				t.Fatalf("system.bootstrap TargetID mismatch")
			}
		}
	}
	if bootstrapAudits != 1 {
		t.Fatalf("system.bootstrap audit count = %d, want 1", bootstrapAudits)
	}

	// Concurrent bootstrap attempts against a fresh repository allow exactly one winner.
	freshRepo, _ := factory(t)
	defer func() { _ = freshRepo.Close() }()

	const racers = 8
	var wins atomic.Int32
	var alreadyErrs atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := mustNewID(t)
			ts := now + int64(idx) + 100
			<-start
			_, bErr := freshRepo.BootstrapInstallation(ctx, store.BootstrapInstallationParams{
				InstallationID: id,
				BootstrappedAt: ts,
				Audit:          newAudit(store.AuditActionSystemBootstrap, "installation", &id, ts),
			})
			switch {
			case bErr == nil:
				wins.Add(1)
			case errors.Is(bErr, store.ErrAlreadyBootstrapped):
				alreadyErrs.Add(1)
			default:
				t.Errorf("unexpected concurrent bootstrap error: %v", bErr)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || alreadyErrs.Load() != racers-1 {
		t.Fatalf("concurrent bootstrap wins=%d alreadyErrs=%d, want 1 and %d", wins.Load(), alreadyErrs.Load(), racers-1)
	}
	freshAudits, err := freshRepo.ListAuditEvents(ctx, nil, store.PageRequest{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditEvents fresh: %v", err)
	}
	if len(freshAudits.Items) != 1 || freshAudits.Items[0].Action != store.AuditActionSystemBootstrap {
		t.Fatalf("expected exactly 1 system.bootstrap audit on fresh repo, got %+v", freshAudits.Items)
	}
}

func testNodeEndpointAndGlobalOutbox(t *testing.T, factory Factory) {
	ctx := context.Background()
	repo, reopen := factory(t)
	defer func() { _ = repo.Close() }()

	now := int64(1700010000)
	netID := mustNewID(t)
	if _, err := repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ep-net",
		IPv4Prefix:       "100.64.90.0/24",
		IPv6ULAPrefix:    "fd12:3456:0090::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            newAudit("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := randomBytes32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	cid := mustNewID(t)
	if _, err := repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    cid,
		NetworkID:       netID,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           newAudit("preauth_key.create", "preauth_credential", &cid, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	resA, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ep-a"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "ep-a",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 1,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+1),
	})
	if err != nil {
		t.Fatal(err)
	}
	resB, err := repo.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ep-b"),
		MachinePubKey:  randomBytes32(t),
		NodePubKey:     randomBytes32(t),
		NodeName:       "ep-b",
		PresentedToken: tok,
		Pepper:         pepper,
		AllocateIPs:    sequentialAllocator(2),
		NowUnix:        now + 2,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          newAudit("node.enroll", "node", nil, now+2),
	})
	if err != nil {
		t.Fatal(err)
	}

	nodeA := resA.Node.Node.NodeID
	nodeB := resB.Node.Node.NodeID

	// Reject invalid endpoints before mutation.
	for _, badEP := range []string{"not-an-ip", "198.51.100.1:0", "0.0.0.0:51820", "[fe80::1%eth0]:51820", "[::ffff:198.51.100.1]:51820"} {
		if _, err := repo.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
			NetworkID: netID,
			NodeID:    nodeA,
			Endpoint:  badEP,
			NowUnix:   now + 3,
			Audit:     newAudit("node.endpoint.set", "node", &nodeA, now+3),
		}); !errors.Is(err, store.ErrInvalidInput) {
			t.Fatalf("SetNodeEndpoint(%q) err = %v, want ErrInvalidInput", badEP, err)
		}
	}

	// Set valid endpoint on A, verify policy_revision + outbox + persistence across reopen.
	updatedA, err := repo.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
		NetworkID: netID,
		NodeID:    nodeA,
		Endpoint:  "198.51.100.10:51820",
		NowUnix:   now + 4,
		Audit:     newAudit("node.endpoint.set", "node", &nodeA, now+4),
	})
	if err != nil {
		t.Fatalf("SetNodeEndpoint: %v", err)
	}
	if updatedA.Node.Endpoint != "198.51.100.10:51820" {
		t.Fatalf("Endpoint = %q, want 198.51.100.10:51820", updatedA.Node.Endpoint)
	}

	// ADR-091: endpoint is disclosed only under an existing grant.
	snapBNoGrant, err := repo.ReadNetworkSnapshotForNode(ctx, netID, nodeB)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapBNoGrant.Peers) != 0 {
		t.Fatalf("node B without grant saw %d peers, want 0", len(snapBNoGrant.Peers))
	}

	gid := mustNewID(t)
	if _, err := repo.CreateEchoGrant(ctx, store.CreateEchoGrantParams{
		GrantID:      gid,
		NetworkID:    netID,
		SourceNodeID: nodeA,
		DestNodeID:   nodeB,
		CreatedAt:    now + 5,
		CreatedBy:    "cli:zedhub-controller-admin",
		Audit:        newAudit("grant.create", "echo_grant", &gid, now+5),
	}); err != nil {
		t.Fatal(err)
	}
	snapBWithGrant, err := repo.ReadNetworkSnapshotForNode(ctx, netID, nodeB)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapBWithGrant.Peers) != 1 || snapBWithGrant.Peers[0].Node.Endpoint != "198.51.100.10:51820" {
		t.Fatalf("snapBWithGrant peers = %+v, want endpoint 198.51.100.10:51820", snapBWithGrant.Peers)
	}

	// Global outbox query returns strictly monotonic events across all mutations.
	latestPos, err := repo.LatestOutboxCommitPos(ctx)
	if err != nil || latestPos <= 0 {
		t.Fatalf("LatestOutboxCommitPos = %d, err=%v", latestPos, err)
	}
	events, err := repo.ListOutboxEventsAfter(ctx, 0, 50)
	if err != nil || len(events) < 4 {
		t.Fatalf("ListOutboxEventsAfter len=%d err=%v", len(events), err)
	}

	// Survives close/reopen, then clear endpoint.
	_ = repo.Close()
	repo = reopen(t)
	defer func() { _ = repo.Close() }()

	gotA, err := repo.GetNode(ctx, netID, nodeA)
	if err != nil || gotA.Node.Endpoint != "198.51.100.10:51820" {
		t.Fatalf("GetNode after reopen: got=%+v err=%v", gotA, err)
	}
	clearedA, err := repo.SetNodeEndpoint(ctx, store.SetNodeEndpointParams{
		NetworkID: netID,
		NodeID:    nodeA,
		Endpoint:  "",
		NowUnix:   now + 6,
		Audit:     newAudit("node.endpoint.clear", "node", &nodeA, now+6),
	})
	if err != nil || clearedA.Node.Endpoint != "" {
		t.Fatalf("clear endpoint: got=%+v err=%v", clearedA, err)
	}
}
