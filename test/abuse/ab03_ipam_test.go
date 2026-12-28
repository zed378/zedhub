package abuse

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
)

func TestAB03_IPAM_ConcurrentLowestFreeAndNoReuseAfterRemoval(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)
	now := int64(1700080000)

	netID := newID(t)
	ula, err := ipam.GenerateULA48(nil)
	if err != nil {
		t.Fatalf("GenerateULA48: %v", err)
	}
	// /26 has 62 usable IPv4 addresses (.1 .. .62); .0 and .63 are reserved (ADR-077).
	const ipv4Prefix = "100.64.80.0/26"
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab03-ipam-net",
		IPv4Prefix:       ipv4Prefix,
		IPv6ULAPrefix:    ula,
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            auditFor(store.AuditActionNetworkCreate, "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := random32(t)
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	salt, tag, ver, _ := store.NewPreAuthVerifierMaterial(pepper, tok)
	credID := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        ver,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	// Enroll 20 nodes concurrently using ipam.AllocateLowestFree; verify zero duplicates.
	const concurrentJoins = 20
	results := make(chan store.EnrollResult, concurrentJoins)
	errs := make(chan error, concurrentJoins)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < concurrentJoins; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, eErr := s.EnrollNode(ctx, store.EnrollNodeParams{
				NetworkID:      netID,
				ClientOpID:     []byte(fmt.Sprintf("ab03-join-%d", idx)),
				MachinePubKey:  random32(t),
				NodePubKey:     random32(t),
				NodeName:       fmt.Sprintf("node-%d", idx),
				PresentedToken: tok,
				Pepper:         pepper,
				AllocateIPs:    ipam.AllocateLowestFree,
				NowUnix:        now + 1,
				RetryRetention: store.DefaultRetryRetentionSeconds,
				Audit:          auditFor("node.enroll", "node", nil, now+1),
			})
			if eErr != nil {
				errs <- eErr
				return
			}
			results <- *res
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)
	for eErr := range errs {
		t.Fatalf("concurrent EnrollNode failed: %v", eErr)
	}

	seen4 := make(map[[4]byte]bool)
	seen6 := make(map[[16]byte]bool)
	var firstNode store.NodeRecord
	for res := range results {
		ip4 := res.Node.Allocation.IPv4
		ip6 := res.Node.Allocation.IPv6
		if seen4[ip4] || seen6[ip6] {
			t.Fatalf("duplicate allocation observed: v4=%v v6=%v", ip4, ip6)
		}
		seen4[ip4] = true
		seen6[ip6] = true
		if ip4 == [4]byte{100, 64, 80, 1} {
			firstNode = res.Node
		}
	}
	if !seen4[[4]byte{100, 64, 80, 1}] {
		t.Fatal("lowest eligible IPv4 .1 was not allocated")
	}

	// Remove the .1 node; its addresses remain retained and MUST NOT be reused (ADR-031).
	if _, err := s.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: netID,
		NodeID:    firstNode.Node.NodeID,
		ToState:   store.NodeStateRemoved,
		NowUnix:   now + 2,
		Audit:     auditFor("node.remove", "node", &firstNode.Node.NodeID, now+2),
	}); err != nil {
		t.Fatalf("TransitionNodeState removed: %v", err)
	}

	// Enroll remaining 42 nodes (total 62 = .1 .. .62).
	for i := concurrentJoins; i < 62; i++ {
		res, eErr := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID:      netID,
			ClientOpID:     []byte(fmt.Sprintf("ab03-fill-%d", i)),
			MachinePubKey:  random32(t),
			NodePubKey:     random32(t),
			NodeName:       fmt.Sprintf("node-%d", i),
			PresentedToken: tok,
			Pepper:         pepper,
			AllocateIPs:    ipam.AllocateLowestFree,
			NowUnix:        now + 3,
			RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit:          auditFor("node.enroll", "node", nil, now+3),
		})
		if eErr != nil {
			t.Fatalf("fill EnrollNode(%d): %v", i, eErr)
		}
		if res.Node.Allocation.IPv4 == firstNode.Allocation.IPv4 || res.Node.Allocation.IPv6 == firstNode.Allocation.IPv6 {
			t.Fatalf("reused removed node address: %+v", res.Node.Allocation)
		}
		if binary.BigEndian.Uint64(res.Node.Allocation.IPv6[8:16]) < ipam.IPv6FirstHostOffset {
			t.Fatalf("allocated reserved IPv6 offset < 0x10000: %s", netip.AddrFrom16(res.Node.Allocation.IPv6))
		}
	}

	// 63rd enrollment must fail with ErrPoolExhausted without partial enrollment or consuming a single-use key.
	suTok := make([]byte, 32)
	_, _ = rand.Read(suTok)
	suSalt, suTag, suVer, _ := store.NewPreAuthVerifierMaterial(pepper, suTok)
	suID := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    suID,
		NetworkID:       netID,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            suSalt,
		LookupTag:       suTag,
		Verifier:        suVer,
		Reusable:        false,
		CreatedAt:       now + 4,
		ExpiresAt:       now + 3600,
		CreatedBy:       "host command: test",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &suID, now+4),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential single-use: %v", err)
	}

	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ab03-exhausted"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "overflow-node",
		PresentedToken: suTok,
		Pepper:         pepper,
		AllocateIPs:    ipam.AllocateLowestFree,
		NowUnix:        now + 5,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+5),
	}); !errors.Is(err, store.ErrPoolExhausted) {
		t.Fatalf("exhausted pool EnrollNode err = %v, want ErrPoolExhausted", err)
	}

	credAfter, err := s.GetPreAuthCredential(ctx, netID, suID)
	if err != nil {
		t.Fatalf("GetPreAuthCredential: %v", err)
	}
	if credAfter.ConsumedAt != nil || credAfter.UseCount != 0 {
		t.Fatalf("single-use credential consumed despite pool exhaustion: %+v", credAfter)
	}
}
