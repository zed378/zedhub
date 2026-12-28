package abuse

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func openTestSQLiteStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = s.Close()
	})
	return s
}

func random32(t *testing.T) [32]byte {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func newID(t *testing.T) store.ID {
	t.Helper()
	id, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID: %v", err)
	}
	return id
}

func auditFor(action, targetType string, targetID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "cli:zedhub-controller-admin",
		Action:       action,
		TargetType:   targetType,
		TargetID:     targetID,
		Outcome:      "success",
		MetadataJSON: `{}`,
		OccurredAt:   now,
	}
}

func TestAB01_PreAuthSingleUseRaceAndReplay(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)

	now := int64(1700010000)
	netID := newID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab01-net",
		IPv4Prefix:       "100.64.100.0/24",
		IPv6ULAPrefix:    "fd12:3456:0100::/48",
		NodeKeyLifetimeS: 86400,
		NowUnix:          now,
		Audit:            auditFor("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	pepper := random32(t)
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatalf("rand token: %v", err)
	}
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial: %v", err)
	}
	credID := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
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
		Audit:           auditFor("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	const racers = 16
	var wins atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip4 := [4]byte{100, 64, 100, byte(10 + idx)}
			var ip6 [16]byte
			ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, byte(10+idx)
			<-start
			_, enrollErr := s.EnrollNode(ctx, store.EnrollNodeParams{
				NetworkID:      netID,
				ClientOpID:     []byte(fmt.Sprintf("ab01-race-%d", idx)),
				MachinePubKey:  random32(t),
				NodePubKey:     random32(t),
				NodeName:       fmt.Sprintf("racer-%d", idx),
				PresentedToken: token,
				Pepper:         pepper,
				StaticIPv4:     &ip4,
				StaticIPv6:     &ip6,
				NowUnix:        now + 5,
				RetryRetention: store.DefaultRetryRetentionSeconds,
				Audit:          auditFor("node.enroll", "node", nil, now+5),
			})
			if enrollErr == nil {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 single-use win, got %d", wins.Load())
	}

	// Second distinct enrollment after consumption must fail closed.
	ip4 := [4]byte{100, 64, 100, 200}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, 200
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      netID,
		ClientOpID:     []byte("ab01-second-use"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "late-attacker",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 10,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+10),
	}); !errors.Is(err, store.ErrCredentialConsumed) {
		t.Fatalf("second distinct use err = %v, want ErrCredentialConsumed", err)
	}
}

func TestAB01_PreAuthExpiryRevocationWrongNetworkAndApproval(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)

	now := int64(1700011000)
	net1 := newID(t)
	net2 := newID(t)
	approvalNet := newID(t)

	for i, cfg := range []struct {
		id       store.ID
		name     string
		approval bool
	}{
		{net1, "ab01-n1", false},
		{net2, "ab01-n2", false},
		{approvalNet, "ab01-approval", true},
	} {
		if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID:        cfg.id,
			Name:             cfg.name,
			IPv4Prefix:       fmt.Sprintf("100.64.%d.0/24", 110+i),
			IPv6ULAPrefix:    fmt.Sprintf("fd12:3456:%04x::/48", 110+i),
			RequireApproval:  cfg.approval,
			NodeKeyLifetimeS: 86400,
			NowUnix:          now,
			Audit:            auditFor("network.create", "network", &cfg.id, now),
		}); err != nil {
			t.Fatalf("CreateNetwork(%s): %v", cfg.name, err)
		}
	}

	pepper := random32(t)
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	salt, tag, verifier, _ := store.NewPreAuthVerifierMaterial(pepper, token)
	credID := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    credID,
		NetworkID:       net1,
		VerifierVersion: 1,
		Salt:            salt,
		LookupTag:       tag,
		Verifier:        verifier,
		Reusable:        true,
		CreatedAt:       now,
		ExpiresAt:       now + 100,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &credID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}

	ip4 := [4]byte{100, 64, 110, 5}
	var ip6 [16]byte
	ip6[0], ip6[1], ip6[15] = 0xfd, 0x12, 5

	// Wrong network rejected.
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      net2,
		ClientOpID:     []byte("ab01-wrong-net"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "wrong-net",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 10,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+10),
	}); !errors.Is(err, store.ErrInvalidCredential) {
		t.Fatalf("wrong network enroll err = %v, want ErrInvalidCredential", err)
	}

	// Expired key rejected.
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      net1,
		ClientOpID:     []byte("ab01-expired"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "expired",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 100,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+100),
	}); !errors.Is(err, store.ErrCredentialExpired) {
		t.Fatalf("expired key enroll err = %v, want ErrCredentialExpired", err)
	}

	// Approval-required network fails closed in P1 with a credential scoped to
	// approvalNet itself (AB-01, ADR-032), rather than a credential from net1.
	approvalToken := make([]byte, 32)
	if _, err := rand.Read(approvalToken); err != nil {
		t.Fatalf("rand approval token: %v", err)
	}
	appSalt, appTag, appVerifier, err := store.NewPreAuthVerifierMaterial(pepper, approvalToken)
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial(approval): %v", err)
	}
	appCredID := newID(t)
	if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID:    appCredID,
		NetworkID:       approvalNet,
		VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt:            appSalt,
		LookupTag:       appTag,
		Verifier:        appVerifier,
		Reusable:        false,
		CreatedAt:       now,
		ExpiresAt:       now + 100,
		CreatedBy:       "cli:zedhub-controller-admin",
		Audit:           auditFor("preauth_key.create", "preauth_credential", &appCredID, now),
	}); err != nil {
		t.Fatalf("CreatePreAuthCredential(approvalNet): %v", err)
	}
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      approvalNet,
		ClientOpID:     []byte("ab01-approval"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "approval-node",
		PresentedToken: approvalToken,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 10,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+10),
	}); !errors.Is(err, store.ErrApprovalUnsupported) {
		t.Fatalf("approval-required network err = %v, want ErrApprovalUnsupported", err)
	}
	appCred, err := s.GetPreAuthCredential(ctx, approvalNet, appCredID)
	if err != nil {
		t.Fatalf("GetPreAuthCredential(approvalNet): %v", err)
	}
	if appCred.UseCount != 0 || appCred.ConsumedAt != nil {
		t.Fatalf("approval-required network consumed credential: use_count=%d consumed_at=%v", appCred.UseCount, appCred.ConsumedAt)
	}
	appNodes, err := s.ListNodes(ctx, approvalNet, store.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("ListNodes(approvalNet): %v", err)
	}
	if len(appNodes.Items) != 0 {
		t.Fatalf("approval-required network created %d node(s), want 0", len(appNodes.Items))
	}

	// Revoked key rejected.
	if _, err := s.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID:    net1,
		CredentialID: credID,
		RevokedAt:    now + 20,
		Audit:        auditFor("preauth_key.revoke", "preauth_credential", &credID, now+20),
	}); err != nil {
		t.Fatalf("RevokePreAuthCredential: %v", err)
	}
	if _, err := s.EnrollNode(ctx, store.EnrollNodeParams{
		NetworkID:      net1,
		ClientOpID:     []byte("ab01-revoked"),
		MachinePubKey:  random32(t),
		NodePubKey:     random32(t),
		NodeName:       "revoked",
		PresentedToken: token,
		Pepper:         pepper,
		StaticIPv4:     &ip4,
		StaticIPv6:     &ip6,
		NowUnix:        now + 30,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          auditFor("node.enroll", "node", nil, now+30),
	}); !errors.Is(err, store.ErrCredentialRevoked) {
		t.Fatalf("revoked key enroll err = %v, want ErrCredentialRevoked", err)
	}
}
