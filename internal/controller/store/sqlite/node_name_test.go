package sqlite_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

func openNodeNameTestStore(t *testing.T) (*sqlite.Store, store.ID, int64) {
	t.Helper()
	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), "controller.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	now := int64(1700000000)
	netID := mustID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: netID, Name: "node-name-net", IPv4Prefix: "100.64.20.0/24",
		IPv6ULAPrefix: "fd12:3456:20::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
		Audit: testAudit("network.create", "network", &netID, now),
	}); err != nil {
		_ = s.Close()
		t.Fatalf("CreateNetwork: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, netID, now
}

func createNodeNameTestCredential(t *testing.T, s *sqlite.Store, netID store.ID, now int64) []byte {
	t.Helper()
	_, token, err := createTaggedCredential(t, s, netID, now)
	if err != nil {
		t.Fatalf("CreatePreAuthCredential: %v", err)
	}
	return token
}

func createTaggedCredential(t *testing.T, s *sqlite.Store, netID store.ID, now int64, tags ...store.ID) (store.ID, []byte, error) {
	t.Helper()
	pepper := [32]byte{1, 2, 3, 4}
	token := randBytes32(t)
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token[:])
	if err != nil {
		t.Fatalf("NewPreAuthVerifierMaterial: %v", err)
	}
	credID := mustID(t)
	_, err = s.CreatePreAuthCredential(context.Background(), store.CreatePreAuthCredentialParams{
		CredentialID: credID, NetworkID: netID, VerifierVersion: 1, Salt: salt,
		LookupTag: tag, Verifier: verifier, CreatedAt: now, ExpiresAt: now + 3600,
		CreatedBy: "test", TagIDs: tags, Audit: testAudit("preauth_key.create", "preauth_credential", &credID, now),
	})
	return credID, token[:], err
}

func makeNodeNameEnrollmentParams(t *testing.T, netID store.ID, token []byte, name string, serial byte, now int64) store.EnrollNodeParams {
	t.Helper()
	return store.EnrollNodeParams{
		NetworkID: netID, ClientOpID: []byte{'n', serial}, MachinePubKey: randBytes32(t),
		NodePubKey: randBytes32(t), NodeName: name, PresentedToken: token,
		Pepper: [32]byte{1, 2, 3, 4}, AllocateIPs: ipam.AllocateLowestFree, NowUnix: now,
		RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit:          store.AuditInput{Actor: "test", Action: "node.enroll", TargetType: "node", Outcome: "success", MetadataJSON: "{}", OccurredAt: now},
	}
}

func TestEnrollNodeSuffixesCollidingAutomaticNames(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	firstToken := createNodeNameTestCredential(t, s, netID, now)
	secondToken := createNodeNameTestCredential(t, s, netID, now)
	firstParams := makeNodeNameEnrollmentParams(t, netID, firstToken, "node-001122334455", 1, now+1)
	secondParams := makeNodeNameEnrollmentParams(t, netID, secondToken, "node-001122334455", 2, now+2)
	first, err := s.EnrollNode(ctx, firstParams)
	if err != nil {
		t.Fatalf("first EnrollNode: %v", err)
	}
	second, err := s.EnrollNode(ctx, secondParams)
	if err != nil {
		t.Fatalf("second EnrollNode: %v", err)
	}
	if first.Node.Node.Name != "node-001122334455" || second.Node.Node.Name != "node-001122334455-2" {
		t.Fatalf("assigned names = %q, %q; want base and -2 suffix", first.Node.Node.Name, second.Node.Node.Name)
	}
}

func TestRenameNodeRejectsNameAlreadyUsedInNetwork(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	firstToken := createNodeNameTestCredential(t, s, netID, now)
	secondToken := createNodeNameTestCredential(t, s, netID, now)
	first, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, firstToken, "first", 1, now+1))
	if err != nil {
		t.Fatalf("first EnrollNode: %v", err)
	}
	second, err := s.EnrollNode(ctx, makeNodeNameEnrollmentParams(t, netID, secondToken, "taken", 2, now+2))
	if err != nil {
		t.Fatalf("second EnrollNode: %v", err)
	}
	firstID := first.Node.Node.NodeID
	if _, err := s.RenameNode(ctx, store.RenameNodeParams{
		NetworkID: netID, NodeID: firstID, Name: "taken", NowUnix: now + 3,
		Audit: testAudit("node.rename", "node", &firstID, now+3),
	}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("RenameNode conflict = %v, want ErrConflict", err)
	}
	got, err := s.GetNode(ctx, netID, firstID)
	if err != nil || got.Node.Name != "first" || second.Node.Node.Name != "taken" {
		t.Fatalf("names after rejected rename: first=%q second=%q err=%v", got.Node.Name, second.Node.Node.Name, err)
	}
}

func TestConcurrentEnrollmentsSuffixCollidingNames(t *testing.T) {
	ctx := context.Background()
	s, netID, now := openNodeNameTestStore(t)
	firstToken := createNodeNameTestCredential(t, s, netID, now)
	secondToken := createNodeNameTestCredential(t, s, netID, now)
	params := []store.EnrollNodeParams{
		makeNodeNameEnrollmentParams(t, netID, firstToken, "node-concurrent", 1, now+1),
		makeNodeNameEnrollmentParams(t, netID, secondToken, "node-concurrent", 2, now+2),
	}
	var wg sync.WaitGroup
	results := make([]*store.EnrollResult, len(params))
	errs := make([]error, len(params))
	for i := range params {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = s.EnrollNode(ctx, params[i])
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnrollNode[%d]: %v", i, err)
		}
	}
	if results[0].Node.Node.Name == results[1].Node.Node.Name {
		t.Fatalf("concurrent enrollments got duplicate name %q", results[0].Node.Node.Name)
	}
	if results[0].Node.Node.Name != "node-concurrent" && results[1].Node.Node.Name != "node-concurrent" {
		t.Fatalf("neither enrollment retained base name: %q, %q", results[0].Node.Node.Name, results[1].Node.Node.Name)
	}
}
