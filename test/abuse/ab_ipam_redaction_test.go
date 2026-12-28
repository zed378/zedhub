package abuse

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
	"github.com/zed378/zedhub/internal/diag"
)

// AB-21: exercise real allocation failures and SQLite constraints, without
// printing the synthetic credential even when the assertion fails (P1-04 §20).
func TestAB21_IPAM_AllocationFailureDiagnostics(t *testing.T) {
	ctx := context.Background()
	canary := "SYNTHETIC_SECRET_" + "ipam_allocation"
	check := func(label string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: wrong error classification", label)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("%s: error disclosed synthetic credential", label)
		}
		for _, internal := range []string{"UNIQUE constraint", "address_allocations", "INSERT INTO", ".db"} {
			if strings.Contains(err.Error(), internal) {
				t.Fatalf("%s: error disclosed storage internals", label)
			}
		}
		if diag.ScanForSecretPatterns(context.Background(), strings.NewReader(err.Error())) != nil {
			t.Fatalf("%s: diagnostic secret scan failed", label)
		}
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) {
			v4, v6 := "100.64.90.0/26", "fd12:3456:789a::/48"
			want := ipam.ErrInvalidIPv4Prefix
			if family == "ipv4" {
				v4 = canary
			} else {
				v6 = canary
				want = ipam.ErrInvalidIPv6Prefix
			}
			a4, a6, err := ipam.AllocateLowestFree(v4, v6, nil, nil)
			check(family, err, want)
			if a4 != [4]byte{} || a6 != [16]byte{} {
				t.Fatal("invalid prefix returned an allocation")
			}
		})
	}

	s, err := sqlite.Open(ctx, sqlite.Config{Path: filepath.Join(t.TempDir(), canary+".db")})
	if err != nil {
		t.Fatal("open test repository failed")
	}
	t.Cleanup(func() { _ = s.Close() })
	id := func() store.ID {
		t.Helper()
		v, idErr := store.NewID()
		if idErr != nil {
			t.Fatal("generate ID failed")
		}
		return v
	}
	const now = int64(1700090000)
	audit := func(action, target string) store.AuditInput {
		return store.AuditInput{Actor: "cli:zedhub-controller-admin", Action: action,
			TargetType: target, Outcome: "success", MetadataJSON: `{}`, OccurredAt: now}
	}
	netID, credID := id(), id()
	_, err = s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: netID, Name: "ab21-ipam", IPv4Prefix: "100.64.90.0/26",
		IPv6ULAPrefix: "fd12:3456:789a::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
		Audit: audit("network.create", "network"),
	})
	if err != nil {
		t.Fatal("create network failed")
	}
	var pepper [32]byte
	if _, err = rand.Read(pepper[:]); err != nil {
		t.Fatal("generate verifier pepper failed")
	}
	token := []byte(canary)
	t.Cleanup(func() { clear(token); clear(pepper[:]) })
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
	if err != nil {
		t.Fatal("create verifier material failed")
	}
	_, err = s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID: credID, NetworkID: netID, VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt: salt, LookupTag: tag, Verifier: verifier, Reusable: true,
		CreatedAt: now, ExpiresAt: now + 3600, CreatedBy: "host command: test",
		Audit: audit("preauth_key.create", "preauth_credential"),
	})
	if err != nil {
		t.Fatal("create credential failed")
	}
	enroll := func(n byte, allocator store.IPAllocator) error {
		var machine, node [32]byte
		machine[0], node[0] = n, n
		_, e := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: netID, ClientOpID: []byte(fmt.Sprintf("attempt-%d", n)),
			MachinePubKey: machine, NodePubKey: node, NodeName: fmt.Sprintf("node-%d", n),
			PresentedToken: token, Pepper: pepper, AllocateIPs: allocator,
			NowUnix: now + 1, RetryRetention: store.DefaultRetryRetentionSeconds,
			Audit: audit("node.enroll", "node"),
		})
		return e
	}
	// Fill the real /26, then induce exhaustion with the credential still in scope.
	for n := byte(1); n <= 62; n++ {
		if enroll(n, ipam.AllocateLowestFree) != nil {
			t.Fatal("fill pool failed")
		}
	}
	check("exhaustion", enroll(63, ipam.AllocateLowestFree), store.ErrPoolExhausted)
	// A faulty allocator returning an existing pair must hit the real UNIQUE
	// constraint; sanitization must remove SQL details and the canary DB path.
	duplicate := func(v4, v6 string, _ [][4]byte, _ [][16]byte) ([4]byte, [16]byte, error) {
		return ipam.AllocateLowestFree(v4, v6, nil, nil)
	}
	check("constraint", enroll(64, duplicate), store.ErrConflict)
	cred, err := s.GetPreAuthCredential(ctx, netID, credID)
	if err != nil || cred.UseCount != 62 {
		t.Fatal("failed allocation changed credential consumption")
	}
	events, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal("read audit events failed")
	}
	raw, err := json.Marshal(events)
	if err != nil || strings.Contains(string(raw), canary) || diag.ScanForSecretPatterns(context.Background(), strings.NewReader(string(raw))) != nil {
		t.Fatal("audit diagnostics failed redaction check")
	}
	if strings.Count(string(raw), "node.enroll") != 62 {
		t.Fatal("failed allocation changed enrollment audit count")
	}
}
