package sqlite_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// AB-13: a positive key lifetime must not wrap into an already-expired key.
func TestEnrollNodeKeyExpiryBounds(t *testing.T) {
	for _, overflow := range []bool{false, true} {
		name := "largest-representable-expiry"
		if overflow {
			name = "overflow-rejected-atomically"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, netID, now := openNodeNameTestStore(t)
			token := createNodeNameTestCredential(t, s, netID, now)
			params := makeNodeNameEnrollmentParams(t, netID, token, "expiry-boundary", 1, now+1)
			lifetime := int64(math.MaxInt64) - params.NowUnix
			if overflow {
				lifetime++
			}
			if _, err := s.UpdateNetwork(ctx, store.UpdateNetworkParams{
				NetworkID: netID, Name: "node-name-net", IPv4Prefix: "100.64.20.0/24",
				NodeKeyLifetimeS: lifetime, NowUnix: now,
				Audit: testAudit("network.update", "network", &netID, now),
			}); err != nil {
				t.Fatalf("UpdateNetwork: %v", err)
			}
			auditsBefore, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
			if err != nil {
				t.Fatalf("ListAuditEvents before: %v", err)
			}
			result, err := s.EnrollNode(ctx, params)
			if !overflow {
				if err != nil {
					t.Fatalf("EnrollNode boundary: %v", err)
				}
				if result.Node.ActiveKey.ExpiresAt != math.MaxInt64 {
					t.Fatalf("expires_at = %d, want MaxInt64", result.Node.ActiveKey.ExpiresAt)
				}
				return
			}
			if !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("EnrollNode overflow error = %v, want ErrInvalidInput", err)
			}
			counts, err := s.CountNetworkNodes(ctx, netID)
			if err != nil || counts.Total != 0 {
				t.Fatalf("nodes after rejected enrollment = %d, err = %v", counts.Total, err)
			}
			credentials, err := s.ListPreAuthCredentials(ctx, netID, store.PageRequest{})
			if err != nil {
				t.Fatalf("ListPreAuthCredentials: %v", err)
			}
			if len(credentials.Items) != 1 || credentials.Items[0].UseCount != 0 || credentials.Items[0].ConsumedAt != nil {
				t.Fatal("rejected enrollment consumed the credential")
			}
			network, err := s.GetNetwork(ctx, netID)
			if err != nil || network.PolicyRevision != 0 {
				t.Fatalf("policy revision changed after rejected enrollment: err = %v", err)
			}
			outbox, err := s.ListOutboxAfter(ctx, netID, 0, 100)
			if err != nil || len(outbox) != 0 {
				t.Fatalf("outbox after rejected enrollment = %d events, err = %v", len(outbox), err)
			}
			auditsAfter, err := s.ListAuditEvents(ctx, &netID, store.PageRequest{})
			if err != nil {
				t.Fatalf("ListAuditEvents after: %v", err)
			}
			if len(auditsAfter.Items) != len(auditsBefore.Items) {
				t.Fatal("rejected enrollment committed an audit event")
			}
			var allocations, retries int
			if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT COUNT(*) FROM address_allocations`).Scan(&allocations); err != nil {
				t.Fatalf("count allocations: %v", err)
			}
			if err := s.RawDBForTesting().QueryRowContext(ctx, `SELECT COUNT(*) FROM enrollment_retry_bindings`).Scan(&retries); err != nil {
				t.Fatalf("count retry bindings: %v", err)
			}
			if allocations != 0 || retries != 0 {
				t.Fatalf("rejected enrollment left allocations=%d retries=%d", allocations, retries)
			}
		})
	}
}
