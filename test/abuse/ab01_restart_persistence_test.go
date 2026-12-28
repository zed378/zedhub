package abuse

import (
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func restartEnrollment(t *testing.T, p store.EnrollNodeParams, name string, now int64) store.EnrollNodeParams {
	t.Helper()
	p.ClientOpID = []byte("restart-" + name)
	p.NodeName = name
	p.MachinePubKey, p.NodePubKey = random32(t), random32(t)
	p.NowUnix = now
	p.Audit = auditFor("node.enroll", "node", nil, now)
	return p
}

func TestAB01_DistinctEnrollmentRefusedAfterReopen(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"consumed", store.ErrCredentialConsumed},
		{"revoked", store.ErrCredentialRevoked},
		{"expired", store.ErrCredentialExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newP10105Fixture(t)
			now := f.params.NowUnix
			switch tc.want {
			case store.ErrCredentialConsumed:
				if _, err := f.repo.EnrollNode(ctx, f.params); err != nil {
					t.Fatal(err)
				}
			case store.ErrCredentialRevoked:
				if _, err := f.repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
					NetworkID: f.params.NetworkID, CredentialID: f.credID, RevokedAt: now,
					Audit: auditFor("preauth_key.revoke", "preauth_credential", &f.credID, now),
				}); err != nil {
					t.Fatal(err)
				}
			case store.ErrCredentialExpired:
				cred, err := f.repo.GetPreAuthCredential(ctx, f.params.NetworkID, f.credID)
				if err != nil {
					t.Fatal(err)
				}
				now = cred.ExpiresAt
			}
			f.reopen(t)
			p := restartEnrollment(t, f.params, tc.name, now+1)
			if _, err := f.repo.EnrollNode(ctx, p); !errors.Is(err, tc.want) {
				t.Fatalf("distinct enrollment after reopen got %v, want %v", err, tc.want)
			}
		})
	}
}

func restartReusableKey(t *testing.T, f *p10105Fixture, now, expiry int64) store.ID {
	t.Helper()
	token := random32(t)
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(f.params.Pepper, token[:])
	if err != nil {
		t.Fatal(err)
	}
	id := newID(t)
	if _, err := f.repo.CreatePreAuthCredential(t.Context(), store.CreatePreAuthCredentialParams{
		CredentialID: id, NetworkID: f.params.NetworkID, VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt: salt, LookupTag: tag, Verifier: verifier, Reusable: true, CreatedAt: now, ExpiresAt: expiry,
		CreatedBy: "host command: test", Audit: auditFor("preauth_key.create", "preauth_credential", &id, now),
	}); err != nil {
		t.Fatal(err)
	}
	f.params.PresentedToken = token[:]
	return id
}

func TestAB01_ReusableExpirySurvivesReopen(t *testing.T) {
	ctx := t.Context()
	f := newP10105Fixture(t)
	now := f.params.NowUnix
	expiry := now + 600
	id := restartReusableKey(t, f, now, expiry)
	if _, err := f.repo.EnrollNode(ctx, f.params); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	if _, err := f.repo.EnrollNode(ctx, restartEnrollment(t, f.params, "before", expiry-1)); err != nil {
		t.Fatalf("reuse before expiry: %v", err)
	}
	f.reopen(t)
	cred, err := f.repo.GetPreAuthCredential(ctx, f.params.NetworkID, id)
	if err != nil {
		t.Fatal(err)
	}
	if !cred.Reusable || cred.UseCount != 2 || cred.ExpiresAt != expiry {
		t.Fatalf("reusable=%t uses=%d expiry=%d, want true, 2, %d", cred.Reusable, cred.UseCount, cred.ExpiresAt, expiry)
	}
	if _, err := f.repo.EnrollNode(ctx, restartEnrollment(t, f.params, "boundary", expiry)); !errors.Is(err, store.ErrCredentialExpired) {
		t.Fatalf("reuse at original expiry got %v, want ErrCredentialExpired", err)
	}
}

func TestAB03_RemovedAddressesAndPolicyRevisionSurviveReopen(t *testing.T) {
	ctx := t.Context()
	f := newP10105Fixture(t)
	checkRevision := func(want uint64) {
		t.Helper()
		network, err := f.repo.GetNetwork(ctx, f.params.NetworkID)
		if err != nil {
			t.Fatal(err)
		}
		if network.PolicyRevision != want {
			t.Fatalf("policy revision = %d, want %d", network.PolicyRevision, want)
		}
	}
	first, err := f.repo.EnrollNode(ctx, f.params)
	if err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	checkRevision(1)
	id := first.Node.Node.NodeID
	removedAt := f.params.NowUnix + 1
	if _, err := f.repo.TransitionNodeState(ctx, store.TransitionNodeStateParams{
		NetworkID: f.params.NetworkID, NodeID: id, ToState: store.NodeStateRemoved, NowUnix: removedAt,
		Audit: auditFor("node.remove", "node", &id, removedAt),
	}); err != nil {
		t.Fatal(err)
	}
	checkRevision(2)
	f.reopen(t)
	checkRevision(2)
	now := removedAt + store.RemovedNodeRetentionSeconds + 1
	if n, err := f.repo.PruneRemovedNodes(ctx, now, store.MaxMaintenanceBatchRows); err != nil || n == 0 {
		t.Fatalf("pruned %d rows, err=%v", n, err)
	}
	f.reopen(t)
	checkRevision(2)
	restartReusableKey(t, f, now, now+600)
	next, err := f.repo.EnrollNode(ctx, restartEnrollment(t, f.params, "replacement", now+1))
	if err != nil {
		t.Fatal(err)
	}
	old, fresh := first.Node.Allocation, next.Node.Allocation
	if old.IPv4 == fresh.IPv4 || old.IPv6 == fresh.IPv6 {
		t.Fatal("lowest-free allocation reused a removed address after pruning and reopening")
	}
	checkRevision(3)
	f.reopen(t)
	checkRevision(3)
}
