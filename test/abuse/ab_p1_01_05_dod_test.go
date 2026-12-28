package abuse

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/controller/ipam"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// p10105Fixture uses real persistence without a transport worker: P1-01/04/05
// restart assertions must observe committed state, not a fake repository.
type p10105Fixture struct {
	repo   *sqlite.Store
	path   string
	params store.EnrollNodeParams
	credID store.ID
}

func newP10105Fixture(t *testing.T) *p10105Fixture {
	t.Helper()
	ctx := context.Background()
	f := &p10105Fixture{path: filepath.Join(t.TempDir(), "controller.db")}
	var err error
	f.repo, err = sqlite.Open(ctx, sqlite.Config{Path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.repo.Close() })
	const now = int64(1700100000)
	netID := newID(t)
	if _, err := f.repo.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: netID, Name: "p10105-dod", IPv4Prefix: "100.64.231.0/24",
		IPv6ULAPrefix: "fd12:3456:0231::/48", NodeKeyLifetimeS: 86400, NowUnix: now,
		Audit: auditFor("network.create", "network", &netID, now),
	}); err != nil {
		t.Fatal(err)
	}
	pepper, token := random32(t), random32(t)
	salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token[:])
	if err != nil {
		t.Fatal(err)
	}
	f.credID = newID(t)
	if _, err := f.repo.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
		CredentialID: f.credID, NetworkID: netID, VerifierVersion: store.PreAuthVerifierVersionV1,
		Salt: salt, LookupTag: tag, Verifier: verifier, CreatedAt: now, ExpiresAt: now + 3600,
		CreatedBy: "host command: test", Audit: auditFor("preauth_key.create", "preauth_credential", &f.credID, now),
	}); err != nil {
		t.Fatal(err)
	}
	f.params = store.EnrollNodeParams{
		NetworkID: netID, ClientOpID: []byte("p10105-operation"), MachinePubKey: random32(t), NodePubKey: random32(t),
		NodeName: "p10105-node", PresentedToken: token[:], Pepper: pepper,
		AllocateIPs: ipam.AllocateLowestFree, NowUnix: now + 1, RetryRetention: store.DefaultRetryRetentionSeconds,
		Audit: auditFor("node.enroll", "node", nil, now+1),
	}
	return f
}

func (f *p10105Fixture) reopen(t *testing.T) {
	t.Helper()
	if err := f.repo.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: f.path})
	if err != nil {
		t.Fatal(err)
	}
	f.repo = s
}

// AB-01/03: losing the retry tuple or re-consuming a credential on restart
// would duplicate membership, audit or address ownership (ADR-031/032).
func TestAB01_AB03_P10105_DoD_RetryAndRevocationSurviveReopen(t *testing.T) {
	ctx := context.Background()
	f := newP10105Fixture(t)
	first, err := f.repo.EnrollNode(ctx, f.params)
	if err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	retry, err := f.repo.EnrollNode(ctx, f.params)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first.Node, retry.Node) {
		t.Fatal("reopened retry changed node, public key or address ownership")
	}
	cred, err := f.repo.GetPreAuthCredential(ctx, f.params.NetworkID, f.credID)
	if err != nil {
		t.Fatal(err)
	}
	if cred.UseCount != 1 || cred.ConsumedAt == nil {
		t.Fatal("reopened retry lost consumption or consumed twice")
	}
	p10105AssertState(t, f, 1, 3, 1)

	tampered := f.params
	tampered.NodePubKey = random32(t)
	if _, err := f.repo.EnrollNode(ctx, tampered); err == nil {
		t.Fatal("reopened retry accepted a substituted public key")
	}
	p10105AssertState(t, f, 1, 3, 1)

	if _, err := f.repo.RevokePreAuthCredential(ctx, store.RevokePreAuthCredentialParams{
		NetworkID: f.params.NetworkID, CredentialID: f.credID, RevokedAt: f.params.NowUnix + 1,
		Audit: auditFor("preauth_key.revoke", "preauth_credential", &f.credID, f.params.NowUnix+1),
	}); err != nil {
		t.Fatal(err)
	}
	f.reopen(t)
	f.params.NowUnix += 2
	if _, err := f.repo.EnrollNode(ctx, f.params); !errors.Is(err, store.ErrCredentialRevoked) {
		t.Fatalf("reopened revoked exact retry: %v, want ErrCredentialRevoked", err)
	}
	p10105AssertState(t, f, 1, 4, 1)
}

func p10105AssertState(t *testing.T, f *p10105Fixture, nodes, audits int, revision uint64) {
	t.Helper()
	ctx := context.Background()
	n, err := f.repo.ListNodes(ctx, f.params.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	a, err := f.repo.ListAuditEvents(ctx, &f.params.NetworkID, store.PageRequest{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	network, err := f.repo.GetNetwork(ctx, f.params.NetworkID)
	if err != nil {
		t.Fatal(err)
	}
	o, err := f.repo.ListOutboxAfter(ctx, f.params.NetworkID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Items) != nodes || len(a.Items) != audits || network.PolicyRevision != revision || len(o) != int(revision) {
		t.Fatalf("state = nodes:%d audits:%d revision:%d outbox:%d; want %d/%d/%d/%d",
			len(n.Items), len(a.Items), network.PolicyRevision, len(o), nodes, audits, revision, revision)
	}
}
