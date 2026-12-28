package abuse

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// A node decides only what it offers. An administrator decides what counts, for
// one exact prefix (ADR-214).
func TestAB18_AB19_RouteNeedsApprovalOfExactPrefix(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)
	const now = int64(1700018000)
	network := newID(t)
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID: network, Name: "ab18", IPv4Prefix: "100.64.118.0/24", IPv6ULAPrefix: "fd12:3456:0118::/48",
		NodeKeyLifetimeS: 86400, NowUnix: now, Audit: auditFor("network.create", "network", &network, now),
	}); err != nil {
		t.Fatal(err)
	}
	enroll := func(name string, octet byte) store.ID {
		pepper, token, credential := random32(t), make([]byte, 32), newID(t)
		_, _ = rand.Read(token)
		salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID: credential, NetworkID: network, VerifierVersion: 1, Salt: salt, LookupTag: tag, Verifier: verifier,
			CreatedAt: now, ExpiresAt: now + 3600, CreatedBy: "cli:zedhub-controller-admin",
			Audit: auditFor("preauth_key.create", "preauth_credential", &credential, now),
		}); err != nil {
			t.Fatal(err)
		}
		ip4, ip6 := [4]byte{100, 64, 118, octet}, [16]byte{0: 0xfd, 1: 0x12, 15: octet}
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: network, ClientOpID: []byte("ab18-" + name), MachinePubKey: random32(t), NodePubKey: random32(t), NodeName: name,
			PresentedToken: token, Pepper: pepper, StaticIPv4: &ip4, StaticIPv6: &ip6, NowUnix: now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds, Audit: auditFor("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.Node.Node.NodeID
	}
	offer := func(node store.ID, prefix string) error {
		_, err := s.SetAdvertisedRoutes(ctx, network, node, []netip.Prefix{netip.MustParsePrefix(prefix)}, now+2)
		return err
	}
	states := func() map[string]store.SubnetRouteState {
		page, err := s.ListSubnetRoutes(ctx, network, store.SubnetRouteFilter{}, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]store.SubnetRouteState{}
		for _, r := range page.Items {
			out[r.NodeID.String()+" "+r.Prefix.String()] = r.State
		}
		return out
	}
	approve := func(node store.ID, prefix string) error {
		page, err := s.ListSubnetRoutes(ctx, network, store.SubnetRouteFilter{NodeID: &node}, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Items {
			if r.Prefix.String() == prefix {
				_, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: network, RouteID: r.RouteID, ActorID: newID(t), NowUnix: now + 3,
					Audit: auditFor(store.AuditActionRouteApprove, "subnet_route", &r.RouteID, now+3)})
				return err
			}
		}
		t.Fatalf("no route %s", prefix)
		return nil
	}
	router, attacker := enroll("router", 2), enroll("attacker", 3)

	for _, prefix := range []string{"0.0.0.0/0", "::/0", "0.0.0.0/1", "100.64.118.3/32", "100.64.0.0/10", "fd12:3456:118::/64", "127.0.0.0/8"} {
		if err := offer(attacker, prefix); err == nil {
			t.Errorf("offer of %s stored", prefix)
		}
	}
	if got := states(); len(got) != 0 {
		t.Fatalf("refused offers left routes: %v", got)
	}

	if err := errors.Join(offer(router, "192.0.2.0/25"), approve(router, "192.0.2.0/25"), offer(attacker, "192.0.2.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := approve(attacker, "192.0.2.0/24"); !errors.Is(err, store.ErrSubnetRouteConflict) {
		t.Errorf("wider prefix over an approved route: %v", err)
	}
	// The approval does not follow a change of the prefix.
	if err := offer(router, "192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	got := states()
	for key, want := range map[string]store.SubnetRouteState{
		router.String() + " 192.0.2.0/25":   store.SubnetRouteWithdrawn,
		router.String() + " 192.0.2.0/24":   store.SubnetRouteAdvertised,
		attacker.String() + " 192.0.2.0/24": store.SubnetRouteAdvertised,
	} {
		if got[key] != want {
			t.Errorf("%s is %q, want %q", key, got[key], want)
		}
	}
}
