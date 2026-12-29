package abuse

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// A node that offers itself as exit gets no traffic before an administrator
// approves it, for each address family alone, and only in its own network (ADR-216).
func TestAB18_AB19_ExitNeedsApprovalPerFamily(t *testing.T) {
	ctx := context.Background()
	s := openTestSQLiteStore(t)
	const now = int64(1700019000)
	enroll := func(name string, octet byte) (network, node store.ID) {
		network = newID(t)
		prefix4, prefix6 := "100.64.119.0/24", "fd12:3456:0119::/48"
		if octet == 120 {
			prefix4, prefix6 = "100.64.120.0/24", "fd12:3456:0120::/48"
		}
		pepper, token, credential := random32(t), make([]byte, 32), newID(t)
		_, _ = rand.Read(token)
		salt, tag, verifier, err := store.NewPreAuthVerifierMaterial(pepper, token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
			NetworkID: network, Name: name, IPv4Prefix: prefix4, IPv6ULAPrefix: prefix6,
			NodeKeyLifetimeS: 86400, NowUnix: now, Audit: auditFor("network.create", "network", &network, now),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreatePreAuthCredential(ctx, store.CreatePreAuthCredentialParams{
			CredentialID: credential, NetworkID: network, VerifierVersion: 1, Salt: salt, LookupTag: tag, Verifier: verifier,
			CreatedAt: now, ExpiresAt: now + 3600, CreatedBy: "cli:zedhub-controller-admin",
			Audit: auditFor("preauth_key.create", "preauth_credential", &credential, now),
		}); err != nil {
			t.Fatal(err)
		}
		ip4, ip6 := [4]byte{100, 64, octet, 2}, [16]byte{0: 0xfd, 1: 0x12, 15: octet}
		res, err := s.EnrollNode(ctx, store.EnrollNodeParams{
			NetworkID: network, ClientOpID: []byte("ab19-" + name), MachinePubKey: random32(t), NodePubKey: random32(t), NodeName: name,
			PresentedToken: token, Pepper: pepper, StaticIPv4: &ip4, StaticIPv6: &ip6, NowUnix: now + 1,
			RetryRetention: store.DefaultRetryRetentionSeconds, Audit: auditFor("node.enroll", "node", nil, now+1),
		})
		if err != nil {
			t.Fatal(err)
		}
		return network, res.Node.Node.NodeID
	}
	network, exit := enroll("ab19", 119)
	other, foreign := enroll("ab19-other", 120)

	list := func(net store.ID) map[string]store.ExitRoute {
		page, err := s.ListExits(ctx, net, store.SubnetRouteFilter{}, store.PageRequest{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]store.ExitRoute{}
		for _, r := range page.Items {
			out[r.Prefix.String()] = r
		}
		return out
	}
	want := func(step string, v4, v6 store.SubnetRouteState) {
		t.Helper()
		got := list(network)
		if len(got) != 2 || got["0.0.0.0/0"].State != v4 || got["::/0"].State != v6 {
			t.Fatalf("%s: %+v, want %s and %s", step, got, v4, v6)
		}
	}
	params := func(net store.ID, id store.ID, action string, at int64) store.SubnetRouteActionParams {
		return store.SubnetRouteActionParams{NetworkID: net, RouteID: id, ActorID: newID(t), NowUnix: at, Audit: auditFor(action, "exit_route", &id, at)}
	}

	// A node of another network cannot make an offer here.
	if err := s.SetExitOffer(ctx, network, foreign, true, true, now+2); err == nil {
		t.Error("offer of a node of another network stored")
	}
	if got := list(network); len(got) != 0 {
		t.Fatalf("a refused offer left exits: %+v", got)
	}
	if err := s.SetExitOffer(ctx, network, exit, true, true, now+2); err != nil {
		t.Fatal(err)
	}
	want("offer", store.SubnetRouteAdvertised, store.SubnetRouteAdvertised)

	v4 := list(network)["0.0.0.0/0"].RouteID
	if _, err := s.ApproveExit(ctx, params(other, v4, store.AuditActionExitApprove, now+3)); err == nil {
		t.Error("exit approved through another network")
	}
	// An exit is no subnet route: the routes API must not approve it.
	if _, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{NetworkID: network, RouteID: v4, ActorID: newID(t), NowUnix: now + 3,
		Audit: auditFor(store.AuditActionRouteApprove, "subnet_route", &v4, now+3)}); err == nil {
		t.Error("exit approved as a subnet route")
	}
	want("refused approvals", store.SubnetRouteAdvertised, store.SubnetRouteAdvertised)

	if _, err := s.ApproveExit(ctx, params(network, v4, store.AuditActionExitApprove, now+3)); err != nil {
		t.Fatal(err)
	}
	want("approval of IPv4", store.SubnetRouteApproved, store.SubnetRouteAdvertised)

	// Taking the offer back ends the approval, and a new offer does not renew it.
	if err := s.SetExitOffer(ctx, network, exit, false, true, now+4); err != nil {
		t.Fatal(err)
	}
	want("withdrawal", store.SubnetRouteWithdrawn, store.SubnetRouteAdvertised)
	if _, err := s.ApproveExit(ctx, params(network, v4, store.AuditActionExitApprove, now+5)); !errors.Is(err, store.ErrConflict) {
		t.Errorf("approval of a withdrawn offer: %v", err)
	}
	if err := s.SetExitOffer(ctx, network, exit, true, true, now+6); err != nil {
		t.Fatal(err)
	}
	want("second offer", store.SubnetRouteAdvertised, store.SubnetRouteAdvertised)
}
