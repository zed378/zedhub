package netmap

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func routeTestAudit(action string, routeID *store.ID, now int64) store.AuditInput {
	return store.AuditInput{
		Actor:        "user:00000000-0000-0000-0000-000000000001",
		Action:       action,
		TargetType:   "subnet_route",
		TargetID:     routeID,
		Outcome:      "success",
		MetadataJSON: "{}",
		OccurredAt:   now,
	}
}

func findStoredRoute(t *testing.T, s store.Repository, netID, nodeID store.ID, prefix string) store.SubnetRoute {
	t.Helper()
	page, err := s.ListSubnetRoutes(context.Background(), netID, store.SubnetRouteFilter{NodeID: &nodeID}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatalf("ListSubnetRoutes: %v", err)
	}
	for _, r := range page.Items {
		if r.Prefix.String() == prefix {
			return r
		}
	}
	t.Fatalf("route %s for node %s not found", prefix, nodeID)
	return store.SubnetRoute{}
}

func TestSubnetRoutes_Subscribe15And14(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, client, router := setupRelayMapDB(t, nowUnix)
	actor := store.ID{1}

	hub, err := NewHub(HubConfig{
		Repo:         s,
		HistoryEpoch: 5,
		Now:          func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Advertise and approve 192.0.2.0/24 so the policy can reference it.
	if n, err := hub.SetAdvertisedRoutes(ctx, netID, router, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err != nil || n != 1 {
		t.Fatalf("SetAdvertisedRoutes = %d, %v", n, err)
	}
	route := findStoredRoute(t, s, netID, router, "192.0.2.0/24")
	if _, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: netID, RouteID: route.RouteID, ActorID: actor, NowUnix: nowUnix,
		Audit: routeTestAudit(store.AuditActionRouteApprove, &route.RouteID, nowUnix),
	}); err != nil {
		t.Fatalf("ApproveSubnetRoute: %v", err)
	}

	// Include both an overlay TCP rule and a subnet route rule.
	docID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	doc := fmt.Appendf(nil, `{"version":1,"groups":[],"allow":[
		{"sources":["node:%s"],"destinations":["node:%s"],"protocol":"tcp","destinationPorts":[443]},
		{"sources":["node:%s"],"destinations":["cidr:192.0.2.0/24"],"protocol":"tcp","destinationPorts":[8443]}
	],"tests":[]}`, client, router, client)
	if _, err := s.PublishPolicy(ctx, store.PublishPolicyParams{
		NetworkID: netID, DocumentID: docID, UserID: actor, Actor: "user:test", NowUnix: nowUnix, Document: doc,
	}); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}

	// 1.5 subscriber sees approved route and both overlay and route rules.
	sent15 := make(chan *controlv1.NetmapEnvelope, 8)
	cancel15 := startSubDirect(t, ctx, hub, netID, client, 5, sent15)
	env15 := recvEnv(t, sent15)
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env15, 5); err != nil {
		t.Fatalf("1.5 snapshot invalid: %v", err)
	}
	snap15 := env15.GetSnapshot()
	if len(snap15.GetPeers()) != 1 || !slices.Equal(snap15.GetPeers()[0].GetRoutes(), []string{"192.0.2.0/24"}) ||
		len(snap15.GetPeers()[0].GetAllowedIps()) != 2 {
		t.Fatalf("1.5 snapshot peers unexpected: %+v", snap15.GetPeers())
	}
	if len(snap15.GetPolicyFilter().GetOutboundRules()) != 2 || len(snap15.GetPolicyFilter().GetOutboundRouteRules()) != 1 {
		t.Fatalf("1.5 snapshot rules unexpected: %+v", snap15.GetPolicyFilter())
	}

	// Revoking the approved route removes it on the next delta while keeping the overlay rule.
	if _, err := s.RevokeSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: netID, RouteID: route.RouteID, ActorID: actor, NowUnix: nowUnix + 1,
		Audit: routeTestAudit(store.AuditActionRouteRevoke, &route.RouteID, nowUnix+1),
	}); err != nil {
		t.Fatalf("RevokeSubnetRoute: %v", err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce after revoke: %v", err)
	}
	revokedEnv := recvEnv(t, sent15)
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(revokedEnv, 5); err != nil {
		t.Fatalf("1.5 revoke delta invalid: %v", err)
	}
	revokedDelta := revokedEnv.GetDelta()
	if len(revokedDelta.GetUpsertPeers()) != 1 || len(revokedDelta.GetUpsertPeers()[0].GetRoutes()) != 0 {
		t.Fatalf("1.5 revoke delta peer routes = %+v", revokedDelta.GetUpsertPeers())
	}
	if len(revokedDelta.GetPolicyFilterUpdate().GetOutboundRouteRules()) != 0 ||
		len(revokedDelta.GetPolicyFilterUpdate().GetOutboundRules()) != 2 {
		t.Fatalf("1.5 revoke delta filter = %+v", revokedDelta.GetPolicyFilterUpdate())
	}

	// Re-advertising alone does not deliver any route delta (AB-18).
	if n, err := hub.SetAdvertisedRoutes(ctx, netID, router, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}); err != nil || n != 1 {
		t.Fatalf("re-advertise = %d, %v", n, err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce after re-advertise: %v", err)
	}
	select {
	case unexpected := <-sent15:
		t.Fatalf("unexpected delta after unapproved re-advertisement: %+v", unexpected)
	case <-time.After(50 * time.Millisecond):
	}

	// Approving again delivers the route back to the 1.5 subscriber.
	if _, err := s.ApproveSubnetRoute(ctx, store.SubnetRouteActionParams{
		NetworkID: netID, RouteID: route.RouteID, ActorID: actor, NowUnix: nowUnix + 2,
		Audit: routeTestAudit(store.AuditActionRouteApprove, &route.RouteID, nowUnix+2),
	}); err != nil {
		t.Fatalf("re-approve: %v", err)
	}
	if err := hub.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce after re-approve: %v", err)
	}
	approvedEnv := recvEnv(t, sent15)
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(approvedEnv, 5); err != nil {
		t.Fatalf("1.5 re-approve delta invalid: %v", err)
	}
	approvedDelta := approvedEnv.GetDelta()
	if len(approvedDelta.GetUpsertPeers()) != 1 || !slices.Equal(approvedDelta.GetUpsertPeers()[0].GetRoutes(), []string{"192.0.2.0/24"}) {
		t.Fatalf("1.5 re-approve delta peer routes = %+v", approvedDelta.GetUpsertPeers())
	}
	if len(approvedDelta.GetPolicyFilterUpdate().GetOutboundRouteRules()) != 1 {
		t.Fatalf("1.5 re-approve delta missing route rule: %+v", approvedDelta.GetPolicyFilterUpdate())
	}
	cancel15()

	// 1.4 subscriber gets no route fields but keeps its overlay peer and rule (ADR-214 point 8).
	sent14 := make(chan *controlv1.NetmapEnvelope, 8)
	defer startSubDirect(t, ctx, hub, netID, client, 4, sent14)()
	env14 := recvEnv(t, sent14)
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env14, 4); err != nil {
		t.Fatalf("1.4 snapshot invalid: %v", err)
	}
	snap14 := env14.GetSnapshot()
	if controlproto.HasRoutes(snap14.GetPeers(), snap14.GetPolicyFilter()) {
		t.Fatalf("1.4 snapshot leaked route fields: %+v", snap14)
	}
	if len(snap14.GetPeers()) != 1 || len(snap14.GetPolicyFilter().GetOutboundRules()) != 2 {
		t.Fatalf("1.4 snapshot lost overlay peer or rule: %+v", snap14)
	}
}

func TestAB18_HubSetAdvertisedRoutes(t *testing.T) {
	ctx := context.Background()
	const nowUnix = int64(1770000000)
	s, netID, _, router := setupRelayMapDB(t, nowUnix)

	hub, err := NewHub(HubConfig{
		Repo:         s,
		HistoryEpoch: 5,
		Now:          func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Non-canonical and overlay-overlapping prefixes must be rejected without storing rows.
	rejected := []struct {
		name     string
		prefixes []netip.Prefix
	}{
		{"non-canonical ipv4", []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}},
		{"non-canonical ipv6", []netip.Prefix{netip.MustParsePrefix("2001:db8::1/32")}},
		{"overlay exact ipv4", []netip.Prefix{netip.MustParsePrefix("100.64.55.0/24")}},
		{"overlay narrower ipv4", []netip.Prefix{netip.MustParsePrefix("100.64.55.128/25")}},
		{"overlay wider ipv4", []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}},
		{"overlay exact ipv6", []netip.Prefix{netip.MustParsePrefix("fd12:3456:55::/48")}},
		{"overlay narrower ipv6", []netip.Prefix{netip.MustParsePrefix("fd12:3456:55:1::/64")}},
		{"overlay wider ipv6", []netip.Prefix{netip.MustParsePrefix("fd12:3456::/32")}},
		{"default ipv4", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		{"default ipv6", []netip.Prefix{netip.MustParsePrefix("::/0")}},
		{"unsorted", []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.2.0/24")}},
		{"overlapping pair", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.0/25")}},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := hub.SetAdvertisedRoutes(ctx, netID, router, tc.prefixes); !errors.Is(err, store.ErrInvalidInput) {
				t.Fatalf("SetAdvertisedRoutes(%v) = %v, want ErrInvalidInput", tc.prefixes, err)
			}
		})
	}
	page, err := s.ListSubnetRoutes(ctx, netID, store.SubnetRouteFilter{NodeID: &router}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("rejected advertisements stored rows: %+v, %v", page, err)
	}

	// Canonical sorted prefixes succeed and remain advertised.
	want := []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"}
	prefixes := make([]netip.Prefix, len(want))
	for i, str := range want {
		prefixes[i] = netip.MustParsePrefix(str)
	}
	n, err := hub.SetAdvertisedRoutes(ctx, netID, router, prefixes)
	if err != nil || n != len(want) {
		t.Fatalf("SetAdvertisedRoutes valid = %d, %v", n, err)
	}
	page, err = s.ListSubnetRoutes(ctx, netID, store.SubnetRouteFilter{NodeID: &router}, store.PageRequest{Limit: store.MaxPageLimit})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(page.Items))
	for _, r := range page.Items {
		if r.State != store.SubnetRouteAdvertised {
			t.Fatalf("stored route state = %s, want advertised", r.State)
		}
		got = append(got, r.Prefix.String())
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("stored prefixes = %v, want %v", got, want)
	}
}
