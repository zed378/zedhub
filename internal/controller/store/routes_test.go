package store_test

import (
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestSubnetRouteStateAndFamily(t *testing.T) {
	for _, st := range []store.SubnetRouteState{
		store.SubnetRouteAdvertised,
		store.SubnetRouteApproved,
		store.SubnetRouteWithdrawn,
		store.SubnetRouteRevoked,
	} {
		if !st.IsValid() {
			t.Errorf("state %q should be valid", st)
		}
	}
	for _, bad := range []store.SubnetRouteState{"", "pending", "active", "APPROVED"} {
		if bad.IsValid() {
			t.Errorf("state %q should be invalid", bad)
		}
	}

	r4 := store.SubnetRoute{Prefix: netip.MustParsePrefix("192.0.2.0/24")}
	r6 := store.SubnetRoute{Prefix: netip.MustParsePrefix("2001:db8::/48")}
	if r4.Family() != 4 {
		t.Errorf("IPv4 family = %d, want 4", r4.Family())
	}
	if r6.Family() != 6 {
		t.Errorf("IPv6 family = %d, want 6", r6.Family())
	}

	id := store.ID{1, 2, 3}
	if got, want := store.RouteWithdrawActor(id), "node:"+id.String(); got != want {
		t.Errorf("RouteWithdrawActor = %q, want %q", got, want)
	}
}

func TestSubnetRouteAuditMetadataAllowlist(t *testing.T) {
	for _, action := range []string{
		store.AuditActionRouteApprove,
		store.AuditActionRouteRevoke,
		store.AuditActionRouteWithdraw,
	} {
		if !store.IsAuditAction(action) {
			t.Fatalf("%s missing from audit catalog", action)
		}
		meta := store.AuditMetadata(action, `{"nodeId":"n1","prefix":"192.0.2.0/24","family":4,"reason":"test","extra":"hide","apiTokenId":"t1"}`)
		if len(meta) != 3 || meta["nodeId"] != "n1" || meta["prefix"] != "192.0.2.0/24" || meta["apiTokenId"] != "t1" {
			t.Errorf("%s metadata = %v, want only nodeId, prefix, apiTokenId", action, meta)
		}
	}
}
