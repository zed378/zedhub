package netmap

import (
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
)

// ADR-214: an agent before 1.5 gets the rest of its view, but no route, no route
// rule and no peer that it would know only through one.
func TestAB10_RoutesByVersion(t *testing.T) {
	web := []store.PortSpan{{From: 443, To: 443}}
	lan := netip.MustParsePrefix("192.0.2.0/24")
	host := netip.MustParsePrefix("192.0.2.7/32")
	router := store.PeerSnapshot{
		Outbound:  []store.PeerPermission{{Protocol: "tcp", Ports: web}},
		RoutesOut: []store.RoutePermission{{Destination: lan, Protocol: "tcp", Ports: web}, {Destination: host, Protocol: "echo"}},
		Routes:    []netip.Prefix{lan},
	}
	onlyRoute := store.PeerSnapshot{RoutesIn: []store.RoutePermission{{Destination: netip.MustParsePrefix("198.51.100.0/24"), Protocol: "udp", Ports: web}}}
	in := policyInput(t, router, onlyRoute)
	for _, minor := range []uint32{2, 4, 5} {
		v, err := compileSnapshotViewForVersion(in, 500, minor)
		if err != nil {
			t.Fatal(err)
		}
		if err := controlproto.ValidateStrictP1SnapshotForVersion(v, v.GetSelf().GetNetworkId(), v.GetSelf().GetNodeId(), minor); err != nil {
			t.Errorf("1.%d: %v", minor, err)
		}
		f := v.GetPolicyFilter()
		if minor < 5 {
			if controlproto.HasRoutes(v.Peers, f) || len(v.Peers) != 1 || len(f.GetOutboundRules()) != 1 {
				t.Errorf("1.%d: %+v", minor, v)
			}
			continue
		}
		if len(v.Peers) != 2 || len(v.Peers[0].GetRoutes()) != 1 || v.Peers[0].GetRoutes()[0] != "192.0.2.0/24" || len(v.Peers[1].GetRoutes()) != 0 ||
			len(v.Peers[0].GetAllowedIps()) != 2 || len(f.GetOutboundRouteRules()) != 2 || len(f.GetInboundRouteRules()) != 1 ||
			f.GetInboundRouteRules()[0].GetPeerNodeId() != v.Peers[1].GetNodeId() {
			t.Errorf("1.5: %+v", v)
		}
	}
	// Without a policy the echo grants never cover a route.
	in.PolicyActive = false
	if v, err := compileSnapshotViewForVersion(in, 500, 5); err != nil || controlproto.HasRoutes(v.Peers, v.PolicyFilter) {
		t.Errorf("without a policy: %+v, %v", v, err)
	}
	// The router's key ends: its route leaves with it.
	in.PolicyActive = true
	if v, err := compileSnapshotViewForVersion(in, 702, 5); err != nil || len(v.Peers) != 1 || len(v.PolicyFilter.GetOutboundRouteRules()) != 0 {
		t.Errorf("after the expiry of the router: %+v, %v", v, err)
	}
}
