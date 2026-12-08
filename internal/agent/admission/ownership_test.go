package admission

import (
	"net/netip"
	"testing"
)

// ADR-055 / AB-03 / AB-11: a caller retaining the decoded view must not be
// able to broaden an already validated plan through shared slice storage.
func TestAB03_AB11AdmissionOwnsValidatedAuthorization(t *testing.T) {
	v, local := candidate()
	v.Peers[0].MayInitiateEcho = true
	v.Peers[0].Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:51820")}
	v.InboundGrants = []InboundGrant{{
		GrantID: "grant", SourceNodeID: v.Peers[0].NodeID,
		SourceIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00::2/128")},
	}}
	plan, err := ValidateView(v, local)
	if err != nil {
		t.Fatal(err)
	}

	v.Self.Addresses[0] = netip.MustParsePrefix("100.64.0.0/10")
	v.Self.Addresses[1] = netip.MustParsePrefix("fd00::/48")
	v.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("0.0.0.0/0")
	v.Peers[0].AllowedIPs[1] = netip.MustParsePrefix("::/0")
	v.Peers[0].Endpoints[0] = netip.MustParseAddrPort("192.0.2.99:9")
	v.InboundGrants[0].SourceIPs[0] = netip.MustParsePrefix("100.64.0.99/32")
	v.InboundGrants[0].SourceIPs[1] = netip.MustParsePrefix("fd00::99/128")
	v.InboundGrants[0].SourceNodeID = local.NodeID
	v.Peers[0] = PeerConfig{}
	v.InboundGrants[0] = InboundGrant{}

	if *plan.Self4 != netip.MustParseAddr("100.64.0.1") || *plan.Self6 != netip.MustParseAddr("fd00::1") {
		t.Fatal("retained input changed compiled self identity")
	}
	for _, prefixes := range [][]netip.Prefix{plan.SelfPrefixes, plan.View.Self.Addresses} {
		if len(prefixes) != 2 || prefixes[0].String() != "100.64.0.1/32" || prefixes[1].String() != "fd00::1/128" {
			t.Fatal("retained input broadened validated self addresses")
		}
	}
	if len(plan.Peers) != 1 || len(plan.View.Peers) != 1 || !plan.View.Peers[0].MayInitiateEcho {
		t.Fatal("retained input changed validated peer permission")
	}
	for _, prefixes := range [][]netip.Prefix{plan.Peers[0].AllowedIPs, plan.View.Peers[0].AllowedIPs} {
		if len(prefixes) != 2 || prefixes[0].String() != "100.64.0.2/32" || prefixes[1].String() != "fd00::2/128" {
			t.Fatal("retained input broadened validated peer addresses")
		}
	}
	if plan.Peers[0].Endpoint == nil || plan.Peers[0].Endpoint.String() != "192.0.2.2:51820" ||
		len(plan.View.Peers[0].Endpoints) != 1 || plan.View.Peers[0].Endpoints[0].String() != "192.0.2.2:51820" {
		t.Fatal("retained input redirected validated endpoint")
	}
	if len(plan.View.InboundGrants) != 1 || plan.View.InboundGrants[0].SourceNodeID != "33333333-3333-4333-8333-333333333333" {
		t.Fatal("retained input changed validated grant identity")
	}
	sources := plan.View.InboundGrants[0].SourceIPs
	if len(sources) != 2 || sources[0].String() != "100.64.0.2/32" || sources[1].String() != "fd00::2/128" {
		t.Fatal("retained input broadened validated grant sources")
	}
	if len(plan.Filter.GrantIn4) != 1 || len(plan.Filter.GrantOut4) != 1 ||
		plan.Filter.GrantIn4[0] != (AddressPair4{Src: netip.MustParseAddr("100.64.0.2"), Dst: netip.MustParseAddr("100.64.0.1")}) ||
		plan.Filter.GrantOut4[0] != (AddressPair4{Src: netip.MustParseAddr("100.64.0.1"), Dst: netip.MustParseAddr("100.64.0.2")}) {
		t.Fatal("retained input changed compiled IPv4 authorization")
	}
	if len(plan.Filter.GrantIn6) != 1 || len(plan.Filter.GrantOut6) != 1 ||
		plan.Filter.GrantIn6[0] != (AddressPair6{Src: netip.MustParseAddr("fd00::2"), Dst: netip.MustParseAddr("fd00::1")}) ||
		plan.Filter.GrantOut6[0] != (AddressPair6{Src: netip.MustParseAddr("fd00::1"), Dst: netip.MustParseAddr("fd00::2")}) {
		t.Fatal("retained input changed compiled IPv6 authorization")
	}
}
