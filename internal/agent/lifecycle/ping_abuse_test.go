package lifecycle

import (
	"context"
	"net/netip"
	"testing"
)

// ADR-099/AB-12/AB-20: local diagnostics never turn an unresolved, inactive or
// unsafe peer address into a probe, even when the overlay gate is open.
func TestAB12_AB20_PingInvalidPeerNeverProbes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		found  bool
		active bool
		addr   string
	}{
		{"unknown", false, true, "100.64.0.2"},
		{"inactive", true, false, "100.64.0.2"},
		{"no-address", true, true, ""},
		{"wrong-family", true, true, "fd00::2"},
		{"loopback", true, true, "127.0.0.1"},
		{"unspecified", true, true, "0.0.0.0"},
		{"multicast", true, true, "224.0.0.1"},
		{"link-local", true, true, "169.254.1.1"},
		{"mapped-ipv4", true, true, "::ffff:100.64.0.2"},
		{"zoned-ipv6", true, true, "fd00::2%eth0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := Peer{NodeID: "peer", Active: tc.active}
			if tc.addr != "" {
				peer.Addresses = []netip.Addr{netip.MustParseAddr(tc.addr)}
				peer.EchoAddresses = peer.Addresses
			}
			pinger := new(fakePinger)
			h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: true}}, Peers: fakePeers{peer: peer, found: tc.found}, Pinger: pinger})
			if err != nil {
				t.Fatal(err)
			}
			family := "ipv4"
			if tc.name == "zoned-ipv6" {
				family = "ipv6"
			}
			response, err := h.Handle(context.Background(), request("ping", map[string]any{"target": "peer", "family": family}))
			if err != nil || response.OK || response.Error == nil || response.Error.Code != "PEER_NOT_FOUND" || len(response.Payload) != 0 || pinger.calls != 0 {
				t.Fatalf("invalid peer reached probe or returned data: calls=%d err=%v", pinger.calls, err)
			}
		})
	}
}
