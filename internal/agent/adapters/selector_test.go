package adapters_test

import (
	"net/netip"
	"testing"
)

func TestAB12_PeerAddressSelectorPinsProbeAddress(t *testing.T) {
	a, _, _, _, _ := fixture(t)
	for _, selector := range []string{"100.64.0.2", "fd00::2", "fd00:0:0:0:0:0:0:2"} {
		p, found, err := a.ResolvePeer(t.Context(), selector)
		if err != nil || !found || p.NodeID != peerID || len(p.Addresses) != 1 || p.Addresses[0] != netip.MustParseAddr(selector) {
			t.Fatal("explicit address selector did not constrain the probe destination")
		}
	}
	p, found, err := a.ResolvePeer(t.Context(), peerID)
	if err != nil || !found || len(p.Addresses) != 2 {
		t.Fatal("node ID selector lost its address-family choices")
	}
}
