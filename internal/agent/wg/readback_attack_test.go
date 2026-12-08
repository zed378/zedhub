package wg

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// AB-03 / ADR-055: reconciliation must repair unsafe readback rather than
// preserve a live session with source authority outside the installed view.
func TestAB03_UnsafeReadbackReplacesExactAllowedIPs(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []net.IPNet
	}{
		{"ipv4-default", []net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
		}},
		{"ipv6-default", []net.IPNet{
			{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}},
		{"unassigned-host", []net.IPNet{
			{IP: net.ParseIP("100.64.0.3"), Mask: net.CIDRMask(32, 32)},
			{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
		}},
		{"duplicate-missing-family", []net.IPNet{
			{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
			{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
		}},
		{"noncontiguous-mask", []net.IPNet{
			{IP: net.ParseIP("100.64.0.2"), Mask: net.IPMask{255, 0, 255, 0}},
			{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
		}},
		{"extra-host", []net.IPNet{
			{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
			{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
			{IP: net.ParseIP("100.64.0.3"), Mask: net.CIDRMask(32, 32)},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testSpec(t)
			key := wgtypes.Key(s.Peers[0].PublicKey)
			actual := []wgtypes.Peer{{PublicKey: key, AllowedIPs: tc.ips}}
			cfg := peerConfig(actual, s.Peers, nil)
			if cfg.ReplacePeers || len(cfg.Peers) != 1 {
				t.Fatalf("unsafe readback not repaired per peer: replace-all=%v mutations=%d", cfg.ReplacePeers, len(cfg.Peers))
			}
			pc := cfg.Peers[0]
			if pc.PublicKey != key || pc.Remove || !pc.ReplaceAllowedIPs || len(pc.AllowedIPs) != 2 || pc.Endpoint != nil {
				t.Fatal("repair did not replace only the affected peer's source authority")
			}
			if pc.AllowedIPs[0].String() != "100.64.0.2/32" || pc.AllowedIPs[1].String() != "fd00::2/128" {
				t.Fatal("repair retained unauthorized source addresses")
			}
		})
	}
}

// AB-03 / AB-10: a removed node's key must lose source authority even when
// a newly admitted node receives the same desired address in a test fixture.
func TestAB03_RetiredKeyRemovedBeforeAddressReplacement(t *testing.T) {
	s := testSpec(t)
	retired := wgtypes.Key{9}
	actual := []wgtypes.Peer{{PublicKey: retired, AllowedIPs: []net.IPNet{
		{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
		{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
	}}}
	ep := netip.MustParseAddrPort("192.0.2.9:51820")
	s.Peers[0].Endpoint = &ep
	cfg := peerConfig(actual, s.Peers, nil)
	if cfg.ReplacePeers || len(cfg.Peers) != 2 {
		t.Fatalf("key replacement operations=%d replace-all=%v", len(cfg.Peers), cfg.ReplacePeers)
	}
	old, next := cfg.Peers[0], cfg.Peers[1]
	if old.PublicKey != retired || !old.Remove || old.Endpoint != nil || len(old.AllowedIPs) != 0 {
		t.Fatal("retired key retained authority")
	}
	if next.PublicKey != wgtypes.Key(s.Peers[0].PublicKey) || next.Remove || !next.ReplaceAllowedIPs || len(next.AllowedIPs) != 2 || next.Endpoint == nil || next.Endpoint.String() != "192.0.2.9:51820" {
		t.Fatal("replacement key lacks its exact source and endpoint binding")
	}
	if next.AllowedIPs[0].String() != "100.64.0.2/32" || next.AllowedIPs[1].String() != "fd00::2/128" {
		t.Fatal("replacement key acquired unexpected source authority")
	}
}
