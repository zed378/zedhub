package wg

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ADR-055 / AB-03 / AB-10: clearing a pin and changing addresses must send
// exactly one replacement after removal, with no stale AllowedIPs or endpoint.
func TestAB03_AB10_ClearPinnedEndpointReplacesPeerOnce(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "same-addresses"
		if changed {
			name = "changed-addresses"
		}
		t.Run(name, func(t *testing.T) {
			s := testSpec(t)
			key := wgtypes.Key(s.Peers[0].PublicKey)
			actual := []wgtypes.Peer{{PublicKey: key,
				Endpoint: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:51820")),
				AllowedIPs: []net.IPNet{
					{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
					{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
				}}}
			want := []string{"100.64.0.2/32", "fd00::2/128"}
			if changed {
				s.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32"), netip.MustParsePrefix("fd00::3/128")}
				want = []string{"100.64.0.3/32", "fd00::3/128"}
			}
			cfg := peerConfig(actual, s.Peers, map[wgtypes.Key]bool{key: true})
			if cfg.ReplacePeers || len(cfg.Peers) != 2 {
				t.Fatalf("endpoint clearing: replace-all=%v mutations=%d, want removal and one replacement", cfg.ReplacePeers, len(cfg.Peers))
			}
			remove, replace := cfg.Peers[0], cfg.Peers[1]
			if remove.PublicKey != key || !remove.Remove || remove.ReplaceAllowedIPs || len(remove.AllowedIPs) != 0 || remove.Endpoint != nil {
				t.Fatal("first operation is not a peer-only removal")
			}
			if replace.PublicKey != key || replace.Remove || !replace.ReplaceAllowedIPs || replace.Endpoint != nil || len(replace.AllowedIPs) != 2 {
				t.Fatal("replacement retained endpoint or lost exact addresses")
			}
			for n := range want {
				if replace.AllowedIPs[n].String() != want[n] {
					t.Fatalf("replacement AllowedIP %d = %s, want %s", n, replace.AllowedIPs[n].String(), want[n])
				}
			}
		})
	}
}
