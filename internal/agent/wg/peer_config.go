package wg

import (
	"net"
	"net/netip"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// peerConfig builds the wgctrl boundary configuration for P1-09.
func peerConfig(actual []wgtypes.Peer, wanted []admission.WireGuardPeer, pinnedEndpoints map[wgtypes.Key]bool) wgtypes.Config {
	// ADR-029/055, U233: removing all peers destroys live sessions. Reconcile
	// only changed fields; an unspecified endpoint preserves authenticated roaming.
	cfg := wgtypes.Config{}
	byKey := make(map[wgtypes.Key]wgtypes.Peer, len(actual))
	wantKeys := make(map[wgtypes.Key]bool, len(wanted))
	for _, p := range wanted {
		wantKeys[wgtypes.Key(p.PublicKey)] = true
	}
	for _, p := range actual {
		byKey[p.PublicKey] = p
		if !wantKeys[p.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	for _, p := range wanted {
		pc := wgtypes.PeerConfig{PublicKey: wgtypes.Key(p.PublicKey), ReplaceAllowedIPs: true}
		if p.Endpoint != nil {
			pc.Endpoint = net.UDPAddrFromAddrPort(*p.Endpoint)
		}
		for _, prefix := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())})
		}
		got, exists := byKey[pc.PublicKey]
		// ADR-055 / U233: nil cannot clear a pinned endpoint through wgctrl.
		// Remove then build one complete replacement, including changed addresses.
		if exists && p.Endpoint == nil && pinnedEndpoints[pc.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: pc.PublicKey, Remove: true})
			exists = false
		}
		if exists {
			if sameAllowedIPs(got.AllowedIPs, p.AllowedIPs) {
				pc.ReplaceAllowedIPs = false
				pc.AllowedIPs = nil
			}
			if pc.Endpoint != nil && got.Endpoint != nil && pc.Endpoint.String() == got.Endpoint.String() {
				pc.Endpoint = nil
			}
			if !pc.ReplaceAllowedIPs && pc.Endpoint == nil {
				continue
			}
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return cfg
}

func sameAllowedIPs(actual []net.IPNet, wanted []netip.Prefix) bool {
	if len(actual) != len(wanted) {
		return false
	}
	seen := make(map[netip.Prefix]bool, len(actual))
	for _, p := range actual {
		addr, ok := netip.AddrFromSlice(p.IP)
		ones, bits := p.Mask.Size()
		if !ok || bits != addr.Unmap().BitLen() {
			return false
		}
		seen[netip.PrefixFrom(addr.Unmap(), ones)] = true
	}
	for _, p := range wanted {
		if !seen[p] {
			return false
		}
	}
	return true
}
