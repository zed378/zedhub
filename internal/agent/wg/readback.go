//go:build linux || windows || darwin

package wg

import (
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/agent/admission"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func desiredPeerRoutes(peers []admission.WireGuardPeer) (hosts, subnets []netip.Prefix) {
	for _, p := range peers {
		hosts = append(hosts, p.AllowedIPs...)
		subnets = append(subnets, p.Routes...)
	}
	return hosts, subnets
}

func ipNetsToPrefixes(nets []net.IPNet) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(nets))
	for _, n := range nets {
		addr, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			return nil, fmt.Errorf("%w: invalid IPNet in wgctrl readback", ErrVerificationMismatch)
		}
		addr = addr.Unmap()
		ones, bits := n.Mask.Size()
		p := netip.PrefixFrom(addr, ones)
		if bits != addr.BitLen() || p != p.Masked() {
			return nil, fmt.Errorf("%w: invalid AllowedIPs in wgctrl readback", ErrVerificationMismatch)
		}
		out = append(out, p)
	}
	return out, nil
}

func verifyWGPeers(actual []wgtypes.Peer, expected []admission.WireGuardPeer) error {
	if len(actual) != len(expected) {
		return fmt.Errorf("%w: peer count mismatch (got %d, want %d)", ErrVerificationMismatch, len(actual), len(expected))
	}
	byKey := make(map[wgtypes.Key]wgtypes.Peer, len(actual))
	for _, p := range actual {
		byKey[p.PublicKey] = p
	}
	for _, want := range expected {
		got, ok := byKey[wgtypes.Key(want.PublicKey)]
		if !ok {
			return fmt.Errorf("%w: missing configured peer in wgctrl readback", ErrVerificationMismatch)
		}
		gotPrefixes, err := ipNetsToPrefixes(got.AllowedIPs)
		if err != nil {
			return err
		}
		if !equalPrefixSets(gotPrefixes, want.Prefixes()) {
			return fmt.Errorf("%w: peer AllowedIPs mismatch in wgctrl readback", ErrVerificationMismatch)
		}
		if want.Endpoint != nil {
			if got.Endpoint == nil {
				return fmt.Errorf("%w: peer endpoint missing in wgctrl readback", ErrVerificationMismatch)
			}
			gotAddr, ok := netip.AddrFromSlice(got.Endpoint.IP)
			if !ok || got.Endpoint.Zone != "" || got.Endpoint.Port < 0 || got.Endpoint.Port > 65535 ||
				netip.AddrPortFrom(gotAddr.Unmap(), uint16(got.Endpoint.Port)) != *want.Endpoint { // #nosec G115 -- port range checked
				return fmt.Errorf("%w: peer endpoint mismatch in wgctrl readback", ErrVerificationMismatch)
			}
		}
	}
	return nil
}

func prefixSet(in []netip.Prefix) map[netip.Prefix]struct{} {
	m := make(map[netip.Prefix]struct{}, len(in))
	for _, p := range in {
		m[netip.PrefixFrom(p.Addr().Unmap(), p.Bits())] = struct{}{}
	}
	return m
}

func equalPrefixSets(a, b []netip.Prefix) bool {
	sa := sortedUniquePrefixes(a)
	sb := sortedUniquePrefixes(b)
	return slices.Equal(sa, sb)
}

func sortedUniquePrefixes(in []netip.Prefix) []netip.Prefix {
	m := prefixSet(in)
	out := make([]netip.Prefix, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	return out
}
