package wg

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// AB-03/AB-10: replacing the peer set loses session and learned endpoint state.
func TestAB03_AB10_EqualPeersHaveNoMutations(t *testing.T) {
	s := testSpec(t)
	actual := []wgtypes.Peer{{PublicKey: wgtypes.Key(s.Peers[0].PublicKey), Endpoint: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:51820")), AllowedIPs: []net.IPNet{
		{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)},
		{IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
	}}}
	cfg := peerConfig(actual, s.Peers, nil)
	if cfg.ReplacePeers || len(cfg.Peers) != 0 {
		t.Fatalf("equal peers rewritten: replace=%v peer mutations=%d", cfg.ReplacePeers, len(cfg.Peers))
	}
}

func TestAB03_PeerChangesStayNarrow(t *testing.T) {
	for _, name := range []string{"new", "removed", "key", "endpoint", "addresses", "reordered"} {
		t.Run(name, func(t *testing.T) {
			s := testSpec(t)
			actual := []wgtypes.Peer{{PublicKey: wgtypes.Key(s.Peers[0].PublicKey), AllowedIPs: []net.IPNet{
				{IP: net.ParseIP("100.64.0.2"), Mask: net.CIDRMask(32, 32)}, {IP: net.ParseIP("fd00::2"), Mask: net.CIDRMask(128, 128)},
			}}}
			switch name {
			case "new":
				actual = nil
			case "removed":
				s.Peers = nil
			case "key":
				s.Peers[0].PublicKey = [32]byte{4}
			case "endpoint":
				ep := netip.MustParseAddrPort("192.0.2.9:1234")
				s.Peers[0].Endpoint = &ep
			case "addresses":
				s.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}
			case "reordered":
				s.Peers[0].AllowedIPs[0], s.Peers[0].AllowedIPs[1] = s.Peers[0].AllowedIPs[1], s.Peers[0].AllowedIPs[0]
			}
			cfg := peerConfig(actual, s.Peers, nil)
			if cfg.ReplacePeers {
				t.Fatal("whole peer set replaced")
			}
			if name == "reordered" {
				if len(cfg.Peers) != 0 {
					t.Fatal("address order rewrote peer")
				}
				return
			}
			want := 1
			if name == "key" {
				want = 2
			}
			if len(cfg.Peers) != want {
				t.Fatalf("mutations=%d want=%d", len(cfg.Peers), want)
			}
			if name == "removed" || name == "key" {
				if !cfg.Peers[0].Remove || cfg.Peers[0].PublicKey != actual[0].PublicKey {
					t.Fatal("exact old key not removed")
				}
			}
			pc := cfg.Peers[len(cfg.Peers)-1]
			switch name {
			case "new", "key", "addresses":
				if pc.Remove || pc.PublicKey != wgtypes.Key(s.Peers[0].PublicKey) || !pc.ReplaceAllowedIPs || len(pc.AllowedIPs) != len(s.Peers[0].AllowedIPs) {
					t.Fatal("address change not exact")
				}
				for j, p := range pc.AllowedIPs {
					bits, size := p.Mask.Size()
					want := s.Peers[0].AllowedIPs[j]
					if bits != size || bits != want.Bits() || !p.IP.Equal(net.IP(want.Addr().AsSlice())) {
						t.Fatal("AllowedIP differs from exact authorized host")
					}
				}
			case "endpoint":
				if pc.Remove || pc.PublicKey != wgtypes.Key(s.Peers[0].PublicKey) || pc.Endpoint == nil || pc.Endpoint.String() != "192.0.2.9:1234" || pc.ReplaceAllowedIPs || len(pc.AllowedIPs) != 0 {
					t.Fatal("endpoint-only update changed other state")
				}
			}
		})
	}
}

// AB-10: record the operations sent to a backend, including a learned endpoint.
func TestAB10_EqualReapplyBackendOperations(t *testing.T) {
	s := testSpec(t)
	backend := &peerRecorder{}
	backend.configure(peerConfig(nil, s.Peers, nil))
	if backend.added != 1 {
		t.Fatal("initial peer missing")
	}
	backend.peers[0].Endpoint = net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:51820"))
	backend.added, backend.removed, backend.endpoints = 0, 0, 0
	backend.configure(peerConfig(backend.peers, s.Peers, nil))
	if backend.added != 0 || backend.removed != 0 || backend.endpoints != 0 {
		t.Fatal("equal apply disturbed live peer")
	}
	if backend.peers[0].Endpoint.String() != "192.0.2.1:51820" {
		t.Fatal("learned endpoint lost")
	}
}

type peerRecorder struct {
	peers                     []wgtypes.Peer
	added, removed, endpoints int
}

func (r *peerRecorder) configure(cfg wgtypes.Config) {
	if cfg.ReplacePeers {
		r.removed += len(r.peers)
		r.peers = nil
	}
	for _, p := range cfg.Peers {
		if p.Remove {
			r.removed++
			continue
		}
		r.added++
		if p.Endpoint != nil {
			r.endpoints++
		}
		r.peers = append(r.peers, wgtypes.Peer{PublicKey: p.PublicKey, AllowedIPs: p.AllowedIPs, Endpoint: p.Endpoint})
	}
}
