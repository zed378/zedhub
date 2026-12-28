package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/subnet"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestAB18_ValidateDeviceSpecSubnetRoutes(t *testing.T) {
	many := make([]netip.Prefix, subnet.MaxPerNode+1)
	for i := range many {
		many[i] = netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/32", i))
	}
	cases := []struct {
		name    string
		mutate  func(*DeviceSpec)
		wantErr bool
	}{
		{
			name: "valid routes at limit",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = many[:subnet.MaxPerNode]
			},
		},
		{
			name: "overlapping routes of two peers",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
				s.Peers = append(s.Peers, admission.WireGuardPeer{
					PublicKey:  [32]byte{4},
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
					Routes:     []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")},
				})
			},
			wantErr: true,
		},
		{
			name: "route covers own address",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24")}
			},
			wantErr: true,
		},
		{
			name: "route covers peer address",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
			},
			wantErr: true,
		},
		{
			name: "default ipv4 route",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			},
			wantErr: true,
		},
		{
			name: "default ipv6 route",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("::/0")}
			},
			wantErr: true,
		},
		{
			name: "too many routes",
			mutate: func(s *DeviceSpec) {
				s.Peers[0].Routes = many
			},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := testSpec(t)
			tc.mutate(&s)
			err := ValidateDeviceSpec(s)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("got err=%v, want ErrInvalidConfig", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestBuildDeviceSpecCopiesRoutes(t *testing.T) {
	s := testSpec(t)
	s.Peers[0].Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	v := &admission.ValidatedView{
		View:         admission.View{Self: admission.SelfConfig{NodePublicKey: s.PublicKey}},
		SelfPrefixes: s.SelfAddresses,
		Peers:        s.Peers,
	}
	got, err := BuildDeviceSpec(s.PrivateKey, 1234, v)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Peers[0].Routes, s.Peers[0].Routes) {
		t.Fatalf("got routes %v, want %v", got.Peers[0].Routes, s.Peers[0].Routes)
	}
	got.Peers[0].Routes[0] = netip.MustParsePrefix("203.0.113.0/24")
	if v.Peers[0].Routes[0] != netip.MustParsePrefix("192.0.2.0/24") {
		t.Fatalf("BuildDeviceSpec aliased validated view routes: %v", v.Peers[0].Routes)
	}
}

// ADR-214: AllowedIPs includes host addresses and approved routes; withdrawing
// a route replaces AllowedIPs so stale prefixes cannot linger.
func TestPeerConfigRoutesAndWithdrawal(t *testing.T) {
	key := wgtypes.Key{3}
	host4 := netip.MustParsePrefix("100.64.0.2/32")
	host6 := netip.MustParsePrefix("fd00::2/128")
	r1 := netip.MustParsePrefix("192.0.2.0/24")
	r2 := netip.MustParsePrefix("2001:db8:50::/48")
	toIPNet := func(p netip.Prefix) net.IPNet {
		return net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
	}
	wantPrefixes := func(got []net.IPNet, want []netip.Prefix) {
		t.Helper()
		if !sameAllowedIPs(got, want) {
			t.Fatalf("AllowedIPs = %v, want %v", got, want)
		}
	}

	wanted := []admission.WireGuardPeer{{
		PublicKey:  key,
		AllowedIPs: []netip.Prefix{host4, host6},
		Routes:     []netip.Prefix{r1, r2},
	}}
	cfg := peerConfig(nil, wanted, nil)
	if len(cfg.Peers) != 1 || !cfg.Peers[0].ReplaceAllowedIPs {
		t.Fatalf("initial peerConfig = %+v", cfg.Peers)
	}
	wantPrefixes(cfg.Peers[0].AllowedIPs, []netip.Prefix{host4, host6, r1, r2})

	actual := []wgtypes.Peer{{
		PublicKey:  key,
		AllowedIPs: []net.IPNet{toIPNet(host4), toIPNet(host6), toIPNet(r1), toIPNet(r2)},
	}}
	if unchanged := peerConfig(actual, wanted, nil); len(unchanged.Peers) != 0 {
		t.Fatalf("unchanged routes emitted update: %+v", unchanged.Peers)
	}

	withdrawn := []admission.WireGuardPeer{{
		PublicKey:  key,
		AllowedIPs: []netip.Prefix{host4, host6},
		Routes:     []netip.Prefix{r2},
	}}
	cfg = peerConfig(actual, withdrawn, nil)
	if len(cfg.Peers) != 1 || !cfg.Peers[0].ReplaceAllowedIPs {
		t.Fatalf("withdrawn route peerConfig = %+v", cfg.Peers)
	}
	wantPrefixes(cfg.Peers[0].AllowedIPs, []netip.Prefix{host4, host6, r2})
}

func TestSplitLocalConflicts(t *testing.T) {
	p := netip.MustParsePrefix
	local := []netip.Prefix{p("192.0.2.0/24"), p("2001:db8:1::/48")}
	cases := []struct {
		name      string
		routes    []netip.Prefix
		install   []netip.Prefix
		conflicts []netip.Prefix
	}{
		{
			name:      "equal",
			routes:    []netip.Prefix{p("192.0.2.0/24")},
			conflicts: []netip.Prefix{p("192.0.2.0/24")},
		},
		{
			name:      "wider",
			routes:    []netip.Prefix{p("192.0.2.0/23")},
			conflicts: []netip.Prefix{p("192.0.2.0/23")},
		},
		{
			name:      "narrower",
			routes:    []netip.Prefix{p("192.0.2.128/25")},
			conflicts: []netip.Prefix{p("192.0.2.128/25")},
		},
		{
			name:    "disjoint",
			routes:  []netip.Prefix{p("198.51.100.0/24")},
			install: []netip.Prefix{p("198.51.100.0/24")},
		},
		{
			name:    "other family",
			routes:  []netip.Prefix{p("2001:db8:2::/48")},
			install: []netip.Prefix{p("2001:db8:2::/48")},
		},
		{
			name:      "mixed",
			routes:    []netip.Prefix{p("192.0.2.0/25"), p("203.0.113.0/24"), p("2001:db8:1::/32"), p("2001:db8:2::/48")},
			install:   []netip.Prefix{p("203.0.113.0/24"), p("2001:db8:2::/48")},
			conflicts: []netip.Prefix{p("192.0.2.0/25"), p("2001:db8:1::/32")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			install, conflicts := splitLocalConflicts(tc.routes, local)
			if !slices.Equal(install, tc.install) || !slices.Equal(conflicts, tc.conflicts) {
				t.Fatalf("got install=%v conflicts=%v, want install=%v conflicts=%v", install, conflicts, tc.install, tc.conflicts)
			}
		})
	}
}
