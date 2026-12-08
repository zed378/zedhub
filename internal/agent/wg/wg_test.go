package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/admission"
)

func testSpec(t *testing.T) DeviceSpec {
	t.Helper()
	key, err := NewPrivateKey([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	return DeviceSpec{PrivateKey: key, PublicKey: [32]byte{2}, MTU: 1280,
		SelfAddresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		Peers:         []admission.WireGuardPeer{{PublicKey: [32]byte{3}, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32"), netip.MustParsePrefix("fd00::2/128")}}}}
}

func TestDeviceSpecBounds(t *testing.T) {
	if err := ValidateDeviceSpec(testSpec(t)); err != nil {
		t.Fatal(err)
	}
	// ADR-046: isolate the peer-count boundary from key/address uniqueness.
	peers := make([]admission.WireGuardPeer, 50)
	for i := range peers {
		peers[i] = admission.WireGuardPeer{
			PublicKey:  [32]byte{byte(i + 3)},
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 2)}), 32)},
		}
	}
	maximum := testSpec(t)
	maximum.Peers = peers[:49]
	if err := ValidateDeviceSpec(maximum); err != nil {
		t.Fatalf("49 unique peers rejected: %v", err)
	}
	for name, change := range map[string]func(*DeviceSpec){
		"mtu":       func(s *DeviceSpec) { s.MTU = 1420 },
		"wide4":     func(s *DeviceSpec) { s.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("100.64.0.0/24") },
		"wide6":     func(s *DeviceSpec) { s.Peers[0].AllowedIPs[1] = netip.MustParsePrefix("fd00::/64") },
		"self-peer": func(s *DeviceSpec) { s.Peers[0].PublicKey = s.PublicKey },
		"duplicate-key": func(s *DeviceSpec) {
			p := s.Peers[0]
			p.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")}
			s.Peers = append(s.Peers, p)
		},
		"self-address":      func(s *DeviceSpec) { s.Peers[0].AllowedIPs = s.SelfAddresses },
		"duplicate-address": func(s *DeviceSpec) { p := s.Peers[0]; p.PublicKey = [32]byte{4}; s.Peers = append(s.Peers, p) },
		"too-many": func(s *DeviceSpec) {
			s.Peers = peers
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := testSpec(t)
			change(&s)
			if err := ValidateDeviceSpec(s); err == nil || name == "too-many" && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("invalid device spec classification: %v", err)
			}
		})
	}
}

func TestBuildDeviceSpecAndRedaction(t *testing.T) {
	s := testSpec(t)
	v := &admission.ValidatedView{View: admission.View{Self: admission.SelfConfig{NodePublicKey: s.PublicKey}}, SelfPrefixes: s.SelfAddresses, Peers: s.Peers}
	got, err := BuildDeviceSpec(s.PrivateKey, 1234, v)
	if err != nil {
		t.Fatal(err)
	}
	if got.MTU != 1280 || got.ListenPort != 1234 || len(got.Peers[0].AllowedIPs) != 2 {
		t.Fatal("configuration changed")
	}
	got.Peers[0].AllowedIPs[0] = netip.MustParsePrefix("100.64.0.9/32")
	if v.Peers[0].AllowedIPs[0] != s.Peers[0].AllowedIPs[0] || v.Peers[0].AllowedIPs[0].Addr().String() != "100.64.0.2" {
		t.Fatal("device spec aliases validated view")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		if !strings.Contains(fmt.Sprintf(verb, s.PrivateKey), "REDACTED") && fmt.Sprintf(verb, s.PrivateKey) != s.PrivateKey.String() {
			t.Fatal("private key not redacted")
		}
	}
}
