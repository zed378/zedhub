//go:build windows

package ping

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestAB10_ProbeNeedsTheAdapter(t *testing.T) {
	for _, target := range []string{"100.64.0.2", "fd00::2"} {
		conn, err := openPacketConn(context.Background(), "zedhub-none", netip.MustParseAddr(target))
		if conn != nil || !errors.Is(err, ErrProbeFailed) {
			t.Errorf("%s without an adapter = %v, %v", target, conn, err)
		}
	}
}

func TestLocalAddress(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("100.64.0.1"), Mask: net.CIDRMask(32, 32)},
		&net.IPNet{IP: net.ParseIP("fd00::1"), Mask: net.CIDRMask(128, 128)},
	}
	if a, ok := localAddress(addrs, true); !ok || a.String() != "100.64.0.1" {
		t.Errorf("IPv4 = %v, %t", a, ok)
	}
	if a, ok := localAddress(addrs, false); !ok || a.String() != "fd00::1" {
		t.Errorf("IPv6 = %v, %t", a, ok)
	}
	if _, ok := localAddress(addrs[:1], false); ok {
		t.Error("a link-local address was used")
	}
}

func TestICMPv6Checksum(t *testing.T) {
	src, dst := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	request := buildRequest(dst, 7, 9, []byte("odd"))
	sent := withICMPv6Checksum(request, src, dst)
	if request[2] != 0 || request[3] != 0 {
		t.Fatal("the request itself changed")
	}
	// Over a packet with its checksum the sum is zero.
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, 0, 0, byte(len(sent)), 0, 0, 0, 58)
	if checksum(append(pseudo, sent...)) != 0 || checksum(sent) == 0 {
		t.Fatal("wrong checksum")
	}
}
