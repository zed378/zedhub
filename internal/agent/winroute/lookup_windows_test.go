//go:build windows

package winroute

import (
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLookup(t *testing.T) {
	type route struct {
		luid   uint64
		prefix string
		metric uint32
	}
	const tunnel, cable, wifi, unplugged = 1, 2, 3, 4
	tests := []struct {
		name   string
		dst    string
		routes []route
		want   uint32
		err    error
	}{
		{"skips the tunnel", "10.1.2.3", []route{{tunnel, "10.1.0.0/16", 0}, {cable, "0.0.0.0/0", 9}}, cable, nil},
		{"longest prefix", "10.1.2.3", []route{{wifi, "0.0.0.0/0", 0}, {cable, "10.1.2.0/24", 99}, {wifi, "10.0.0.0/8", 0}}, cable, nil},
		{"lowest metric", "10.1.2.3", []route{{cable, "0.0.0.0/0", 9}, {wifi, "0.0.0.0/0", 1}, {cable, "0.0.0.0/0", 5}}, wifi, nil},
		{"not connected", "10.1.2.3", []route{{unplugged, "10.1.2.0/24", 0}, {cable, "0.0.0.0/0", 9}}, cable, nil},
		{"IPv6", "2001:db8::1", []route{{tunnel, "2001:db8::/32", 0}, {wifi, "::/0", 1}}, wifi, nil},
		{"only the tunnel", "10.1.2.3", []route{{tunnel, "0.0.0.0/0", 0}, {cable, "192.0.2.0/24", 0}}, 0, ErrNoRoute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const rowsAt = unsafe.Offsetof(windows.MibIpForwardTable2{}.Table)
			buf := make([]uint64, (rowsAt+uintptr(len(tt.routes))*unsafe.Sizeof(windows.MibIpForwardRow2{}))/8+1)
			table := (*windows.MibIpForwardTable2)(unsafe.Pointer(&buf[0]))
			table.NumEntries = uint32(len(tt.routes))
			for i := range table.Rows() {
				p := netip.MustParsePrefix(tt.routes[i].prefix)
				table.Rows()[i] = windows.MibIpForwardRow2{
					InterfaceLuid: tt.routes[i].luid, InterfaceIndex: uint32(tt.routes[i].luid), Metric: tt.routes[i].metric,
					DestinationPrefix: windows.IpAddressPrefix{Prefix: rawAddr(p.Addr().String()), PrefixLength: uint8(p.Bits())},
				}
			}
			freed := false
			got, err := lookup(netip.MustParseAddr(tt.dst), tunnel,
				func(_ uint16, out **windows.MibIpForwardTable2) error { *out = table; return nil },
				func(unsafe.Pointer) { freed = true },
				func(r *windows.MibIpInterfaceRow) error {
					if r.InterfaceLuid != unplugged {
						r.Connected = 1
					}
					return nil
				})
			if got != tt.want || !errors.Is(err, tt.err) || !freed {
				t.Fatalf("interface %d, %v, freed %t", got, err, freed)
			}
		})
	}
	failed := func(uint16, **windows.MibIpForwardTable2) error { return windows.ERROR_ACCESS_DENIED }
	if _, err := lookup(netip.MustParseAddr("192.0.2.1"), 0, failed, nil, nil); !errors.Is(err, ErrRead) {
		t.Fatalf("failed read = %v", err)
	}
	if index, err := Lookup(netip.MustParseAddr("127.0.0.1"), 0); err != nil || index == 0 {
		t.Fatalf("loopback of this computer = %d, %v", index, err)
	}
}
