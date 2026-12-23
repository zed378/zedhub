package portmap

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

const routeHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"

func routeLine(ifname, dst, gw string, flags, metric int, mask string) string {
	hex := func(s string) string {
		a := netip.MustParseAddr(s).As4()
		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(a[:]))
	}
	return fmt.Sprintf("%s\t%s\t%s\t%04X\t0\t0\t%d\t%s\t0\t0\t0   \n", ifname, hex(dst), hex(gw), flags, metric, hex(mask))
}

func TestParseDefaultRoute(t *testing.T) {
	lan := routeLine("eth0", "192.168.1.0", "0.0.0.0", 1, 100, "255.255.255.0")
	for _, tc := range []struct {
		name, table, wantIf, wantGW string
	}{
		{"lowest metric", lan + routeLine("wlan0", "0.0.0.0", "192.168.2.1", 3, 600, "0.0.0.0") + routeLine("eth0", "0.0.0.0", "192.168.1.1", 3, 100, "0.0.0.0"), "eth0", "192.168.1.1"},
		{"overlay ignored", routeLine("zedhub0", "0.0.0.0", "100.64.0.1", 3, 0, "0.0.0.0") + routeLine("eth0", "0.0.0.0", "10.0.0.1", 3, 5, "0.0.0.0"), "eth0", "10.0.0.1"},
		{"no gateway", lan + routeLine("ppp0", "0.0.0.0", "0.0.0.0", 1, 0, "0.0.0.0"), "", ""},
		{"route is down", routeLine("eth0", "0.0.0.0", "10.0.0.1", 2, 0, "0.0.0.0"), "", ""},
		{"half of the address space is no default", routeLine("eth0", "0.0.0.0", "10.0.0.1", 3, 0, "128.0.0.0"), "", ""},
		{"malformed", "eth0\t00000000\tZZ\t0003\t0\t0\t0\t00000000\n\x00\n", "", ""},
		{"empty", "", "", ""},
		{"too large", strings.Repeat("#", maxRouteTable) + "\n" + routeLine("eth0", "0.0.0.0", "10.0.0.1", 3, 0, "0.0.0.0"), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, gw, ok := parseDefaultRoute([]byte(routeHeader+tc.table), "zedhub0")
			if ok != (tc.wantIf != "") || name != tc.wantIf || (ok && gw.String() != tc.wantGW) {
				t.Fatalf("got %q %v %v, want %q %q", name, gw, ok, tc.wantIf, tc.wantGW)
			}
		})
	}
}

func FuzzParseDefaultRoute(f *testing.F) {
	f.Add([]byte(routeHeader + routeLine("eth0", "0.0.0.0", "10.0.0.1", 3, 0, "0.0.0.0")))
	f.Add([]byte("eth0 00000000"))
	f.Fuzz(func(t *testing.T, table []byte) {
		name, gw, ok := parseDefaultRoute(table, "zedhub0")
		if ok && (name == "" || name == "zedhub0" || !gw.Is4() || gw.IsUnspecified()) {
			t.Fatalf("accepted %q %v", name, gw)
		}
	})
}
