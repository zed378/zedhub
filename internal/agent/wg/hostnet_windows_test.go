//go:build windows

package wg

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

func TestHostRows(t *testing.T) {
	for _, s := range []string{"100.64.0.2/32", "10.0.0.0/8", "fd00::2/128", "::/0", "0.0.0.0/0"} {
		p := netip.MustParsePrefix(s)
		route, err := routeRow(7, p)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := destinationOf(route); !ok || got != p || route.InterfaceLuid != 7 || route.NextHop.Family != route.DestinationPrefix.Prefix.Family ||
			route.Protocol != windows.MIB_IPPROTO_NETMGMT || route.ValidLifetime != ^uint32(0) {
			t.Errorf("%s: route row differs", s)
		}
		if next := fromSockaddr(union(&route.NextHop)); !next.IsUnspecified() {
			t.Errorf("%s: next hop %v", s, next)
		}
		addr, err := addressRow(7, p)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := addressOf(addr); !ok || got != p || addr.InterfaceLuid != 7 || addr.DadState != windows.IpDadStatePreferred || addr.SkipAsSource != 0 {
			t.Errorf("%s: address row differs", s)
		}
	}
}

func TestOwnRoutes(t *testing.T) {
	row := func(luid uint64, protocol uint32, s string) windows.MibIpForwardRow2 {
		p := netip.MustParsePrefix(s)
		r := windows.MibIpForwardRow2{InterfaceLuid: luid, Protocol: protocol}
		toSockaddr(union(&r.DestinationPrefix.Prefix), p.Addr())
		r.DestinationPrefix.PrefixLength = uint8(p.Bits())
		return r
	}
	rows := []windows.MibIpForwardRow2{
		row(7, windows.MIB_IPPROTO_NETMGMT, "100.64.0.2/32"),
		row(7, windows.MIB_IPPROTO_LOCAL, "ff00::/8"),
		row(7, windows.MIB_IPPROTO_RIP, "0.0.0.0/0"), // foreign, so the agent removes it
		row(8, windows.MIB_IPPROTO_NETMGMT, "10.0.0.0/8"),
	}
	if got := ownRoutes(rows, 7); !slices.Equal(got, prefixes("100.64.0.2/32", "0.0.0.0/0")) {
		t.Fatalf("routes = %v", got)
	}

	addr := func(luid uint64, s string) windows.MibUnicastIpAddressRow {
		p := netip.MustParsePrefix(s)
		r := windows.MibUnicastIpAddressRow{InterfaceLuid: luid, OnLinkPrefixLength: uint8(p.Bits())}
		toSockaddr(&r.Address, p.Addr())
		return r
	}
	links := []windows.MibIpInterfaceRow{
		{InterfaceLuid: 7, Family: windows.AF_INET, Connected: 1},
		{InterfaceLuid: 8, Family: windows.AF_INET, Connected: 1},
		{InterfaceLuid: 8, Family: windows.AF_INET6},
		{InterfaceLuid: 9, Family: windows.AF_INET},
		{InterfaceLuid: 1, Family: windows.AF_INET, Connected: 1},
	}
	addrs := []windows.MibUnicastIpAddressRow{
		addr(1, "127.0.0.1/8"), addr(7, "100.64.0.1/32"), addr(8, "192.0.2.5/24"), addr(8, "fd01::1/64"), addr(9, "203.0.113.5/24"),
	}
	routes := []windows.MibIpForwardRow2{
		row(8, windows.MIB_IPPROTO_NETMGMT, "0.0.0.0/0"),
		row(8, windows.MIB_IPPROTO_NETMGMT, "10.1.5.0/24"),
		row(8, windows.MIB_IPPROTO_NETMGMT, "10.0.0.0/8"), // wider than the subnet
		row(9, windows.MIB_IPPROTO_NETMGMT, "10.1.6.0/24"),
		row(7, windows.MIB_IPPROTO_NETMGMT, "10.1.0.0/16"),
	}
	if got := otherNetworks(links, addrs, routes, 7, prefixes("10.1.0.0/16")); !slices.Equal(got, prefixes("10.1.5.0/24", "192.0.2.0/24")) {
		t.Fatalf("networks = %v", got)
	}
	if got := otherNetworks(links, addrs, routes, 7, nil); !slices.Equal(got, prefixes("192.0.2.0/24")) {
		t.Fatalf("attached networks = %v", got)
	}
}

func TestQuietAdapter(t *testing.T) {
	noisy := windows.MibIpInterfaceRow{
		Family: windows.AF_INET, ForwardingEnabled: 1, AdvertisingEnabled: 1, WeakHostReceive: 1, UseAutomaticMetric: 1,
		RouterDiscoveryBehavior: 2, DadTransmits: 3, NlMtu: 1500, SitePrefixLength: 64, Metric: 5,
	}
	row := noisy
	quiet(&row, TunnelMTU)
	if !isQuiet(row, TunnelMTU) || row.SitePrefixLength != 0 {
		t.Fatal("quiet row not accepted")
	}
	for name, change := range map[string]func(*windows.MibIpInterfaceRow){
		"forwarding":       func(r *windows.MibIpInterfaceRow) { r.ForwardingEnabled = 1 },
		"router discovery": func(r *windows.MibIpInterfaceRow) { r.RouterDiscoveryBehavior = 1 },
		"weak host":        func(r *windows.MibIpInterfaceRow) { r.WeakHostReceive = 1 },
		"mtu":              func(r *windows.MibIpInterfaceRow) { r.NlMtu = 1500 },
	} {
		changed := row
		change(&changed)
		if isQuiet(changed, TunnelMTU) {
			t.Errorf("%s not seen", name)
		}
	}
}

// Only reads from Windows: the layouts of the tables must fit.
func TestReadsWindowsTables(t *testing.T) {
	var host windowsNetwork
	if found, err := host.exists("zedhub-no-such-adapter"); err != nil || found {
		t.Fatalf("exists = %t, %v", found, err)
	}
	if _, err := host.others(0, prefixes("10.0.0.0/8")); err != nil {
		t.Fatal(err)
	}
	rows, err := addressRows()
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		if p, ok := addressOf(&rows[i]); ok && p.Addr() == netip.MustParseAddr("127.0.0.1") {
			routes, err := routeRows()
			if err != nil || len(routes) == 0 {
				t.Fatalf("routes = %d, %v", len(routes), err)
			}
			if _, err := ipInterface(rows[i].InterfaceLuid, windows.AF_INET); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("no loopback address in the table")
}

func TestAdapterPresent(t *testing.T) {
	row := func(alias string, guid windows.GUID, luid uint64) windows.MibIfRow2 {
		r := windows.MibIfRow2{InterfaceGuid: guid, InterfaceLuid: luid}
		name, err := windows.UTF16FromString(alias)
		if err != nil {
			t.Fatal(err)
		}
		copy(r.Alias[:], name)
		return r
	}
	const alive, dead = 1, 2
	own, foreign := *adapterGUID("zedhub0"), windows.GUID{Data1: 1}
	for name, tc := range map[string]struct {
		row  windows.MibIfRow2
		want bool
	}{
		"own, alive":      {row("zedhub0", own, alive), true},
		"own, other case": {row("ZEDHUB0", own, alive), true},
		"own, left over":  {row("zedhub0", own, dead), false},
		"foreign, alive":  {row("zedhub0", foreign, alive), true},
		"foreign, dead":   {row("zedhub0", foreign, dead), true},
		"other name":      {row("Ethernet", foreign, alive), false},
	} {
		if got := adapterPresent([]windows.MibIfRow2{tc.row}, "zedhub0", func(luid uint64) bool { return luid == alive }); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
