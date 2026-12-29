//go:build windows

package winroute

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func rawAddr(s string) windows.RawSockaddrInet {
	a := netip.MustParseAddr(s)
	var raw windows.RawSockaddrInet
	if a.Is4() {
		v := (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw))
		v.Family, v.Addr = windows.AF_INET, a.As4()
	} else {
		v := (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw))
		v.Family, v.Addr = windows.AF_INET6, a.As16()
	}
	return raw
}

func defaultRow(index uint32, family uint16, metric uint32) windows.MibIpForwardRow2 {
	dst, gw := "0.0.0.0", "192.0.2.1"
	if family == windows.AF_INET6 {
		dst, gw = "::", "fe80::1"
	}
	return windows.MibIpForwardRow2{
		InterfaceIndex: index, InterfaceLuid: uint64(index) + 100,
		DestinationPrefix: windows.IpAddressPrefix{Prefix: rawAddr(dst)},
		NextHop:           rawAddr(gw), Metric: metric, ValidLifetime: math.MaxUint32,
	}
}

func TestRouteEligibility(t *testing.T) {
	base := defaultRow(7, windows.AF_INET, 9)
	ifi := net.Interface{Index: 7, Name: "uplink", Flags: net.FlagUp}
	ipif := windows.MibIpInterfaceRow{Connected: 1, Metric: 31}
	tests := []struct {
		name   string
		change func(*windows.MibIpForwardRow2, *net.Interface, *windows.MibIpInterfaceRow)
		want   bool
	}{
		{name: "connected", want: true},
		{name: "overlay alias", change: func(_ *windows.MibIpForwardRow2, i *net.Interface, _ *windows.MibIpInterfaceRow) { i.Name = "overlay" }},
		{name: "down", change: func(_ *windows.MibIpForwardRow2, i *net.Interface, _ *windows.MibIpInterfaceRow) { i.Flags = 0 }},
		{name: "loopback interface", change: func(_ *windows.MibIpForwardRow2, i *net.Interface, _ *windows.MibIpInterfaceRow) {
			i.Flags |= net.FlagLoopback
		}},
		{name: "disconnected", change: func(_ *windows.MibIpForwardRow2, _ *net.Interface, i *windows.MibIpInterfaceRow) { i.Connected = 0 }},
		{name: "loopback route", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) { r.Loopback = 1 }},
		{name: "dead route", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) { r.ValidLifetime = 0 }},
		{name: "immortal route", want: true, change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.ValidLifetime, r.Immortal = 0, 1
		}},
		{name: "nondefault prefix", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.DestinationPrefix.PrefixLength = 1
		}},
		{name: "nonzero destination", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.DestinationPrefix.Prefix = rawAddr("192.0.2.0")
		}},
		{name: "mapped nonzero destination", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.DestinationPrefix.Prefix = rawAddr("::ffff:0.0.0.0")
			r.NextHop = rawAddr("fe80::1")
		}},
		{name: "wrong next hop family", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.NextHop = rawAddr("fe80::1")
		}},
		{name: "unknown next hop family", change: func(r *windows.MibIpForwardRow2, _ *net.Interface, _ *windows.MibIpInterfaceRow) {
			r.NextHop.Family = 999
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, i, ip := base, ifi, ipif
			if tt.change != nil {
				tt.change(&r, &i, &ip)
			}
			got, ok := routeFromRow(r, i, ip, "overlay")
			if ok != tt.want {
				t.Fatalf("eligible = %t, want %t", ok, tt.want)
			}
			if ok && (got.Metric != 40 || got.Index != 7 || got.LUID != 107 || got.Family != windows.AF_INET) {
				t.Fatal("route identity or metric differs")
			}
		})
	}
}

func TestMetricSumAndOnLink(t *testing.T) {
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var routes []Route
		for index, pair := range [][2]uint32{{1, 100}, {30, 1}, {math.MaxUint32, math.MaxUint32}} {
			row := defaultRow(uint32(index+1), family, pair[0])
			r, ok := routeFromRow(row, net.Interface{Flags: net.FlagUp}, windows.MibIpInterfaceRow{Connected: 1, Metric: pair[1]}, "")
			if !ok {
				t.Fatal("valid route rejected")
			}
			routes = append(routes, r)
		}
		best, ok := Best(routes, family, false)
		if !ok || best.Index != 2 || best.Metric != 31 || routes[2].Metric != 2*uint64(math.MaxUint32) {
			t.Fatal("selection did not use the full metric sum")
		}
		row := defaultRow(4, family, 0)
		row.NextHop = windows.RawSockaddrInet{}
		onlink, ok := routeFromRow(row, net.Interface{Flags: net.FlagUp}, windows.MibIpInterfaceRow{Connected: 1}, "")
		if !ok || onlink.Gateway.IsValid() {
			t.Fatal("on-link route must have an unspecified gateway")
		}
		routes = append(routes, onlink)
		best, ok = Best(routes, family, false)
		if !ok || best.Index != 4 {
			t.Fatal("on-link default route was not selected")
		}
		best, ok = Best(routes, family, true)
		if !ok || best.Index != 2 {
			t.Fatal("gateway selection did not skip the on-link route")
		}
		if _, ok := Best(nil, family, false); ok {
			t.Fatal("empty table has a default route")
		}
	}
}

func TestBestTiesAndFamilies(t *testing.T) {
	want := Route{Index: 7, LUID: 100, Family: windows.AF_INET, Metric: 40, Gateway: netip.MustParseAddr("192.0.2.1")}
	routes := []Route{
		{Index: 1, LUID: 1, Family: windows.AF_INET6, Gateway: netip.MustParseAddr("fe80::1")},
		{Index: 6, LUID: 200, Family: windows.AF_INET, Metric: 40, Gateway: want.Gateway},
		{Index: 8, LUID: 100, Family: windows.AF_INET, Metric: 40, Gateway: want.Gateway},
		{Index: 7, LUID: 100, Family: windows.AF_INET, Metric: 40, Gateway: netip.MustParseAddr("192.0.2.2")},
		want,
	}
	for range len(routes) * 2 {
		got, ok := Best(routes, windows.AF_INET, true)
		if !ok || got != want {
			t.Fatal("tie result depends on enumeration order")
		}
		routes = append(routes[1:], routes[0])
		slices.Reverse(routes)
	}
}

func TestReadBoundAndFree(t *testing.T) {
	for _, count := range []uint32{0, MaxRows, MaxRows + 1} {
		table := &windows.MibIpForwardTable2{NumEntries: count}
		freed, listed := false, false
		_, err := read("", routeReader{
			table: func(_ uint16, out **windows.MibIpForwardTable2) error { *out = table; return nil },
			free: func(p unsafe.Pointer) {
				freed = p == unsafe.Pointer(table)
			},
			interfaces: func() ([]net.Interface, error) {
				listed = true
				return nil, errors.New("synthetic interface failure")
			},
		})
		if !freed || (count > MaxRows && (!errors.Is(err, ErrTooLarge) || listed)) || (count <= MaxRows && !listed) {
			t.Fatal("table limit or cleanup failed")
		}
	}
	table := &windows.MibIpForwardTable2{}
	freed := false
	_, err := read("", routeReader{
		table: func(_ uint16, out **windows.MibIpForwardTable2) error {
			*out = table
			return errors.New("synthetic table failure")
		},
		free: func(unsafe.Pointer) { freed = true },
	})
	if !freed || !errors.Is(err, ErrRead) {
		t.Fatal("failed table read leaked its allocation")
	}
}

func TestReadCachesFamilyMetrics(t *testing.T) {
	rows := []windows.MibIpForwardRow2{defaultRow(7, windows.AF_INET, 9), defaultRow(7, windows.AF_INET, 8), defaultRow(7, windows.AF_INET6, 7)}
	type table3 struct {
		NumEntries uint32
		Table      [3]windows.MibIpForwardRow2
	}
	table := &table3{NumEntries: 3, Table: [3]windows.MibIpForwardRow2(rows)}
	calls, freed := 0, false
	routes, err := read("overlay", routeReader{
		table: func(family uint16, out **windows.MibIpForwardTable2) error {
			if family != windows.AF_UNSPEC {
				t.Fatal("route read must include both families")
			}
			*out = (*windows.MibIpForwardTable2)(unsafe.Pointer(table))
			return nil
		},
		free: func(unsafe.Pointer) { freed = true },
		interfaces: func() ([]net.Interface, error) {
			return []net.Interface{{Index: 7, Name: "uplink", Flags: net.FlagUp}}, nil
		},
		ipInterface: func(row *windows.MibIpInterfaceRow) error {
			calls++
			row.Connected, row.Metric = 1, 31
			return nil
		},
	})
	if err != nil || len(routes) != 3 || calls != 2 || !freed {
		t.Fatal("route reader did not cache metrics per interface and family")
	}
}

func TestReadNoDefaultIsNotAnError(t *testing.T) {
	table := &windows.MibIpForwardTable2{NumEntries: 1}
	table.Table[0] = defaultRow(7, windows.AF_INET, 9)
	table.Table[0].DestinationPrefix.PrefixLength = 24
	freed := false
	routes, err := read("", routeReader{
		table: func(_ uint16, out **windows.MibIpForwardTable2) error { *out = table; return nil },
		free:  func(unsafe.Pointer) { freed = true },
		interfaces: func() ([]net.Interface, error) {
			return []net.Interface{{Index: 7, Flags: net.FlagUp}}, nil
		},
		ipInterface: func(*windows.MibIpInterfaceRow) error {
			t.Fatal("nondefault route caused a metric lookup")
			return nil
		},
	})
	if err != nil || len(routes) != 0 || !freed {
		t.Fatal("absence of default routes must return an empty result")
	}
}

func TestReadSmoke(t *testing.T) {
	routes, err := Read("")
	if err != nil {
		t.Fatal("reading the host route table failed")
	}
	if len(routes) > MaxRows {
		t.Fatal("route reader exceeded the row limit")
	}
	for _, r := range routes {
		if r.Index == 0 || r.LUID == 0 || (r.Family != windows.AF_INET && r.Family != windows.AF_INET6) {
			t.Fatal("host route has invalid identity or family")
		}
	}
}

func TestAB21ReadErrorsDoNotExposeHostData(t *testing.T) {
	const sensitive = "invented-private-interface"
	row := defaultRow(7, windows.AF_INET, 9)
	for _, failure := range []string{"table", "interfaces", "metric", "nil table"} {
		t.Run(failure, func(t *testing.T) {
			table := &windows.MibIpForwardTable2{NumEntries: 1, Table: [1]windows.MibIpForwardRow2{row}}
			freed := false
			_, err := read("", routeReader{
				table: func(_ uint16, out **windows.MibIpForwardTable2) error {
					if failure == "nil table" {
						return nil
					}
					*out = table
					if failure == "table" {
						return errors.New(sensitive)
					}
					return nil
				},
				free: func(unsafe.Pointer) { freed = true },
				interfaces: func() ([]net.Interface, error) {
					if failure == "interfaces" {
						return nil, errors.New(sensitive)
					}
					return []net.Interface{{Index: 7, Name: sensitive, Flags: net.FlagUp}}, nil
				},
				ipInterface: func(*windows.MibIpInterfaceRow) error { return errors.New(sensitive) },
			})
			if !errors.Is(err, ErrRead) || strings.Contains(err.Error(), sensitive) || freed != (failure != "nil table") {
				t.Fatal("read error exposed host data or leaked the table")
			}
		})
	}
}
