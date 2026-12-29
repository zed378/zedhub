//go:build windows

// Package winroute reads underlay default routes without changing the host (ADR-218).
package winroute

import (
	"errors"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// MaxRows bounds work before accessing the variable-length table (ADR-218).
const MaxRows = 65536

var (
	ErrRead     = errors.New("winroute: route table read failed")
	ErrTooLarge = errors.New("winroute: route table exceeds row limit")
)

// Route uses the LUID for stable identity, not the mutable interface alias.
type Route struct {
	LUID    uint64
	Index   uint32
	Family  uint16
	Metric  uint64
	Gateway netip.Addr
}

type routeReader struct {
	table       func(uint16, **windows.MibIpForwardTable2) error
	free        func(unsafe.Pointer)
	interfaces  func() ([]net.Interface, error)
	ipInterface func(*windows.MibIpInterfaceRow) error
}

// Read excludes the overlay by alias, as net.Interfaces names it on Windows.
func Read(overlay string) ([]Route, error) {
	return read(overlay, routeReader{
		table: windows.GetIpForwardTable2, free: windows.FreeMibTable,
		interfaces: net.Interfaces, ipInterface: windows.GetIpInterfaceEntry,
	})
}

func read(overlay string, api routeReader) ([]Route, error) {
	var table *windows.MibIpForwardTable2
	err := api.table(windows.AF_UNSPEC, &table)
	if table != nil {
		defer api.free(unsafe.Pointer(table)) // #nosec G103 -- table of Windows
	}
	if err != nil || table == nil {
		return nil, ErrRead
	}
	if table.NumEntries > MaxRows {
		return nil, ErrTooLarge
	}
	ifaces, err := api.interfaces()
	if err != nil {
		return nil, ErrRead
	}
	byIndex := make(map[uint32]net.Interface, len(ifaces))
	for _, ifi := range ifaces {
		if ifi.Index > 0 && uint64(ifi.Index) <= uint64(^uint32(0)) {
			byIndex[uint32(ifi.Index)] = ifi
		}
	}
	type key struct {
		luid   uint64
		index  uint32
		family uint16
	}
	metrics := make(map[key]windows.MibIpInterfaceRow)
	var routes []Route
	for _, row := range table.Rows() {
		if !isDefault(row) {
			continue
		}
		ifi, ok := byIndex[row.InterfaceIndex]
		if !ok || !eligibleInterface(ifi, overlay) {
			continue
		}
		k := key{row.InterfaceLuid, row.InterfaceIndex, row.DestinationPrefix.Prefix.Family}
		ipif, cached := metrics[k]
		if !cached {
			ipif = windows.MibIpInterfaceRow{Family: k.family, InterfaceLuid: k.luid, InterfaceIndex: k.index}
			if api.ipInterface(&ipif) != nil {
				// A vanishing interface must not look like a confirmed route removal.
				return nil, ErrRead
			}
			metrics[k] = ipif
		}
		if r, ok := routeFromRow(row, ifi, ipif, overlay); ok {
			routes = append(routes, r)
		}
	}
	return routes, nil
}

func eligibleInterface(ifi net.Interface, overlay string) bool {
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback == 0 && (overlay == "" || ifi.Name != overlay)
}

func isDefault(row windows.MibIpForwardRow2) bool {
	dst := Addr(&row.DestinationPrefix.Prefix)
	return row.DestinationPrefix.PrefixLength == 0 && dst.IsValid() && dst.IsUnspecified() && row.Loopback == 0 && (row.ValidLifetime != 0 || row.Immortal != 0)
}

func routeFromRow(row windows.MibIpForwardRow2, ifi net.Interface, ipif windows.MibIpInterfaceRow, overlay string) (Route, bool) {
	if !isDefault(row) || !eligibleInterface(ifi, overlay) || ipif.Connected == 0 {
		return Route{}, false
	}
	family := row.DestinationPrefix.Prefix.Family
	gw := Addr(&row.NextHop)
	if row.NextHop.Family != windows.AF_UNSPEC && (!gw.IsValid() || row.NextHop.Family != family) {
		return Route{}, false
	}
	if gw.IsUnspecified() {
		gw = netip.Addr{}
	}
	return Route{LUID: row.InterfaceLuid, Index: row.InterfaceIndex, Family: family, Metric: uint64(row.Metric) + uint64(ipif.Metric), Gateway: gw}, true
}

// Addr copies a SOCKADDR_INET without retaining Windows-owned memory.
func Addr(raw *windows.RawSockaddrInet) netip.Addr {
	if raw == nil {
		return netip.Addr{}
	}
	switch raw.Family {
	case windows.AF_INET:
		v := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw)) // #nosec G103 -- family says which member is set
		return netip.AddrFrom4(v.Addr)
	case windows.AF_INET6:
		v := (*windows.RawSockaddrInet6)(unsafe.Pointer(raw)) // #nosec G103 -- family says which member is set
		return netip.AddrFrom16(v.Addr)
	default:
		return netip.Addr{}
	}
}

// Best breaks equal-metric ties by stable identity and then by next hop.
func Best(routes []Route, family uint16, requireGateway bool) (Route, bool) {
	var best Route
	found := false
	for _, r := range routes {
		if r.Family != family || requireGateway && !r.Gateway.IsValid() {
			continue
		}
		if !found || less(r, best) {
			best, found = r, true
		}
	}
	return best, found
}

func less(a, b Route) bool {
	if a.Metric != b.Metric {
		return a.Metric < b.Metric
	}
	if a.LUID != b.LUID {
		return a.LUID < b.LUID
	}
	if a.Index != b.Index {
		return a.Index < b.Index
	}
	return a.Gateway.Compare(b.Gateway) < 0
}
