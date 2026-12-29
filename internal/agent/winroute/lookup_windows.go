//go:build windows

package winroute

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrNoRoute reports that nothing but the tunnel leads to an address.
var ErrNoRoute = windows.WSAENETUNREACH

// Lookup returns the interface that Windows would use for dst if the tunnel did
// not exist.
func Lookup(dst netip.Addr, tunnel uint64) (uint32, error) {
	return lookup(dst.Unmap(), tunnel, windows.GetIpForwardTable2, windows.FreeMibTable, windows.GetIpInterfaceEntry)
}

func lookup(dst netip.Addr, tunnel uint64, read func(uint16, **windows.MibIpForwardTable2) error, free func(unsafe.Pointer), iface func(*windows.MibIpInterfaceRow) error) (uint32, error) {
	family := uint16(windows.AF_INET6)
	if dst.Is4() {
		family = windows.AF_INET
	}
	var table *windows.MibIpForwardTable2
	err := read(family, &table)
	if table != nil {
		defer free(unsafe.Pointer(table)) // #nosec G103 -- table of Windows
	}
	if err != nil || table == nil {
		return 0, ErrRead
	}
	if table.NumEntries > MaxRows {
		return 0, ErrTooLarge
	}
	var (
		index  uint32
		length = -1
		metric uint64
	)
	rows := table.Rows()
	for i := range rows {
		row := &rows[i]
		p := netip.PrefixFrom(Addr(&row.DestinationPrefix.Prefix), int(row.DestinationPrefix.PrefixLength))
		if row.InterfaceLuid == tunnel || !p.Contains(dst.WithZone("")) || p.Bits() < length {
			continue
		}
		link := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: row.InterfaceLuid}
		if iface(&link) != nil || link.Connected == 0 {
			continue // It went away, or its cable is out.
		}
		if m := uint64(row.Metric) + uint64(link.Metric); p.Bits() > length || m < metric {
			index, length, metric = row.InterfaceIndex, p.Bits(), m
		}
	}
	if length < 0 {
		return 0, ErrNoRoute
	}
	return index, nil
}
