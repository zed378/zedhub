//go:build windows

package wg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxIPRows bounds every table that Windows returns.
const maxIPRows = 1 << 16

var (
	errHostRows = errors.New("wg: too many rows in a table of Windows")
	errAdapter  = errors.New("wg: adapter settings differ")

	iphlpapi                      = windows.NewLazySystemDLL("iphlpapi.dll")
	procSetIPInterfaceEntry       = iphlpapi.NewProc("SetIpInterfaceEntry")
	procInitializeUnicastAddress  = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastAddressEntry = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procDeleteUnicastAddressEntry = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procInitializeForwardEntry    = iphlpapi.NewProc("InitializeIpForwardEntry")
	procCreateForwardEntry        = iphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteForwardEntry        = iphlpapi.NewProc("DeleteIpForwardEntry2")
)

// callRow calls a function that takes one row and returns a Windows error code.
func callRow(proc *windows.LazyProc, row unsafe.Pointer) error {
	if err := proc.Find(); err != nil {
		return err
	}
	if code, _, _ := proc.Call(uintptr(row)); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}

// copyTable copies the rows of a table and frees it.
func copyTable[T any](table unsafe.Pointer, count uint32, first *T) ([]T, error) {
	defer windows.FreeMibTable(table)
	if count > maxIPRows {
		return nil, errHostRows
	}
	return slices.Clone(unsafe.Slice(first, count)), nil // #nosec G103 -- Windows allocated count rows
}

// windowsNetwork uses the IP Helper API and no command of the system.
type windowsNetwork struct{}

func (windowsNetwork) exists(name string) (bool, error) {
	var table *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfEntryNormalWithoutStatistics, &table); err != nil {
		return false, err
	}
	rows, err := copyTable(unsafe.Pointer(table), table.NumEntries, &table.Table[0]) // #nosec G103 -- table of Windows
	if err != nil {
		return false, err
	}
	return adapterPresent(rows, name, hasIP), nil
}

// adapterPresent ignores the row that Windows can keep for minutes after an
// adapter of this agent is gone, for example after a crash. It has our identity
// and no IP interface, so it has no address and no route either.
func adapterPresent(rows []windows.MibIfRow2, name string, hasIP func(luid uint64) bool) bool {
	return slices.ContainsFunc(rows, func(r windows.MibIfRow2) bool {
		return strings.EqualFold(windows.UTF16ToString(r.Alias[:]), name) &&
			(r.InterfaceGuid != *adapterGUID(name) || hasIP(r.InterfaceLuid))
	})
}

// hasIP is false only when Windows says that both families are absent.
func hasIP(luid uint64) bool {
	return slices.ContainsFunc([]uint16{windows.AF_INET, windows.AF_INET6}, func(family uint16) bool {
		_, err := ipInterface(luid, family)
		return !errors.Is(err, windows.ERROR_NOT_FOUND)
	})
}

func ipInterface(luid uint64, family uint16) (windows.MibIpInterfaceRow, error) {
	row := windows.MibIpInterfaceRow{Family: family, InterfaceLuid: luid}
	err := windows.GetIpInterfaceEntry(&row)
	return row, err
}

// quiet changes the row so that Windows adds no route or announcement of its own
// to the adapter, and does not forward to or from it. Windows refuses to switch
// link-local addresses off here, so Apply removes them like any other address.
func quiet(row *windows.MibIpInterfaceRow, mtu uint32) {
	row.AdvertisingEnabled, row.ForwardingEnabled, row.AdvertiseDefaultRoute = 0, 0, 0
	row.WeakHostSend, row.WeakHostReceive = 0, 0
	row.ManagedAddressConfigurationSupported, row.OtherStatefulConfigurationSupported = 0, 0
	row.RouterDiscoveryBehavior = 0 // disabled
	row.DadTransmits = 0
	row.UseAutomaticMetric, row.Metric = 0, 0
	row.NlMtu = mtu
	if row.Family == windows.AF_INET {
		row.SitePrefixLength = 0 // Set refuses the value that Get returns.
	}
}

func isQuiet(row windows.MibIpInterfaceRow, mtu uint32) bool {
	want := row
	quiet(&want, mtu)
	// Windows reports its own values for these two.
	want.SitePrefixLength, want.Metric = row.SitePrefixLength, row.Metric
	return want == row
}

func (windowsNetwork) prepare(ctx context.Context, luid uint64, mtu uint32) error {
	deadline := time.Now().Add(2 * time.Second) // initial value
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		row, err := ipInterface(luid, family)
		for errors.Is(err, windows.ERROR_NOT_FOUND) && time.Now().Before(deadline) {
			// The IP stack binds to a new adapter a moment after it appears.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
			row, err = ipInterface(luid, family)
		}
		if errors.Is(err, windows.ERROR_NOT_FOUND) && family == windows.AF_INET6 {
			continue // IPv6 is switched off on this computer.
		}
		if err != nil {
			return fmt.Errorf("read interface: %w", err)
		}
		quiet(&row, mtu)
		if err := callRow(procSetIPInterfaceEntry, unsafe.Pointer(&row)); err != nil { // #nosec G103 -- row of the documented type
			return fmt.Errorf("set interface: %w", err)
		}
	}
	return nil
}

func (windowsNetwork) ready(luid uint64, mtu uint32) error {
	for _, family := range []uint16{windows.AF_INET, windows.AF_INET6} {
		row, err := ipInterface(luid, family)
		if errors.Is(err, windows.ERROR_NOT_FOUND) && family == windows.AF_INET6 {
			continue
		}
		if err != nil {
			return err
		}
		if !isQuiet(row, mtu) {
			return errAdapter
		}
	}
	return nil
}

func addressRows() ([]windows.MibUnicastIpAddressRow, error) {
	var table *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	return copyTable(unsafe.Pointer(table), table.NumEntries, &table.Table[0]) // #nosec G103 -- table of Windows
}

func routeRows() ([]windows.MibIpForwardRow2, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	return copyTable(unsafe.Pointer(table), table.NumEntries, &table.Table[0]) // #nosec G103 -- table of Windows
}

func fromSockaddr(raw *windows.RawSockaddrInet6) netip.Addr {
	switch raw.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(raw)).Addr) // #nosec G103 -- family says which member is set
	case windows.AF_INET6:
		return netip.AddrFrom16(raw.Addr)
	}
	return netip.Addr{}
}

func toSockaddr(raw *windows.RawSockaddrInet6, a netip.Addr) {
	*raw = windows.RawSockaddrInet6{}
	if a.Is4() {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(raw)) // #nosec G103 -- smaller member of the same union
		v4.Family, v4.Addr = windows.AF_INET, a.As4()
		return
	}
	raw.Family, raw.Addr = windows.AF_INET6, a.As16()
}

// union returns the IPv6 view of a SOCKADDR_INET, which is its largest member.
func union(raw *windows.RawSockaddrInet) *windows.RawSockaddrInet6 {
	return (*windows.RawSockaddrInet6)(unsafe.Pointer(raw)) // #nosec G103 -- same size and alignment
}

func addressOf(row *windows.MibUnicastIpAddressRow) (netip.Prefix, bool) {
	p := netip.PrefixFrom(fromSockaddr(&row.Address), int(row.OnLinkPrefixLength))
	return p, p.IsValid()
}

func destinationOf(row *windows.MibIpForwardRow2) (netip.Prefix, bool) {
	p := netip.PrefixFrom(fromSockaddr(union(&row.DestinationPrefix.Prefix)), int(row.DestinationPrefix.PrefixLength))
	return p, p.IsValid()
}

func (windowsNetwork) addrs(luid uint64) ([]netip.Prefix, error) {
	rows, err := addressRows()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for i := range rows {
		if p, ok := addressOf(&rows[i]); ok && rows[i].InterfaceLuid == luid {
			out = append(out, p)
		}
	}
	return out, nil
}

func addressRow(luid uint64, p netip.Prefix) (*windows.MibUnicastIpAddressRow, error) {
	if err := procInitializeUnicastAddress.Find(); err != nil {
		return nil, err
	}
	row := new(windows.MibUnicastIpAddressRow)
	_, _, _ = procInitializeUnicastAddress.Call(uintptr(unsafe.Pointer(row))) // #nosec G103 -- fills in the defaults, returns nothing
	row.InterfaceLuid = luid
	toSockaddr(&row.Address, p.Addr())
	row.OnLinkPrefixLength = uint8(p.Bits()) // #nosec G115 -- 0 to 128
	row.DadState = windows.IpDadStatePreferred
	return row, nil
}

func (windowsNetwork) addAddr(luid uint64, p netip.Prefix) error {
	row, err := addressRow(luid, p)
	if err != nil {
		return err
	}
	return callRow(procCreateUnicastAddressEntry, unsafe.Pointer(row)) // #nosec G103 -- row of the documented type
}

func (windowsNetwork) delAddr(luid uint64, p netip.Prefix) error {
	row, err := addressRow(luid, p)
	if err != nil {
		return err
	}
	if err := callRow(procDeleteUnicastAddressEntry, unsafe.Pointer(row)); !errors.Is(err, windows.ERROR_NOT_FOUND) { // #nosec G103 -- row of the documented type
		return err
	}
	return nil
}

// routes leaves out what Windows itself adds for each address and for multicast.
func (windowsNetwork) routes(luid uint64) ([]netip.Prefix, error) {
	rows, err := routeRows()
	if err != nil {
		return nil, err
	}
	return ownRoutes(rows, luid), nil
}

func ownRoutes(rows []windows.MibIpForwardRow2, luid uint64) []netip.Prefix {
	var out []netip.Prefix
	for i := range rows {
		if rows[i].InterfaceLuid != luid || rows[i].Protocol == windows.MIB_IPPROTO_LOCAL {
			continue
		}
		if p, ok := destinationOf(&rows[i]); ok {
			out = append(out, p)
		}
	}
	return out
}

func routeRow(luid uint64, p netip.Prefix) (*windows.MibIpForwardRow2, error) {
	if err := procInitializeForwardEntry.Find(); err != nil {
		return nil, err
	}
	row := new(windows.MibIpForwardRow2)
	_, _, _ = procInitializeForwardEntry.Call(uintptr(unsafe.Pointer(row))) // #nosec G103 -- fills in the defaults, returns nothing
	row.InterfaceLuid = luid
	toSockaddr(union(&row.DestinationPrefix.Prefix), p.Addr())
	row.DestinationPrefix.PrefixLength = uint8(p.Bits()) // #nosec G115 -- 0 to 128
	row.NextHop.Family = row.DestinationPrefix.Prefix.Family
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	return row, nil
}

func (windowsNetwork) addRoute(luid uint64, p netip.Prefix) error {
	row, err := routeRow(luid, p)
	if err != nil {
		return err
	}
	return callRow(procCreateForwardEntry, unsafe.Pointer(row)) // #nosec G103 -- row of the documented type
}

// delRoute removes every route to p on the adapter, also one with a next hop that
// the agent never sets.
func (windowsNetwork) delRoute(luid uint64, p netip.Prefix) error {
	rows, err := routeRows()
	if err != nil {
		return err
	}
	for i := range rows {
		dst, ok := destinationOf(&rows[i])
		if !ok || dst != p || rows[i].InterfaceLuid != luid || rows[i].Protocol == windows.MIB_IPPROTO_LOCAL {
			continue
		}
		if err := callRow(procDeleteForwardEntry, unsafe.Pointer(&rows[i])); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) { // #nosec G103 -- row of the documented type
			return err
		}
	}
	return nil
}

func (windowsNetwork) others(luid uint64, subnets []netip.Prefix) ([]netip.Prefix, error) {
	var table *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	links, err := copyTable(unsafe.Pointer(table), table.NumEntries, &table.Table[0]) // #nosec G103 -- table of Windows
	if err != nil {
		return nil, err
	}
	addrs, err := addressRows()
	if err != nil {
		return nil, err
	}
	var routes []windows.MibIpForwardRow2
	if len(subnets) != 0 {
		if routes, err = routeRows(); err != nil {
			return nil, err
		}
	}
	return otherNetworks(links, addrs, routes, luid, subnets), nil
}

// otherNetworks skips adapters without a connection: Windows keeps their addresses
// and routes, but uses neither.
func otherNetworks(links []windows.MibIpInterfaceRow, addrs []windows.MibUnicastIpAddressRow, routes []windows.MibIpForwardRow2, own uint64, subnets []netip.Prefix) []netip.Prefix {
	type link struct {
		luid   uint64
		family uint16
	}
	connected := make(map[link]bool, len(links))
	for i := range links {
		if links[i].Connected != 0 && links[i].InterfaceLuid != own {
			connected[link{links[i].InterfaceLuid, links[i].Family}] = true
		}
	}
	var out []netip.Prefix
	for i := range addrs {
		p, ok := addressOf(&addrs[i])
		if ok && !p.Addr().IsLoopback() && connected[link{addrs[i].InterfaceLuid, addrs[i].Address.Family}] {
			out = append(out, p.Masked())
		}
	}
	for i := range routes {
		p, ok := destinationOf(&routes[i])
		if ok && p.Bits() > 0 && connected[link{routes[i].InterfaceLuid, routes[i].DestinationPrefix.Prefix.Family}] &&
			slices.ContainsFunc(subnets, func(s netip.Prefix) bool { return s.Bits() <= p.Bits() && s.Contains(p.Addr()) }) {
			out = append(out, p)
		}
	}
	return sortedUniquePrefixes(out)
}
