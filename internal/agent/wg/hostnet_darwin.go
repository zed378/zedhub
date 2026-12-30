//go:build darwin

package wg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/zed378/zedhub/internal/agent/bsdroute"
)

var errAdapter = errors.New("wg: adapter settings differ")

// macNetwork uses ioctl and route messages and no command of the system. Its
// adapter identity is the interface index.
type macNetwork struct{}

func macInterface(id uint64) (*net.Interface, error) {
	return net.InterfaceByIndex(int(id)) // #nosec G115 -- came from an interface index
}

func (macNetwork) exists(name string) (bool, error) {
	all, err := net.Interfaces()
	return slices.ContainsFunc(all, func(i net.Interface) bool { return i.Name == name }), err
}

// prepare has only the state to set: the kernel does not configure a new utun
// interface, except for an IPv6 link-local address that the packet filter ignores.
func (n macNetwork) prepare(_ context.Context, id uint64, mtu uint32) error {
	ifi, err := macInterface(id)
	if err != nil {
		return err
	}
	if err := bsdroute.SetUp(ifi.Name); err != nil {
		return err
	}
	return n.ready(id, mtu)
}

func (macNetwork) ready(id uint64, mtu uint32) error {
	ifi, err := macInterface(id)
	if err != nil {
		return err
	}
	if ifi.MTU != int(mtu) || ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagPointToPoint == 0 {
		return errAdapter
	}
	return nil
}

func (macNetwork) addrs(id uint64) ([]netip.Prefix, error) {
	ifi, err := macInterface(id)
	if err != nil {
		return nil, err
	}
	return interfacePrefixes(ifi)
}

// interfacePrefixes leaves out the link-local addresses that the kernel manages.
func interfacePrefixes(ifi *net.Interface) ([]netip.Prefix, error) {
	list, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range list {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		ones, bits := ipNet.Mask.Size()
		if addr = addr.Unmap(); !ok || bits != addr.BitLen() {
			return nil, errAdapter
		}
		if !addr.Is6() || !addr.IsLinkLocalUnicast() {
			out = append(out, netip.PrefixFrom(addr, ones))
		}
	}
	return out, nil
}

func (macNetwork) addAddr(id uint64, p netip.Prefix) error {
	ifi, err := macInterface(id)
	if err != nil {
		return err
	}
	return bsdroute.AddAddress(ifi.Name, p)
}

func (macNetwork) delAddr(id uint64, p netip.Prefix) error {
	ifi, err := macInterface(id)
	if err != nil {
		return err
	}
	return bsdroute.DeleteAddress(ifi.Name, p)
}

func (macNetwork) routes(id uint64) ([]netip.Prefix, error) {
	all, err := bsdroute.Read()
	if err != nil {
		return nil, err
	}
	return bsdroute.StaticRoutes(all, int(id)), nil // #nosec G115 -- came from an interface index
}

func (macNetwork) addRoute(id uint64, p netip.Prefix) error {
	return bsdroute.Add(p, int(id)) // #nosec G115 -- came from an interface index
}

func (macNetwork) delRoute(id uint64, p netip.Prefix) error {
	if err := bsdroute.Delete(p, int(id)); !errors.Is(err, bsdroute.ErrRouteNotFound) { // #nosec G115 -- came from an interface index
		return err
	}
	return nil
}

func (macNetwork) others(id uint64, subnets []netip.Prefix) ([]netip.Prefix, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	connected := make(map[int]bool, len(all))
	for i := range all {
		if all[i].Flags&net.FlagUp == 0 || all[i].Flags&net.FlagLoopback != 0 || uint64(all[i].Index) == id { // #nosec G115 -- a positive index
			continue
		}
		connected[all[i].Index] = true
		prefixes, err := interfacePrefixes(&all[i])
		if err != nil {
			return nil, err
		}
		for _, p := range prefixes {
			out = append(out, p.Masked())
		}
	}
	if len(subnets) != 0 {
		routes, err := bsdroute.Read()
		if err != nil {
			return nil, err
		}
		out = append(out, bsdroute.RoutesWithin(routes, connected, subnets)...)
	}
	return sortedUniquePrefixes(out), nil
}
