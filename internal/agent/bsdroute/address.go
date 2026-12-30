package bsdroute

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// The kernel structures and request numbers are the same on Intel and Apple
// silicon. The address requests carry the size of their structure in bits 16 to
// 28, which the tests compare with what is built here.
const (
	ifNameSize = 16 // IFNAMSIZ

	addAddress4    = 0x8040691a // SIOCAIFADDR, struct ifaliasreq
	deleteAddress4 = 0x80206919 // SIOCDIFADDR, struct ifreq
	addAddress6    = 0x8080691a // SIOCAIFADDR_IN6, struct in6_aliasreq
	deleteAddress6 = 0x81206919 // SIOCDIFADDR_IN6, struct in6_ifreq

	sockaddr4Size, sockaddr6Size = 16, 28
	afInet, afInet6              = 2, 30

	noDuplicateCheck = 0x20       // IN6_IFF_NODAD: nobody else is on the tunnel
	forever          = 0xffffffff // ND6_INFINITE_LIFETIME
)

type addressRequest struct {
	family int
	number uint
	data   []byte
}

// putSockaddr writes a BSD socket address, which starts with its own length.
func putSockaddr(b []byte, a netip.Addr) {
	if a.Is4() {
		b[0], b[1] = sockaddr4Size, afInet
		copy(b[4:], a.AsSlice())
		return
	}
	b[0], b[1] = sockaddr6Size, afInet6
	copy(b[8:], a.AsSlice())
}

// newAddressRequest builds the request that adds or removes one address of a
// point-to-point interface.
func newAddressRequest(ifName string, p netip.Prefix, add bool) (addressRequest, error) {
	a := p.Addr()
	if !p.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || ifName == "" || len(ifName) >= ifNameSize {
		return addressRequest{}, ErrInvalidRoute
	}
	mask, _ := netip.AddrFromSlice(net.CIDRMask(p.Bits(), a.BitLen()))
	var r addressRequest
	switch {
	case a.Is4() && add:
		r = addressRequest{afInet, addAddress4, make([]byte, ifNameSize+3*sockaddr4Size)}
		putSockaddr(r.data[ifNameSize+sockaddr4Size:], a) // IPv4 needs a far end. It is the node itself.
		putSockaddr(r.data[ifNameSize+2*sockaddr4Size:], mask)
	case a.Is4():
		r = addressRequest{afInet, deleteAddress4, make([]byte, ifNameSize+sockaddr4Size)}
	case add:
		r = addressRequest{afInet6, addAddress6, make([]byte, 128)}
		putSockaddr(r.data[ifNameSize+2*sockaddr6Size:], mask)
		flags := ifNameSize + 3*sockaddr6Size
		binary.LittleEndian.PutUint32(r.data[flags:], noDuplicateCheck)
		binary.LittleEndian.PutUint32(r.data[flags+20:], forever) // valid lifetime
		binary.LittleEndian.PutUint32(r.data[flags+24:], forever) // preferred lifetime
	default:
		r = addressRequest{afInet6, deleteAddress6, make([]byte, 288)}
	}
	copy(r.data, ifName)
	putSockaddr(r.data[ifNameSize:], a)
	return r, nil
}
