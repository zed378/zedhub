package netmon

import (
	"encoding/binary"
	"net/netip"
)

// Linux rtnetlink constants kept here so the parser compiles without build tags.
const (
	nlmsgHdrLen  = 16
	ifaddrMsgLen = 8
	rtattrHdrLen = 4

	rtmNewAddr  uint16 = 20
	rtmDelAddr  uint16 = 21
	rtmNewRoute uint16 = 24
	rtmDelRoute uint16 = 25

	afInet  uint8 = 2
	afInet6 uint8 = 10

	ifaAddress uint16 = 1
	ifaLocal   uint16 = 2

	nlaTypeMask uint16 = 0x3fff

	maxNetlinkBytes    = 64 * 1024
	maxNetlinkMessages = 1024
	maxNetlinkAttrs    = 64
)

type netlinkMsg struct {
	isAddr  bool
	isDel   bool
	ifIndex uint32
	addr    netip.Addr
}

// parseNetlinkMessages decodes address and route messages from a netlink
// datagram. It is bounded, never panics, and returns ok=false if input was
// oversized or truncated past maxNetlinkMessages.
func parseNetlinkMessages(data []byte) (msgs []netlinkMsg, ok bool) {
	if len(data) > maxNetlinkBytes {
		return nil, false
	}
	ok = true
	for len(data) >= nlmsgHdrLen {
		msgLen := binary.NativeEndian.Uint32(data[0:4])
		msgType := binary.NativeEndian.Uint16(data[4:6])
		if msgLen < nlmsgHdrLen || uint64(msgLen) > uint64(len(data)) {
			break
		}
		payload := data[nlmsgHdrLen:msgLen]

		switch msgType {
		case rtmNewAddr, rtmDelAddr:
			if msg, valid := parseAddrMessage(msgType == rtmDelAddr, payload); valid {
				if len(msgs) >= maxNetlinkMessages {
					return msgs, false
				}
				msgs = append(msgs, msg)
			}
		case rtmNewRoute, rtmDelRoute:
			if len(msgs) >= maxNetlinkMessages {
				return msgs, false
			}
			msgs = append(msgs, netlinkMsg{isDel: msgType == rtmDelRoute})
		}

		aligned := (uint64(msgLen) + 3) &^ 3
		if aligned > uint64(len(data)) {
			break
		}
		data = data[aligned:]
	}
	return msgs, ok
}

func parseAddrMessage(isDel bool, payload []byte) (netlinkMsg, bool) {
	if len(payload) < ifaddrMsgLen {
		return netlinkMsg{}, false
	}
	family := payload[0]
	if family != afInet && family != afInet6 {
		return netlinkMsg{}, false
	}
	ifIndex := binary.NativeEndian.Uint32(payload[4:8])
	attrs := payload[ifaddrMsgLen:]

	var localAddr, ifaceAddr netip.Addr
	for range maxNetlinkAttrs {
		if len(attrs) < rtattrHdrLen {
			break
		}
		rtaLen := binary.NativeEndian.Uint16(attrs[0:2])
		rtaType := binary.NativeEndian.Uint16(attrs[2:4]) & nlaTypeMask
		if rtaLen < rtattrHdrLen || int(rtaLen) > len(attrs) {
			break
		}
		val := attrs[rtattrHdrLen:rtaLen]
		switch rtaType {
		case ifaLocal:
			if a, valid := parseFamilyAddr(family, val); valid {
				localAddr = a
			}
		case ifaAddress:
			if a, valid := parseFamilyAddr(family, val); valid {
				ifaceAddr = a
			}
		}
		aligned := (int(rtaLen) + 3) &^ 3
		if aligned > len(attrs) {
			break
		}
		attrs = attrs[aligned:]
	}

	// Prefer IFA_LOCAL over IFA_ADDRESS because on IPv4 point-to-point links
	// IFA_ADDRESS holds the peer address.
	addr := localAddr
	if !addr.IsValid() {
		addr = ifaceAddr
	}
	return netlinkMsg{
		isAddr:  true,
		isDel:   isDel,
		ifIndex: ifIndex,
		addr:    addr,
	}, true
}

func parseFamilyAddr(family uint8, val []byte) (netip.Addr, bool) {
	switch family {
	case afInet:
		if len(val) != 4 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(val)), true
	case afInet6:
		if len(val) != 16 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(val)).Unmap(), true
	default:
		return netip.Addr{}, false
	}
}
