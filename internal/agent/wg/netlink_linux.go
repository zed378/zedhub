//go:build linux

package wg

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// zedhubRouteProtocol marks host routes installed by zedhubd in RT_TABLE_MAIN.
	zedhubRouteProtocol uint8 = 99

	// subnetRouteMetric lets every other route of the host to the same prefix win,
	// also one that appears before the agent notices it (ADR-214, initial value).
	subnetRouteMetric uint32 = 32000

	netlinkIOTimeout = 5 * time.Second
	// ADR-120, PG-35: initial values for one whole dump, not each multipart
	// read. Larger host dumps still fail closed (AB-05).
	netlinkMaxBytes    = 256 << 10
	netlinkMaxMessages = netlinkMaxBytes / unix.SizeofNlMsghdr
)

type linkInfo struct {
	Index int32
	Flags uint32
	MTU   uint32
	Kind  string
	Name  string
}

type netlinkClient struct {
	fd        int
	seq       atomic.Uint32
	ctx       context.Context
	uncertain bool
}

func openNetlinkClient() (*netlinkClient, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink socket: %w", err)
	}
	tv := unix.NsecToTimeval(netlinkIOTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("netlink receive timeout: %w", err)
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("netlink send timeout: %w", err)
	}

	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("netlink bind: %w", err)
	}
	return &netlinkClient{fd: fd}, nil
}

func (c *netlinkClient) close() error {
	if c == nil || c.fd < 0 {
		return nil
	}
	fd := c.fd
	c.fd = -1
	return unix.Close(fd)
}

func nlAlign(n int) int {
	return (n + 3) &^ 3
}

func checkedNetlinkLength(length uint32, remaining int) (int, bool) {
	if remaining < 0 || length < uint32(unix.SizeofNlMsghdr) || uint64(length) > uint64(remaining) {
		return 0, false
	}
	return int(length), true // #nosec G115 -- length is bounded by non-negative int remaining
}

func appendAttr(buf []byte, typ uint16, val []byte) []byte {
	rawLen := 4 + len(val)
	aligned := nlAlign(rawLen)
	start := len(buf)
	buf = append(buf, make([]byte, aligned)...)
	binary.NativeEndian.PutUint16(buf[start:start+2], uint16(rawLen)) // #nosec G115 -- netlink attr fits uint16
	binary.NativeEndian.PutUint16(buf[start+2:start+4], typ)
	copy(buf[start+4:start+rawLen], val)
	return buf
}

func appendNestedAttr(buf []byte, typ uint16, inner []byte) []byte {
	return appendAttr(buf, typ|unix.NLA_F_NESTED, inner)
}

func appendUint32Attr(buf []byte, typ uint16, v uint32) []byte {
	var raw [4]byte
	binary.NativeEndian.PutUint32(raw[:], v)
	return appendAttr(buf, typ, raw[:])
}

func buildNetlinkMsg(msgType, flags uint16, seq uint32, body []byte) []byte {
	total := nlAlign(unix.SizeofNlMsghdr + len(body))
	msg := make([]byte, total)
	binary.NativeEndian.PutUint32(msg[0:4], uint32(total)) // #nosec G115 -- netlink message bounded
	binary.NativeEndian.PutUint16(msg[4:6], msgType)
	binary.NativeEndian.PutUint16(msg[6:8], flags)
	binary.NativeEndian.PutUint32(msg[8:12], seq)
	binary.NativeEndian.PutUint32(msg[12:16], 0)
	copy(msg[unix.SizeofNlMsghdr:], body)
	return msg
}

type parsedNLMsg struct {
	hdr  unix.NlMsghdr
	data []byte
}

func (c *netlinkClient) roundTrip(msgType, flags uint16, body []byte) (result []parsedNLMsg, resultErr error) {
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, netlinkIOTimeout)
	defer cancel()
	seq := c.seq.Add(1)
	req := buildNetlinkMsg(msgType, flags, seq, body)
	for {
		if err := waitNetlink(ctx, c.fd, unix.POLLOUT); err != nil {
			return nil, err
		}
		err := unix.Sendto(c.fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("netlink send: %w", err)
		}
		break
	}
	defer func() {
		var errno unix.Errno
		if resultErr != nil && !errors.As(resultErr, &errno) && msgType != unix.RTM_GETLINK && msgType != unix.RTM_GETADDR && msgType != unix.RTM_GETROUTE {
			// P1-09: after sending, a failed receive cannot establish the
			// mutation outcome. Require isolation before another apply.
			c.uncertain = true
			resultErr = errors.Join(ErrOutcomeUnknown, resultErr)
		}
	}()
	return readNetlinkDump(ctx, seq, flags&unix.NLM_F_DUMP != 0, func(buf []byte) (int, error) {
		for {
			if err := waitNetlink(ctx, c.fd, unix.POLLIN); err != nil {
				return 0, err
			}
			n, _, flags, from, err := unix.Recvmsg(c.fd, buf, nil, 0)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return 0, fmt.Errorf("netlink recv: %w", err)
			}
			sender, ok := from.(*unix.SockaddrNetlink)
			if !ok || sender.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
				return 0, errors.New("netlink: invalid or truncated datagram")
			}
			return n, nil
		}
	})
}

func waitNetlink(ctx context.Context, fd int, events int16) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// P1-09 uses the existing link-wait polling granularity to observe
		// cancellation without a detached syscall goroutine or fd-close race.
		fds := []unix.PollFd{{Fd: int32(fd), Events: events}} // #nosec G115 -- fd comes from unix.Socket
		_, err := unix.Poll(fds, 20)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("netlink: socket unavailable")
		}
		if fds[0].Revents&events != 0 {
			return ctx.Err()
		}
	}
}

func readNetlinkDump(ctx context.Context, seq uint32, isDump bool, receive func([]byte) (int, error)) (result []parsedNLMsg, resultErr error) {
	var out []parsedNLMsg
	buf := make([]byte, netlinkMaxBytes)
	defer clear(buf)
	defer func() {
		// AB-21: an incomplete dump has no caller to clear its copied data.
		if resultErr != nil {
			for _, msg := range out {
				clear(msg.data)
			}
		}
	}()
	bytesRead, messages := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := receive(buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, fmt.Errorf("netlink recv: %w", err)
		}
		if n <= 0 || n > len(buf) || n > netlinkMaxBytes-bytesRead {
			return nil, errors.New("netlink: response byte limit exceeded")
		}
		bytesRead += n
		// Count all headers, including unrelated sequences and terminators,
		// so they cannot bypass resource accounting (P1-09, AB-04).
		for offset := 0; offset+unix.SizeofNlMsghdr <= n; {
			messages++
			if messages > netlinkMaxMessages {
				return nil, errors.New("netlink: response message limit exceeded")
			}
			size, ok := checkedNetlinkLength(binary.NativeEndian.Uint32(buf[offset:offset+4]), n-offset)
			if !ok {
				break
			}
			offset += nlAlign(size)
		}
		msgs, done, err := parseNetlinkPackets(buf[:n], seq)
		if err != nil {
			return nil, err
		}
		out = append(out, msgs...)
		if done || !isDump {
			return out, nil
		}
	}
}

func parseNetlinkPackets(raw []byte, expectedSeq uint32) (result []parsedNLMsg, done bool, resultErr error) {
	if len(raw) > netlinkMaxBytes {
		return nil, false, errors.New("netlink: datagram byte limit exceeded")
	}
	var out []parsedNLMsg
	defer func() {
		// AB-21: reject the whole datagram without retaining earlier payloads.
		if resultErr != nil {
			for _, msg := range out {
				clear(msg.data)
			}
		}
	}()
	offset := 0
	for offset+unix.SizeofNlMsghdr <= len(raw) {
		hdr := unix.NlMsghdr{
			Len:   binary.NativeEndian.Uint32(raw[offset : offset+4]),
			Type:  binary.NativeEndian.Uint16(raw[offset+4 : offset+6]),
			Flags: binary.NativeEndian.Uint16(raw[offset+6 : offset+8]),
			Seq:   binary.NativeEndian.Uint32(raw[offset+8 : offset+12]),
			Pid:   binary.NativeEndian.Uint32(raw[offset+12 : offset+16]),
		}
		messageLen, ok := checkedNetlinkLength(hdr.Len, len(raw)-offset)
		if !ok {
			return nil, false, errors.New("netlink: truncated message header")
		}
		payload := raw[offset+unix.SizeofNlMsghdr : offset+messageLen]
		alignedLen := nlAlign(messageLen)
		if alignedLen > len(raw)-offset {
			return nil, false, errors.New("netlink: truncated message alignment")
		}
		offset += alignedLen

		if hdr.Seq != expectedSeq {
			continue
		}
		if hdr.Type == unix.NLMSG_DONE {
			// P1-09 / AB-03 / AB-10: interrupted or failed dumps cannot
			// establish the complete device, address or route state.
			if hdr.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, false, errors.New("netlink: interrupted dump")
			}
			if len(payload) != 0 {
				if len(payload) < 4 {
					return nil, false, errors.New("netlink: truncated done payload")
				}
				errCode := int32(binary.NativeEndian.Uint32(payload[:4])) // #nosec G115 -- Linux netlink errno is signed int32
				if errCode > 0 {
					return nil, false, errors.New("netlink: invalid done error code")
				}
				if errCode < 0 {
					return nil, false, unix.Errno(-int64(errCode)) // #nosec G115 -- negated int32 errno fits uintptr on supported Linux targets
				}
			}
			// Nothing may follow the terminating message; a suffix would be
			// dropped without ever being parsed (AB-04).
			if offset != len(raw) {
				return nil, false, errors.New("netlink: bytes after final message")
			}
			return out, true, nil
		}
		if hdr.Type == unix.NLMSG_ERROR {
			if len(payload) < 4 {
				return nil, false, errors.New("netlink: truncated error payload")
			}
			errCode := int32(binary.NativeEndian.Uint32(payload[0:4])) // #nosec G115 -- Linux netlink errno is signed int32
			if errCode == 0 {
				if offset != len(raw) {
					return nil, false, errors.New("netlink: bytes after final message")
				}
				return out, true, nil
			}
			if errCode > 0 {
				return nil, false, errors.New("netlink: invalid error code")
			}
			return nil, false, unix.Errno(-errCode) // #nosec G115 -- negative errno checked above
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		out = append(out, parsedNLMsg{hdr: hdr, data: cp})
	}
	if offset != len(raw) {
		return nil, false, errors.New("netlink: truncated trailing message")
	}
	return out, false, nil
}

type parsedAttr struct {
	typ uint16
	val []byte
}

func parseAttrs(raw []byte) ([]parsedAttr, error) {
	// ADR-120, PG-35 changes dump totals only; retain the existing per-message
	// attribute limit independently of the larger dump budget.
	const netlinkMaxBytes = 64 << 10
	if len(raw) > netlinkMaxBytes {
		return nil, errors.New("netlink: attribute byte limit exceeded")
	}
	var attrs []parsedAttr
	offset := 0
	for offset+4 <= len(raw) {
		attrLen := int(binary.NativeEndian.Uint16(raw[offset : offset+2]))
		attrType := binary.NativeEndian.Uint16(raw[offset+2 : offset+4])
		if attrLen < 4 || attrLen > len(raw)-offset {
			return nil, errors.New("netlink: truncated attribute")
		}
		attrs = append(attrs, parsedAttr{
			typ: attrType &^ unix.NLA_F_NESTED,
			val: raw[offset+4 : offset+attrLen],
		})
		alignedLen := nlAlign(attrLen)
		if alignedLen > len(raw)-offset {
			return nil, errors.New("netlink: truncated attribute alignment")
		}
		offset += alignedLen
	}
	if offset != len(raw) {
		return nil, errors.New("netlink: truncated trailing attribute")
	}
	return attrs, nil
}

func marshalIfInfomsg(m unix.IfInfomsg) []byte {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = m.Family
	binary.NativeEndian.PutUint16(b[2:4], m.Type)
	binary.NativeEndian.PutUint32(b[4:8], uint32(m.Index)) // #nosec G115 -- kernel ifindex fits int32
	binary.NativeEndian.PutUint32(b[8:12], m.Flags)
	binary.NativeEndian.PutUint32(b[12:16], m.Change)
	return b
}

func parseIfInfomsg(raw []byte) (unix.IfInfomsg, []byte, error) {
	if len(raw) < unix.SizeofIfInfomsg {
		return unix.IfInfomsg{}, nil, errors.New("netlink: truncated ifinfomsg")
	}
	m := unix.IfInfomsg{
		Family: raw[0],
		Type:   binary.NativeEndian.Uint16(raw[2:4]),
		Index:  int32(binary.NativeEndian.Uint32(raw[4:8])), // #nosec G115 -- kernel ifindex
		Flags:  binary.NativeEndian.Uint32(raw[8:12]),
		Change: binary.NativeEndian.Uint32(raw[12:16]),
	}
	return m, raw[unix.SizeofIfInfomsg:], nil
}

func marshalIfAddrmsg(m unix.IfAddrmsg) []byte {
	b := make([]byte, unix.SizeofIfAddrmsg)
	b[0] = m.Family
	b[1] = m.Prefixlen
	b[2] = m.Flags
	b[3] = m.Scope
	binary.NativeEndian.PutUint32(b[4:8], m.Index)
	return b
}

func parseIfAddrmsg(raw []byte) (unix.IfAddrmsg, []byte, error) {
	if len(raw) < unix.SizeofIfAddrmsg {
		return unix.IfAddrmsg{}, nil, errors.New("netlink: truncated ifaddrmsg")
	}
	m := unix.IfAddrmsg{
		Family:    raw[0],
		Prefixlen: raw[1],
		Flags:     raw[2],
		Scope:     raw[3],
		Index:     binary.NativeEndian.Uint32(raw[4:8]),
	}
	return m, raw[unix.SizeofIfAddrmsg:], nil
}

func marshalRtMsg(m unix.RtMsg) []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = m.Family
	b[1] = m.Dst_len
	b[2] = m.Src_len
	b[3] = m.Tos
	b[4] = m.Table
	b[5] = m.Protocol
	b[6] = m.Scope
	b[7] = m.Type
	binary.NativeEndian.PutUint32(b[8:12], m.Flags)
	return b
}

func parseRtMsg(raw []byte) (unix.RtMsg, []byte, error) {
	if len(raw) < unix.SizeofRtMsg {
		return unix.RtMsg{}, nil, errors.New("netlink: truncated rtmsg")
	}
	m := unix.RtMsg{
		Family:   raw[0],
		Dst_len:  raw[1],
		Src_len:  raw[2],
		Tos:      raw[3],
		Table:    raw[4],
		Protocol: raw[5],
		Scope:    raw[6],
		Type:     raw[7],
		Flags:    binary.NativeEndian.Uint32(raw[8:12]),
	}
	return m, raw[unix.SizeofRtMsg:], nil
}

func (c *netlinkClient) getLinkByName(ifname string) (linkInfo, error) {
	body := marshalIfInfomsg(unix.IfInfomsg{Family: unix.AF_UNSPEC})
	body = appendAttr(body, unix.IFLA_IFNAME, append([]byte(ifname), 0))
	msgs, err := c.roundTrip(unix.RTM_GETLINK, unix.NLM_F_REQUEST, body)
	if err != nil {
		if errors.Is(err, unix.ENODEV) {
			return linkInfo{}, os.ErrNotExist
		}
		return linkInfo{}, err
	}
	for _, msg := range msgs {
		if msg.hdr.Type != unix.RTM_NEWLINK {
			continue
		}
		ifm, rest, err := parseIfInfomsg(msg.data)
		if err != nil {
			return linkInfo{}, err
		}
		attrs, err := parseAttrs(rest)
		if err != nil {
			return linkInfo{}, err
		}
		info := linkInfo{Index: ifm.Index, Flags: ifm.Flags}
		for _, a := range attrs {
			switch a.typ {
			case unix.IFLA_IFNAME:
				info.Name = string(bytes.TrimRight(a.val, "\x00"))
			case unix.IFLA_MTU:
				if len(a.val) >= 4 {
					info.MTU = binary.NativeEndian.Uint32(a.val[:4])
				}
			case unix.IFLA_LINKINFO:
				sub, sErr := parseAttrs(a.val)
				if sErr == nil {
					for _, sa := range sub {
						if sa.typ == unix.IFLA_INFO_KIND {
							info.Kind = string(bytes.TrimRight(sa.val, "\x00"))
						}
					}
				}
			}
		}
		return info, nil
	}
	return linkInfo{}, os.ErrNotExist
}

func (c *netlinkClient) createWireGuardLink(ifname string, mtu uint32) error {
	body := marshalIfInfomsg(unix.IfInfomsg{Family: unix.AF_UNSPEC})
	body = appendAttr(body, unix.IFLA_IFNAME, append([]byte(ifname), 0))
	body = appendUint32Attr(body, unix.IFLA_MTU, mtu)
	linkInfoInner := appendAttr(nil, unix.IFLA_INFO_KIND, append([]byte("wireguard"), 0))
	body = appendNestedAttr(body, unix.IFLA_LINKINFO, linkInfoInner)
	_, err := c.roundTrip(unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, body)
	return err
}

func (c *netlinkClient) setLinkState(ifindex int32, up bool, mtu uint32) error {
	var flags uint32
	if up {
		flags = unix.IFF_UP
	}
	body := marshalIfInfomsg(unix.IfInfomsg{
		Family: unix.AF_UNSPEC,
		Index:  ifindex,
		Flags:  flags,
		Change: unix.IFF_UP,
	})
	if mtu > 0 {
		body = appendUint32Attr(body, unix.IFLA_MTU, mtu)
	}
	_, err := c.roundTrip(unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body)
	return err
}

func (c *netlinkClient) deleteLink(ifindex int32) error {
	body := marshalIfInfomsg(unix.IfInfomsg{
		Family: unix.AF_UNSPEC,
		Index:  ifindex,
	})
	_, err := c.roundTrip(unix.RTM_DELLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body)
	if errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

func (c *netlinkClient) listAddrs(ifindex int32) ([]netip.Prefix, error) {
	return c.dumpAddrs(ifindex, true)
}

// listOtherAddrs returns the addresses of all interfaces except ifindex.
func (c *netlinkClient) listOtherAddrs(ifindex int32) ([]netip.Prefix, error) {
	return c.dumpAddrs(ifindex, false)
}

func (c *netlinkClient) dumpAddrs(ifindex int32, own bool) ([]netip.Prefix, error) {
	if ifindex <= 0 {
		return nil, errors.New("netlink: invalid ifindex")
	}
	targetIdx := uint32(ifindex) // #nosec G115 -- validated > 0
	body := marshalIfAddrmsg(unix.IfAddrmsg{Family: unix.AF_UNSPEC})
	msgs, err := c.roundTrip(unix.RTM_GETADDR, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, body)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, msg := range msgs {
		if msg.hdr.Type != unix.RTM_NEWADDR {
			continue
		}
		ifa, rest, err := parseIfAddrmsg(msg.data)
		if err != nil {
			return nil, err
		}
		if (ifa.Index == targetIdx) != own || ifa.Scope != unix.RT_SCOPE_UNIVERSE {
			continue
		}
		attrs, err := parseAttrs(rest)
		if err != nil {
			return nil, err
		}
		var rawAddr []byte
		for _, a := range attrs {
			if a.typ == unix.IFA_LOCAL || (a.typ == unix.IFA_ADDRESS && rawAddr == nil) {
				rawAddr = a.val
			}
		}
		if addr, ok := netip.AddrFromSlice(rawAddr); ok {
			if addr.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, netip.PrefixFrom(addr, int(ifa.Prefixlen)))
		}
	}
	return out, nil
}

func (c *netlinkClient) addAddr(ifindex int32, pfx netip.Prefix) error {
	return c.changeAddr(unix.RTM_NEWADDR, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, ifindex, pfx)
}

func (c *netlinkClient) delAddr(ifindex int32, pfx netip.Prefix) error {
	err := c.changeAddr(unix.RTM_DELADDR, unix.NLM_F_REQUEST|unix.NLM_F_ACK, ifindex, pfx)
	if errors.Is(err, unix.EADDRNOTAVAIL) {
		return nil
	}
	return err
}

func (c *netlinkClient) changeAddr(msgType, flags uint16, ifindex int32, pfx netip.Prefix) error {
	if ifindex <= 0 || !pfx.IsValid() {
		return errors.New("netlink: invalid address target")
	}
	addr := pfx.Addr()
	var family uint8
	if addr.Is4() {
		family = unix.AF_INET
	} else {
		family = unix.AF_INET6
	}
	body := marshalIfAddrmsg(unix.IfAddrmsg{
		Family:    family,
		Prefixlen: uint8(pfx.Bits()), // #nosec G115 -- CIDR bits <= 128
		Scope:     unix.RT_SCOPE_UNIVERSE,
		Index:     uint32(ifindex), // #nosec G115 -- validated > 0
	})
	raw := addr.AsSlice()
	body = appendAttr(body, unix.IFA_LOCAL, raw)
	body = appendAttr(body, unix.IFA_ADDRESS, raw)
	_, err := c.roundTrip(msgType, flags, body)
	return err
}

func (c *netlinkClient) listRoutes(ifindex int32) ([]netip.Prefix, error) {
	if ifindex <= 0 {
		return nil, errors.New("netlink: invalid ifindex")
	}
	targetIdx := uint32(ifindex) // #nosec G115 -- validated > 0
	body := marshalRtMsg(unix.RtMsg{Family: unix.AF_UNSPEC})
	msgs, err := c.roundTrip(unix.RTM_GETROUTE, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, body)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, msg := range msgs {
		if msg.hdr.Type != unix.RTM_NEWROUTE {
			continue
		}
		rtm, rest, err := parseRtMsg(msg.data)
		if err != nil {
			return nil, err
		}
		if rtm.Table != unix.RT_TABLE_MAIN || rtm.Type != unix.RTN_UNICAST {
			continue
		}
		attrs, err := parseAttrs(rest)
		if err != nil {
			return nil, err
		}
		var oif uint32
		var hasOIF bool
		var dstRaw []byte
		for _, a := range attrs {
			switch a.typ {
			case unix.RTA_OIF:
				if len(a.val) >= 4 {
					oif = binary.NativeEndian.Uint32(a.val[:4])
					hasOIF = true
				}
			case unix.RTA_DST:
				dstRaw = a.val
			}
		}
		if !hasOIF || oif != targetIdx {
			continue
		}
		var dstAddr netip.Addr
		if len(dstRaw) == 0 {
			switch rtm.Family {
			case unix.AF_INET:
				dstAddr = netip.IPv4Unspecified()
			case unix.AF_INET6:
				dstAddr = netip.IPv6Unspecified()
			}
		} else if parsed, ok := netip.AddrFromSlice(dstRaw); ok {
			dstAddr = parsed
		}
		if !dstAddr.IsValid() {
			continue
		}
		dst := netip.PrefixFrom(dstAddr, int(rtm.Dst_len))
		if isKernelAddressRoute(rtm.Protocol, dst) {
			continue
		}
		out = append(out, dst)
	}
	return out, nil
}

// isKernelAddressRoute reports routes the kernel derives from interface addresses:
// IPv6 link-local, and the host route of an assigned IPv6 address. Addresses are
// verified exactly on their own, so these are not peer routes (ADR-094, hard rule 6).
func isKernelAddressRoute(protocol uint8, dst netip.Prefix) bool {
	if protocol != unix.RTPROT_KERNEL {
		return false
	}
	addr := dst.Addr()
	return addr.IsLinkLocalUnicast() || (addr.Is6() && dst.Bits() == 128)
}

func (c *netlinkClient) addRoute(ifindex int32, dst netip.Prefix) error {
	return c.changeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, ifindex, dst, 0)
}

// addSubnetRoute never replaces a route of the host.
func (c *netlinkClient) addSubnetRoute(ifindex int32, dst netip.Prefix) error {
	return c.changeRoute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, ifindex, dst, subnetRouteMetric)
}

func (c *netlinkClient) delRoute(ifindex int32, dst netip.Prefix) error {
	err := c.changeRoute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, ifindex, dst, 0)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func (c *netlinkClient) changeRoute(msgType, flags uint16, ifindex int32, dst netip.Prefix, metric uint32) error {
	if ifindex <= 0 || !dst.IsValid() {
		return errors.New("netlink: invalid route target")
	}
	addr := dst.Addr()
	var family, scope uint8
	if addr.Is4() {
		family = unix.AF_INET
		scope = unix.RT_SCOPE_LINK
	} else {
		family = unix.AF_INET6
		scope = unix.RT_SCOPE_UNIVERSE
	}
	body := marshalRtMsg(unix.RtMsg{
		Family:   family,
		Dst_len:  uint8(dst.Bits()), // #nosec G115 -- CIDR bits <= 128
		Table:    unix.RT_TABLE_MAIN,
		Protocol: zedhubRouteProtocol,
		Scope:    scope,
		Type:     unix.RTN_UNICAST,
	})
	body = appendAttr(body, unix.RTA_DST, addr.AsSlice())
	body = appendUint32Attr(body, unix.RTA_OIF, uint32(ifindex)) // #nosec G115 -- validated > 0
	if metric != 0 {
		body = appendUint32Attr(body, unix.RTA_PRIORITY, metric)
	}
	_, err := c.roundTrip(msgType, flags, body)
	return err
}
