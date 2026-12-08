//go:build linux

package wg

import (
	"bytes"
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ADR-120 / AB-04: exercise valid attributes as well as malformed raw frames.
// A bounded value keeps both the uint16 attribute length and seed cost small.
func FuzzNetlinkAttributeRoundTrip(f *testing.F) {
	f.Add(uint16(unix.IFLA_IFNAME), []byte("zhlab-wg\x00"))
	f.Add(uint16(unix.NLA_F_NESTED|1), []byte{})
	f.Add(uint16(0xffff), []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, typ uint16, value []byte) {
		if len(value) > 4096 {
			return
		}
		wire := appendAttr(nil, typ, value)
		attrs, err := parseAttrs(wire)
		if err != nil || len(attrs) != 1 || attrs[0].typ != typ&^unix.NLA_F_NESTED || !bytes.Equal(attrs[0].val, value) {
			t.Fatal("attribute round trip changed type or value")
		}
		canonical := appendAttr(nil, attrs[0].typ, attrs[0].val)
		again, err := parseAttrs(canonical)
		if err != nil || len(again) != 1 || !bytes.Equal(appendAttr(nil, again[0].typ, again[0].val), canonical) {
			t.Fatal("attribute canonicalization is not idempotent")
		}
	})
}

// ADR-120 / AB-04: header encoding must preserve fields and leave attribute
// tails untouched. Payload parsing is bounded by the enclosing netlink frame.
func FuzzNetlinkHeaderRoundTrip(f *testing.F) {
	f.Add(make([]byte, unix.SizeofIfInfomsg))
	f.Add(bytes.Repeat([]byte{0xff}, 33))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4096 {
			return
		}
		if header, tail, err := parseIfInfomsg(raw); err == nil {
			encoded := append(marshalIfInfomsg(header), tail...)
			again, rest, err := parseIfInfomsg(encoded)
			if err != nil || header != again || !bytes.Equal(tail, rest) || !bytes.Equal(marshalIfInfomsg(again), marshalIfInfomsg(header)) {
				t.Fatal("link header round trip changed fields or tail")
			}
		}
		if header, tail, err := parseIfAddrmsg(raw); err == nil {
			again, rest, err := parseIfAddrmsg(append(marshalIfAddrmsg(header), tail...))
			if err != nil || header != again || !bytes.Equal(tail, rest) {
				t.Fatal("address header round trip changed fields or tail")
			}
		}
		if header, tail, err := parseRtMsg(raw); err == nil {
			again, rest, err := parseRtMsg(append(marshalRtMsg(header), tail...))
			if err != nil || header != again || !bytes.Equal(tail, rest) {
				t.Fatal("route header round trip changed fields or tail")
			}
		}
	})
}

// ADR-099 / AB-21: identical kernel multipart continuations cannot change
// handshake diagnostics or multiply the number of disclosed peers.
func FuzzHandshakeNetlinkRoundTrip(f *testing.F) {
	f.Add(byte(1), uint32(0), uint32(0))
	f.Add(byte(7), uint32(123), uint32(456))
	f.Add(byte(255), ^uint32(0), uint32(999999999))
	f.Fuzz(func(t *testing.T, keyByte byte, sec, nanos uint32) {
		if keyByte == 0 {
			keyByte = 1
		}
		nsec := nanos % 1000000000
		peer := handshakePeer(keyByte, uint64(sec), uint64(nsec))
		body := append([]byte{unix.WG_CMD_GET_DEVICE, 1, 0, 0}, appendNestedAttr(nil, unix.WGDEVICE_A_PEERS, appendNestedAttr(nil, 1, peer))...)
		msg := parsedNLMsg{data: body}
		got, err := parseHandshakeNetlink([]parsedNLMsg{msg, msg})
		var key [KeySize]byte
		key[0] = keyByte
		want := time.Unix(int64(sec), int64(nsec)).UTC()
		if sec == 0 && nsec == 0 {
			want = time.Time{}
		}
		if err != nil || len(got) != 1 || !got[key].Equal(want) {
			t.Fatal("multipart handshake projection changed public metadata")
		}
	})
}

// AB-03 / hard rule 6: readback accepts only host prefixes and conversion
// cannot broaden them. One IPNet with bounded fields avoids host operations.
func FuzzAllowedIPReadbackRoundTrip(f *testing.F) {
	f.Add([]byte{100, 64, 0, 2}, []byte{255, 255, 255, 255})
	f.Add([]byte(net.ParseIP("fd00::2")), []byte(net.CIDRMask(128, 128)))
	f.Add([]byte(net.ParseIP("100.64.0.2")), []byte(net.CIDRMask(32, 32)))
	f.Add([]byte{100, 64, 0, 2}, []byte{255, 255, 255, 0})
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, ip, mask []byte) {
		if len(ip) > net.IPv6len+1 || len(mask) > net.IPv6len+1 {
			return
		}
		got, err := ipNetsToPrefixes([]net.IPNet{{IP: net.IP(ip), Mask: net.IPMask(mask)}})
		if err != nil {
			if got != nil {
				t.Fatal("malformed readback returned partial prefixes")
			}
			return
		}
		if len(got) != 1 || !got[0].IsValid() || got[0].Bits() != got[0].Addr().BitLen() {
			t.Fatal("readback accepted a non-host prefix")
		}
		again, err := ipNetsToPrefixes(prefixesToIPNets(got))
		if err != nil || !slices.Equal(got, again) {
			t.Fatal("AllowedIPs round trip changed host ownership")
		}
	})
}
