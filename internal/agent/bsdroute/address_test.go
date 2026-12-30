package bsdroute

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func TestAddressRequestLayout(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		add    bool
		number uint
	}{
		{"100.64.0.2/32", true, addAddress4},
		{"100.64.0.2/32", false, deleteAddress4},
		{"fd00::2/128", true, addAddress6},
		{"fd00::2/128", false, deleteAddress6},
	} {
		p := netip.MustParsePrefix(tc.prefix)
		r, err := newAddressRequest("utun7", p, tc.add)
		if err != nil || r.number != tc.number {
			t.Fatalf("%s add=%t: number %#x, %v", tc.prefix, tc.add, r.number, err)
		}
		if size := int(r.number >> 16 & 0x1fff); size != len(r.data) {
			t.Errorf("%s add=%t: %d bytes, the kernel reads %d", tc.prefix, tc.add, len(r.data), size)
		}
		if !bytes.Equal(r.data[:6], []byte("utun7\x00")) {
			t.Errorf("name = %q", r.data[:ifNameSize])
		}
		length, offset := sockaddr4Size, 4
		if p.Addr().Is6() {
			length, offset = sockaddr6Size, 8
		}
		field := func(n int) []byte { return r.data[ifNameSize+n*length:][:length] }
		if f := field(0); int(f[0]) != length || int(f[1]) != r.family || !bytes.Equal(f[offset:offset+p.Addr().BitLen()/8], p.Addr().AsSlice()) {
			t.Errorf("%s add=%t: address field % x", tc.prefix, tc.add, f)
		}
		if !tc.add {
			continue
		}
		if f := field(2); int(f[0]) != length || !bytes.Equal(f[offset:offset+p.Addr().BitLen()/8], bytes.Repeat([]byte{0xff}, p.Addr().BitLen()/8)) {
			t.Errorf("%s: mask field % x", tc.prefix, f)
		}
		if p.Addr().Is4() {
			if !bytes.Equal(field(1), field(0)) {
				t.Errorf("far end % x", field(1))
			}
			continue
		}
		if !bytes.Equal(field(1), make([]byte, length)) {
			t.Errorf("IPv6 request names a far end: % x", field(1))
		}
		tail := r.data[100:]
		if binary.LittleEndian.Uint32(tail) != noDuplicateCheck || !bytes.Equal(tail[4:20], make([]byte, 16)) || !bytes.Equal(tail[20:], bytes.Repeat([]byte{0xff}, 8)) {
			t.Errorf("flags and lifetimes % x", tail)
		}
	}
}

func TestAddressRequestRefuses(t *testing.T) {
	good := netip.MustParsePrefix("100.64.0.2/32")
	for name, tc := range map[string]struct {
		ifName string
		p      netip.Prefix
	}{
		"no name":     {"", good},
		"long name":   {"sixteen-letters!", good},
		"no prefix":   {"utun7", netip.Prefix{}},
		"mapped":      {"utun7", netip.MustParsePrefix("::ffff:1.2.3.4/128")},
		"unspecified": {"utun7", netip.MustParsePrefix("0.0.0.0/32")},
		"multicast":   {"utun7", netip.MustParsePrefix("ff02::1/128")},
	} {
		for _, add := range []bool{true, false} {
			if _, err := newAddressRequest(tc.ifName, tc.p, add); !errors.Is(err, ErrInvalidRoute) {
				t.Errorf("%s add=%t: %v", name, add, err)
			}
		}
	}
}
