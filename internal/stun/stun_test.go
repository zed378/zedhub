package stun

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
)

var testID = TransactionID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}

func attr(typ uint16, value ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(value)))
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func message(typ uint16, attrs ...[]byte) []byte {
	body := bytes.Join(attrs, nil)
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	b = append(b, 0x21, 0x12, 0xa4, 0x42)
	b = append(b, testID[:]...)
	return append(b, body...)
}

func TestSTUNEncodeDecodeBindingRequest(t *testing.T) {
	for _, fp := range []bool{false, true} {
		raw := AppendRequest(nil, testID, fp)
		want := 20
		if fp {
			want = 28
		}
		if len(raw) != want {
			t.Fatalf("fingerprint %v: %d bytes, want %d", fp, len(raw), want)
		}
		got, err := ParseRequest(raw)
		if err != nil || got.ID != testID || got.Fingerprint != fp {
			t.Fatalf("ParseRequest = %+v, %v", got, err)
		}
	}
	if raw := AppendRequest(nil, testID, false); hex.EncodeToString(raw) != "000100002112a442b7e7a701bc34d686fa87dfae" {
		t.Fatalf("request bytes = %x", raw)
	}
	a, errA := NewTransactionID()
	b, errB := NewTransactionID()
	if errA != nil || errB != nil || a == b {
		t.Fatalf("transaction IDs %x %x, errors %v %v", a, b, errA, errB)
	}
}

// The mapped addresses and their encodings are the RFC 5769 sections 2.2 and
// 2.3 sample values, which use the transaction ID above.
func TestSTUNEncodeDecodeXORMappedAddressV4AndV6(t *testing.T) {
	for _, tc := range []struct{ addr, attr string }{
		{"192.0.2.1:32853", "002000080001a147e112a643"},
		{"[2001:db8:1234:5678:11:2233:4455:6677]:32853", "002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9"},
	} {
		mapped := netip.MustParseAddrPort(tc.addr)
		for _, fp := range []bool{false, true} {
			raw, err := AppendResponse(nil, testID, mapped, fp)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(raw[20 : 20+len(tc.attr)/2]); got != tc.attr {
				t.Fatalf("attribute = %s, want %s", got, tc.attr)
			}
			got, err := ParseResponse(raw)
			if err != nil || got.ID != testID || got.Mapped != mapped {
				t.Fatalf("ParseResponse = %+v, %v", got, err)
			}
			raw[24] = 0xff // RFC 8489 section 14.1: receivers ignore this byte.
			if _, err := ParseResponse(raw); (err == nil) == fp {
				t.Fatalf("reserved byte, fingerprint %v: %v", fp, err)
			}
		}
	}
	for _, addr := range []netip.AddrPort{
		{},
		netip.MustParseAddrPort("192.0.2.1:0"),
		netip.MustParseAddrPort("0.0.0.0:1"),
		netip.MustParseAddrPort("224.0.0.1:1"),
		netip.MustParseAddrPort("255.255.255.255:1"),
		netip.MustParseAddrPort("[::ffff:192.0.2.1]:1"),
		netip.MustParseAddrPort("[fe80::1%eth0]:1"),
	} {
		if raw, err := AppendResponse(nil, testID, addr, false); !errors.Is(err, ErrInvalid) || raw != nil {
			t.Errorf("AppendResponse(%v) = %x, %v", addr, raw, err)
		}
	}
}

func TestSTUNParseResponseRejects(t *testing.T) {
	v4 := attr(0x0020, 0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43)
	mappedV6 := make([]byte, 20)
	mappedV6[1], mappedV6[2] = 2, 1
	plain := netip.MustParseAddr("::ffff:192.0.2.1").As16()
	mask := append([]byte{0x21, 0x12, 0xa4, 0x42}, testID[:]...)
	for i := range plain {
		mappedV6[4+i] = plain[i] ^ mask[i]
	}
	for name, raw := range map[string][]byte{
		"no address":        message(0x0101),
		"mapped only":       message(0x0101, attr(0x0001, 0, 1, 0x80, 0x55, 192, 0, 2, 1)),
		"duplicate":         message(0x0101, v4, v4),
		"wrong family":      message(0x0101, attr(0x0020, 0, 3, 0xa1, 0x47, 1, 2, 3, 4)),
		"family and length": message(0x0101, attr(0x0020, 0, 2, 0xa1, 0x47, 1, 2, 3, 4)),
		"port zero":         message(0x0101, attr(0x0020, 0, 1, 0x21, 0x12, 1, 2, 3, 4)),
		"unspecified":       message(0x0101, attr(0x0020, 0, 1, 1, 1, 0x21, 0x12, 0xa4, 0x42)),
		"multicast":         message(0x0101, attr(0x0020, 0, 1, 1, 1, 0x21^224, 0x12, 0xa4, 0x42)),
		"v4 in v6":          message(0x0101, attr(0x0020, mappedV6...)),
		"unknown required":  message(0x0101, v4, attr(0x0024, 1, 2, 3, 4)),
		"error response":    message(0x0111, v4),
		"request":           message(0x0001, v4),
	} {
		if got, err := ParseResponse(raw); !errors.Is(err, ErrInvalid) || got != (Response{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := ParseResponse(message(0x0101, attr(0x8022, 'x'), v4)); err != nil {
		t.Errorf("optional attribute: %v", err)
	}
}

func TestSTUNFingerprintValidation(t *testing.T) {
	good := AppendRequest(nil, testID, true)
	bad := bytes.Clone(good)
	bad[27] ^= 1
	fp := good[20:]
	for name, raw := range map[string][]byte{
		"bad checksum": bad,
		"wrong length": message(0x0001, attr(0x8028, 1, 2, 3, 4, 5, 6, 7, 8)),
		"duplicate":    message(0x0001, fp, fp),
		"not last":     message(0x0001, fp, attr(0x8022, 'x')),
	} {
		if _, err := ParseRequest(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSTUNUnknownAttributes(t *testing.T) {
	for _, typ := range []uint16{0x0001, 0x0003, 0x0006, 0x0008, 0x0019, 0x0020, 0x7fff} {
		if _, err := ParseRequest(message(0x0001, attr(typ, 0, 0, 0, 0))); !errors.Is(err, ErrInvalid) {
			t.Errorf("required attribute %#04x: %v", typ, err)
		}
	}
	if _, err := ParseRequest(message(0x0001, attr(0x8022, 'a', 'b', 'c'), attr(0xffff))); err != nil {
		t.Errorf("optional attributes: %v", err)
	}
}

func TestSTUNRejectsNonBindingAndRFC3489(t *testing.T) {
	good := AppendRequest(nil, testID, false)
	mutate := func(i int, v byte) []byte { b := bytes.Clone(good); b[i] = v; return b }
	for name, raw := range map[string][]byte{
		"empty":            nil,
		"truncated header": good[:19],
		"top bits":         mutate(0, 0x40),
		"allocate":         message(0x0003),
		"indication":       message(0x0011),
		"success":          message(0x0101),
		"cookie":           mutate(4, 0),
		"length unaligned": append(mutate(3, 1), 0),
		"length too long":  mutate(3, 4),
		"trailing bytes":   append(bytes.Clone(good), 0, 0, 0, 0),
		"attribute runs over": func() []byte {
			b := message(0x0001, attr(0x8022, 1, 2, 3, 4))
			b[23] = 5
			return b
		}(),
		"oversize": message(0x0001, attr(0x8022, make([]byte, MaxMessageBytes)...)),
	} {
		if got, err := ParseRequest(raw); !errors.Is(err, ErrInvalid) || got != (Request{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestSTUNClassify(t *testing.T) {
	success := message(0x0101)
	wireguard := bytes.Clone(success)
	wireguard[0], wireguard[1] = 1, 0
	for _, tc := range []struct {
		raw  []byte
		want Kind
	}{
		{message(0x0001), KindRequest},
		{success, KindSuccess},
		{message(0x0111), KindError},
		{message(0x0011), KindNone},
		{wireguard, KindNone},
		{success[:19], KindNone},
		{append(bytes.Clone(success), make([]byte, MaxMessageBytes)...), KindNone},
		{nil, KindNone},
	} {
		if got := Classify(tc.raw); got != tc.want {
			t.Errorf("Classify(%x) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func FuzzSTUNParseRequest(f *testing.F) {
	f.Add(AppendRequest(nil, testID, false))
	f.Add(AppendRequest(nil, testID, true))
	f.Add(message(0x0001, attr(0x8022, 'x')))
	f.Fuzz(func(t *testing.T, raw []byte) {
		req, err := ParseRequest(raw)
		if err != nil {
			if req != (Request{}) {
				t.Fatal("a refused request returned data")
			}
			return
		}
		if len(raw) > MaxMessageBytes || Classify(raw) != KindRequest || !bytes.Equal(req.ID[:], raw[8:20]) {
			t.Fatalf("accepted %x as %+v", raw, req)
		}
	})
}

func FuzzSTUNParseResponse(f *testing.F) {
	for _, a := range []string{"192.0.2.1:32853", "[2001:db8::1]:1"} {
		raw, err := AppendResponse(nil, testID, netip.MustParseAddrPort(a), true)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		resp, err := ParseResponse(raw)
		if err != nil {
			if resp != (Response{}) {
				t.Fatal("a refused response returned data")
			}
			return
		}
		if len(raw) > MaxMessageBytes || Classify(raw) != KindSuccess {
			t.Fatalf("accepted %x", raw)
		}
		again, err := AppendResponse(nil, resp.ID, resp.Mapped, false)
		if err != nil {
			t.Fatalf("accepted address %v cannot be encoded", resp.Mapped)
		}
		if back, err := ParseResponse(again); err != nil || back != resp {
			t.Fatalf("round trip %+v, %v", back, err)
		}
	})
}

func TestAB04_ParseResponseSizeLimit(t *testing.T) {
	mapped := attr(0x0020, 0, 1, 0x96, 0x8a, 0x29, 0x1a, 0xa0, 0x46) // 8.8.4.4:47000
	pad := MaxMessageBytes - len(message(0x0101, mapped, attr(0x8022)))
	atLimit := message(0x0101, mapped, attr(0x8022, make([]byte, pad)...))
	if got, err := ParseResponse(atLimit); len(atLimit) != MaxMessageBytes || err != nil || got.Mapped.String() != "8.8.4.4:47000" {
		t.Fatalf("%d bytes: %+v, %v", len(atLimit), got, err)
	}
	over := message(0x0101, mapped, attr(0x8022, make([]byte, pad+4)...))
	if got, err := ParseResponse(over); !errors.Is(err, ErrInvalid) || got != (Response{}) {
		t.Fatalf("%d bytes: %+v, %v", len(over), got, err)
	}
}
