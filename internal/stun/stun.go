// Package stun encodes and parses the STUN Binding messages of RFC 8489 that
// Zedhub uses for address discovery (P2-01). It supports no other method, no
// authentication and no RFC 3489 fallback. A STUN answer is an unauthenticated
// hint and never grants anything (ADR-039).
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
)

const (
	// HeaderBytes is the fixed STUN header length.
	HeaderBytes = 20
	// MaxMessageBytes bounds every request and response (P2-01 section 07,
	// initial value, SG-03).
	MaxMessageBytes = 128

	magicCookie    = 0x2112a442
	fingerprintXOR = 0x5354554e

	typeRequest = 0x0001
	typeSuccess = 0x0101
	typeError   = 0x0111

	attrXORMappedAddress = 0x0020
	attrFingerprint      = 0x8028
	// Attribute types below this value must be understood by the receiver.
	firstOptionalAttr = 0x8000

	attrHeaderBytes  = 4
	fingerprintBytes = attrHeaderBytes + 4
)

// ErrInvalid is the only parse error: callers drop the packet, and the reason
// must not reach a log together with attacker-chosen bytes (AB-21).
var ErrInvalid = errors.New("stun: invalid message")

// TransactionID correlates a response with its request.
type TransactionID [12]byte

// NewTransactionID returns an unpredictable transaction ID.
func NewTransactionID() (TransactionID, error) {
	var id TransactionID
	_, err := rand.Read(id[:])
	return id, err
}

// Request is a parsed Binding request.
type Request struct {
	ID TransactionID
	// Fingerprint reports a valid FINGERPRINT. The responder adds one to its
	// answer only then, which keeps the answer to a bare request small (AB-07).
	Fingerprint bool
}

// Response is a parsed Binding success response.
type Response struct {
	ID     TransactionID
	Mapped netip.AddrPort
}

// Kind is the STUN class of a datagram on a socket shared with WireGuard.
type Kind uint8

// Kinds of datagrams.
const (
	KindNone Kind = iota
	KindRequest
	KindSuccess
	KindError
)

// Classify tells STUN Binding messages from WireGuard packets. The second byte
// of a WireGuard packet is always zero and it is never zero in these three
// message types, so no WireGuard packet is taken for STUN.
func Classify(b []byte) Kind {
	if len(b) < HeaderBytes || len(b) > MaxMessageBytes || binary.BigEndian.Uint32(b[4:]) != magicCookie {
		return KindNone
	}
	switch binary.BigEndian.Uint16(b) {
	case typeRequest:
		return KindRequest
	case typeSuccess:
		return KindSuccess
	case typeError:
		return KindError
	}
	return KindNone
}

// AppendRequest appends a Binding request to dst.
func AppendRequest(dst []byte, id TransactionID, fingerprint bool) []byte {
	start := len(dst)
	dst = appendHeader(dst, typeRequest, id)
	return finish(dst, start, fingerprint)
}

// AppendResponse appends a Binding success response that reports mapped.
func AppendResponse(dst []byte, id TransactionID, mapped netip.AddrPort, fingerprint bool) ([]byte, error) {
	if !validMapped(mapped) {
		return nil, ErrInvalid
	}
	start := len(dst)
	dst = appendHeader(dst, typeSuccess, id)
	family, size := byte(1), 4
	if mapped.Addr().Is6() {
		family, size = 2, 16
	}
	dst = binary.BigEndian.AppendUint16(dst, attrXORMappedAddress)
	dst = binary.BigEndian.AppendUint16(dst, uint16(4+size)) // #nosec G115 -- 8 or 20
	dst = append(dst, 0, family)
	dst = binary.BigEndian.AppendUint16(dst, mapped.Port()^(magicCookie>>16))
	at := len(dst)
	dst = append(dst, mapped.Addr().AsSlice()...)
	xorAddress(dst[at:], id)
	return finish(dst, start, fingerprint), nil
}

// ParseRequest accepts exactly one well-formed Binding request.
func ParseRequest(b []byte) (Request, error) {
	if Classify(b) != KindRequest {
		return Request{}, ErrInvalid
	}
	_, fingerprint, err := parseAttributes(b, false)
	if err != nil {
		return Request{}, err
	}
	return Request{ID: TransactionID(b[8:HeaderBytes]), Fingerprint: fingerprint}, nil
}

// ParseResponse accepts exactly one well-formed Binding success response with
// one XOR-MAPPED-ADDRESS. The caller still has to match the transaction ID and
// the source address.
func ParseResponse(b []byte) (Response, error) {
	if Classify(b) != KindSuccess {
		return Response{}, ErrInvalid
	}
	mapped, _, err := parseAttributes(b, true)
	if err != nil {
		return Response{}, err
	}
	return Response{ID: TransactionID(b[8:HeaderBytes]), Mapped: mapped}, nil
}

func parseAttributes(b []byte, response bool) (mapped netip.AddrPort, fingerprint bool, err error) {
	if int(binary.BigEndian.Uint16(b[2:])) != len(b)-HeaderBytes || len(b)%4 != 0 {
		return netip.AddrPort{}, false, ErrInvalid
	}
	id := TransactionID(b[8:HeaderBytes])
	for at := HeaderBytes; at < len(b); {
		// The remaining length is a multiple of 4, so the header always fits.
		typ, size := binary.BigEndian.Uint16(b[at:]), int(binary.BigEndian.Uint16(b[at+2:]))
		next := at + attrHeaderBytes + (size+3)&^3
		if next > len(b) {
			return netip.AddrPort{}, false, ErrInvalid
		}
		value := b[at+attrHeaderBytes : at+attrHeaderBytes+size]
		switch {
		case typ == attrFingerprint:
			// As the last attribute it covers the whole message before it, and
			// the header length already includes it (RFC 8489 section 14.7).
			if size != 4 || next != len(b) || binary.BigEndian.Uint32(value) != checksum(b[:at]) {
				return netip.AddrPort{}, false, ErrInvalid
			}
			fingerprint = true
		case typ == attrXORMappedAddress && response && !mapped.IsValid():
			if mapped = parseMapped(value, id); !validMapped(mapped) {
				return netip.AddrPort{}, false, ErrInvalid
			}
		case typ < firstOptionalAttr:
			return netip.AddrPort{}, false, ErrInvalid
		}
		at = next
	}
	if response && !mapped.IsValid() {
		return netip.AddrPort{}, false, ErrInvalid
	}
	return mapped, fingerprint, nil
}

func parseMapped(value []byte, id TransactionID) netip.AddrPort {
	v4 := len(value) == 8 && value[1] == 1
	v6 := len(value) == 20 && value[1] == 2
	if !v4 && !v6 {
		return netip.AddrPort{}
	}
	var raw [16]byte
	n := copy(raw[:], value[4:])
	xorAddress(raw[:n], id)
	addr, _ := netip.AddrFromSlice(raw[:n])
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(value[2:])^(magicCookie>>16))
}

func validMapped(ap netip.AddrPort) bool {
	a := ap.Addr()
	return ap.IsValid() && ap.Port() != 0 && !a.Is4In6() && a.Zone() == "" &&
		!a.IsUnspecified() && !a.IsMulticast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func xorAddress(addr []byte, id TransactionID) {
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[:], magicCookie)
	copy(mask[4:], id[:])
	for i := range addr {
		addr[i] ^= mask[i]
	}
}

func appendHeader(dst []byte, typ uint16, id TransactionID) []byte {
	dst = binary.BigEndian.AppendUint16(dst, typ)
	dst = append(dst, 0, 0)
	dst = binary.BigEndian.AppendUint32(dst, magicCookie)
	return append(dst, id[:]...)
}

func finish(dst []byte, start int, fingerprint bool) []byte {
	size := len(dst) - start - HeaderBytes
	if fingerprint {
		size += fingerprintBytes
	}
	binary.BigEndian.PutUint16(dst[start+2:], uint16(size)) // #nosec G115 -- at most 32
	if fingerprint {
		sum := checksum(dst[start:])
		dst = binary.BigEndian.AppendUint16(dst, attrFingerprint)
		dst = binary.BigEndian.AppendUint16(dst, 4)
		dst = binary.BigEndian.AppendUint32(dst, sum)
	}
	return dst
}

func checksum(b []byte) uint32 { return crc32.ChecksumIEEE(b) ^ fingerprintXOR }
