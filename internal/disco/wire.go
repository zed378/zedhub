// Package disco implements Zedhub's encrypted, authenticated discovery probe
// wire format, key derivation, replay cache, and rate limiters (P2-02,
// ADR-135, ADR-172, ADR-173, ADR-175). It is a pure library with no agent or
// controller imports and performs no network I/O.
package disco

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	// Version is the only supported disco wire format version (P2-02 section 12.1).
	Version byte = 0x01
	// Flags must be zero in version 1 (P2-02 section 12.1).
	Flags byte = 0x00

	// Wire field lengths (P2-02 section 12.1). Both Ping and Pong are exactly
	// 126 bytes to guarantee 1.00x amplification (AB-07, ADR-175).
	MagicBytes         = 4
	PublicKeyBytes     = 32
	HeaderBytes        = MagicBytes + 1 + 1 + PublicKeyBytes // 38
	NonceBytes         = 24
	PlaintextBytes     = 48
	TagBytes           = 16
	SealedBytes        = PlaintextBytes + TagBytes              // 64
	WireBytes          = HeaderBytes + NonceBytes + SealedBytes // 126
	TxIDBytes          = 12
	ObservedAddrBytes  = 16
	CanonicalUUIDBytes = 36

	observedFamilyNone byte = 0x00
	observedFamilyV4   byte = 0x04
	observedFamilyV6   byte = 0x06

	pingReservedOffset = 29
	pongFamilyOffset   = 29
	pongAddrOffset     = 30
	pongPortOffset     = 46
)

// Magic is the 4-byte ASCII prefix "ZHD1", disjoint from WireGuard message
// types 1..4, RFC 8489 STUN, DTLS, and RTP (P2-02 section 10.1).
var Magic = [MagicBytes]byte{'Z', 'H', 'D', '1'}

var (
	// ErrMalformed is the fixed error for any syntactically or structurally
	// invalid disco envelope or plaintext. It never includes input bytes (AB-21).
	ErrMalformed = errors.New("disco: malformed message")
	// ErrAuthFailed is the fixed error for AEAD authentication failure,
	// missing/cleared keys, or direction/context mismatch (AB-06, AB-21).
	ErrAuthFailed = errors.New("disco: authentication failed")
	// ErrInvalidKey is the fixed error for an invalid, zero, non-canonical, or
	// low-order X25519 public key or shared secret (OD-P202-7, ADR-173).
	ErrInvalidKey = errors.New("disco: invalid X25519 key")
)

// RFC 7748 / SafeCurves canonical low-order u-coordinates on Curve25519 and its
// twist (all produce the all-zero X25519 shared secret for every clamped scalar).
var lowOrderPoints = [5][PublicKeyBytes]byte{
	// u = 0
	{},
	// u = 1
	{0x01},
	// u = 325606250916557431795983626356110631294008115727848805560023387167927233504
	{
		0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
		0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
		0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
	},
	// u = 39382357235489614581723060781553021112529911719440698176882885853963445705823
	{
		0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
		0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
		0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
	},
	// u = p - 1 = 2^255 - 20
	{
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

// Kind classifies a UDP datagram entering MuxBind (P2-02 section 10.1).
type Kind uint8

const (
	// KindNone reports a packet that does not start with the ZHD1 magic.
	KindNone Kind = iota
	// KindMalformed reports a packet with the ZHD1 magic that fails exact
	// length, version, or flags checks. MuxBind drops it without handing it to
	// WireGuard or queuing it for disco (AB-07).
	KindMalformed
	// KindV1 reports an exact 126-byte ZHD1 version 1 packet with flags 0.
	KindV1
)

// Classify identifies disco packets without allocating heap memory.
func Classify(b []byte) Kind {
	if len(b) < MagicBytes || b[0] != Magic[0] || b[1] != Magic[1] || b[2] != Magic[2] || b[3] != Magic[3] {
		return KindNone
	}
	if len(b) != WireBytes || b[4] != Version || b[5] != Flags {
		return KindMalformed
	}
	return KindV1
}

// MessageType identifies the authenticated probe message type inside ciphertext.
type MessageType uint8

const (
	MessagePing MessageType = 0x01
	MessagePong MessageType = 0x02
)

// TransactionID is the 96-bit CSPRNG correlation ID for one probe.
type TransactionID [TxIDBytes]byte

// Envelope is the parsed 126-byte disco wire envelope (P2-02 section 12.1).
type Envelope struct {
	SenderDiscoPubKey [PublicKeyBytes]byte
	Nonce             [NonceBytes]byte
	Sealed            [SealedBytes]byte
}

// Plaintext is the authenticated 48-byte probe payload (P2-02 section 12.1).
type Plaintext struct {
	Type            MessageType
	TxID            TransactionID
	SenderBootEpoch uint64
	ProbeSeq        uint64
	// Observed is set only on Pong when observed_family is IPv4 or IPv6. It is
	// strictly an untrusted hint (AB-07, ADR-175).
	Observed netip.AddrPort
}

// ValidatePublicKey enforces that pub is a canonical 32-byte X25519 public key
// in [1, p-1] with clear high bit and is not a low-order curve or twist point
// (OD-P202-7, ADR-173). Rejecting non-canonical encodings (>= p or bit 255 set)
// closes every alternate representation X25519 would otherwise mask or reduce.
func ValidatePublicKey(pub []byte) error {
	if len(pub) != PublicKeyBytes {
		return ErrInvalidKey
	}
	if pub[31]&0x80 != 0 {
		return ErrInvalidKey
	}
	if isGEPrime(pub) {
		return ErrInvalidKey
	}
	var bad int
	for i := range lowOrderPoints {
		bad |= subtle.ConstantTimeCompare(pub, lowOrderPoints[i][:])
	}
	if bad != 0 {
		return ErrInvalidKey
	}
	return nil
}

// isGEPrime reports whether a 32-byte little-endian integer with clear top bit
// is >= p = 2^255 - 19 (0x7fff...ffed).
func isGEPrime(u []byte) bool {
	if u[31] != 0x7f {
		return false
	}
	for i := 1; i < 31; i++ {
		if u[i] != 0xff {
			return false
		}
	}
	return u[0] >= 0xed
}

// EncodeHeader writes the 38-byte cleartext disco wire header.
func EncodeHeader(senderDiscoPubKey [PublicKeyBytes]byte) ([HeaderBytes]byte, error) {
	var h [HeaderBytes]byte
	if err := ValidatePublicKey(senderDiscoPubKey[:]); err != nil {
		return h, err
	}
	copy(h[:MagicBytes], Magic[:])
	h[4] = Version
	h[5] = Flags
	copy(h[6:HeaderBytes], senderDiscoPubKey[:])
	return h, nil
}

// EncodeEnvelope serializes an Envelope into an exact 126-byte wire datagram.
func EncodeEnvelope(env Envelope) ([WireBytes]byte, error) {
	var out [WireBytes]byte
	header, err := EncodeHeader(env.SenderDiscoPubKey)
	if err != nil {
		return out, err
	}
	copy(out[:HeaderBytes], header[:])
	copy(out[HeaderBytes:HeaderBytes+NonceBytes], env.Nonce[:])
	copy(out[HeaderBytes+NonceBytes:], env.Sealed[:])
	return out, nil
}

// DecodeEnvelope strictly parses an exact 126-byte ZHD1 v1 envelope and
// validates sender_disco_pubkey (P2-02 section 12.1, OD-P202-7).
func DecodeEnvelope(b []byte) (Envelope, error) {
	if Classify(b) != KindV1 {
		return Envelope{}, ErrMalformed
	}
	if err := ValidatePublicKey(b[6:HeaderBytes]); err != nil {
		return Envelope{}, ErrMalformed
	}
	var env Envelope
	copy(env.SenderDiscoPubKey[:], b[6:HeaderBytes])
	copy(env.Nonce[:], b[HeaderBytes:HeaderBytes+NonceBytes])
	copy(env.Sealed[:], b[HeaderBytes+NonceBytes:WireBytes])
	return env, nil
}

// EncodePlaintext serializes and validates a Ping or Pong plaintext into 48 bytes.
func EncodePlaintext(p Plaintext) ([PlaintextBytes]byte, error) {
	var out [PlaintextBytes]byte
	if p.ProbeSeq == 0 {
		return out, ErrMalformed
	}
	out[0] = byte(p.Type)
	copy(out[1:13], p.TxID[:])
	binary.BigEndian.PutUint64(out[13:21], p.SenderBootEpoch)
	binary.BigEndian.PutUint64(out[21:29], p.ProbeSeq)

	switch p.Type {
	case MessagePing:
		if p.Observed.IsValid() {
			return [PlaintextBytes]byte{}, ErrMalformed
		}
		return out, nil
	case MessagePong:
		if !p.Observed.IsValid() {
			out[pongFamilyOffset] = observedFamilyNone
			return out, nil
		}
		if !validObservedAddrPort(p.Observed) {
			return [PlaintextBytes]byte{}, ErrMalformed
		}
		addr := p.Observed.Addr()
		if addr.Is4() {
			out[pongFamilyOffset] = observedFamilyV4
			b4 := addr.As4()
			copy(out[pongAddrOffset:pongAddrOffset+4], b4[:])
		} else {
			out[pongFamilyOffset] = observedFamilyV6
			b16 := addr.As16()
			copy(out[pongAddrOffset:pongAddrOffset+ObservedAddrBytes], b16[:])
		}
		binary.BigEndian.PutUint16(out[pongPortOffset:PlaintextBytes], p.Observed.Port())
		return out, nil
	default:
		return [PlaintextBytes]byte{}, ErrMalformed
	}
}

// DecodePlaintext strictly parses and validates a 48-byte Ping or Pong payload.
func DecodePlaintext(b []byte) (Plaintext, error) {
	if len(b) != PlaintextBytes {
		return Plaintext{}, ErrMalformed
	}
	p := Plaintext{
		Type:            MessageType(b[0]),
		SenderBootEpoch: binary.BigEndian.Uint64(b[13:21]),
		ProbeSeq:        binary.BigEndian.Uint64(b[21:29]),
	}
	copy(p.TxID[:], b[1:13])
	if p.ProbeSeq == 0 {
		return Plaintext{}, ErrMalformed
	}

	switch p.Type {
	case MessagePing:
		if !allZero(b[pingReservedOffset:PlaintextBytes]) {
			return Plaintext{}, ErrMalformed
		}
		return p, nil
	case MessagePong:
		fam := b[pongFamilyOffset]
		port := binary.BigEndian.Uint16(b[pongPortOffset:PlaintextBytes])
		switch fam {
		case observedFamilyNone:
			if port != 0 || !allZero(b[pongAddrOffset:pongPortOffset]) {
				return Plaintext{}, ErrMalformed
			}
			return p, nil
		case observedFamilyV4:
			if port == 0 || !allZero(b[pongAddrOffset+4:pongPortOffset]) {
				return Plaintext{}, ErrMalformed
			}
			var b4 [4]byte
			copy(b4[:], b[pongAddrOffset:pongAddrOffset+4])
			ap := netip.AddrPortFrom(netip.AddrFrom4(b4), port)
			if !validObservedAddrPort(ap) {
				return Plaintext{}, ErrMalformed
			}
			p.Observed = ap
			return p, nil
		case observedFamilyV6:
			if port == 0 {
				return Plaintext{}, ErrMalformed
			}
			var b16 [16]byte
			copy(b16[:], b[pongAddrOffset:pongPortOffset])
			ap := netip.AddrPortFrom(netip.AddrFrom16(b16), port)
			if !validObservedAddrPort(ap) {
				return Plaintext{}, ErrMalformed
			}
			p.Observed = ap
			return p, nil
		default:
			return Plaintext{}, ErrMalformed
		}
	default:
		return Plaintext{}, ErrMalformed
	}
}

func validObservedAddrPort(ap netip.AddrPort) bool {
	if !ap.IsValid() || ap.Port() == 0 {
		return false
	}
	a := ap.Addr()
	return !a.Is4In6() && a.Zone() == "" &&
		!a.IsUnspecified() && !a.IsMulticast() &&
		a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func allZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

// isCanonicalUUID checks the 36-byte lowercase hyphenated RFC 9562 text form
// without normalization (ADR-062).
func isCanonicalUUID(s string) bool {
	if len(s) != CanonicalUUIDBytes {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := range CanonicalUUIDBytes {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
