// Package relaytoken encodes, signs, parses, and verifies controller-signed
// relay admission tokens without performing any network I/O (P2-04, ADR-136,
// ADR-164, ADR-165, ADR-166, ADR-168).
package relaytoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// Domain is the exact 30-byte ASCII domain prefix for signed token payloads (P2-04 section 13.1).
	Domain = "zedhub.relay.v1/relay-token/v1"
	// KeyIDDomain is the exact domain prefix for deriving key_id from an Ed25519 public key (P2-04 section 13.1).
	KeyIDDomain = "zedhub.relay.v1/key-id/v1"

	// Version is the only supported relay token format version.
	Version uint8 = 1

	// TransportScopeTCPTLS authorizes TCP/TLS relay transport only (ADR-168).
	// UDP (0x02) is reserved under PG-50 and rejected in Phase 2.
	TransportScopeTCPTLS uint8 = 0x01

	// Fixed cryptographic and identifier widths (P2-04 section 13.1).
	KeyIDSize            = 8
	TokenIDSize          = 16
	PublicKeySize        = controlproto.Ed25519PublicKeySize
	SignatureSize        = controlproto.Ed25519SignatureSize
	MaxControllerIDBytes = controlproto.MaxControllerIDBytes

	// Lifetime and skew bounds (initial values, ADR-045, ADR-135, ADR-136).
	MaxTokenTTLSeconds  int64 = 300
	MaxSessionSeconds   int64 = 86400
	MaxClockSkewSeconds int64 = 30

	// Fixed overhead inside RelayTokenPayload excluding controller_id bytes:
	// domain(30) + version(1) + key_id(8) + token_id(16) + controller_id_len(2) +
	// relay_id(38) + network_id(38) + source_node_id(38) + source_machine_pubkey(32) +
	// source_node_pubkey(32) + dest_node_id(38) + dest_node_pubkey(32) +
	// transport_scope(1) + 4*timestamps(32).
	payloadTrailerBytes = 4*(2+controlproto.CanonicalUUIDLength) + PublicKeySize + 2*controlproto.WireGuardPublicKeySize + 1 + 4*8 // 281
	payloadFixedBytes   = len(Domain) + 1 + KeyIDSize + TokenIDSize + 2 + payloadTrailerBytes                                      // 338

	// Derived wire and payload size bounds (initial values, P2-04 section 13.1, ADR-176).
	MinPayloadBytes    = payloadFixedBytes + 1                    // 339
	MaxPayloadBytes    = payloadFixedBytes + MaxControllerIDBytes // 593
	wireLengthBytes    = 2
	MinWireBytes       = wireLengthBytes + MinPayloadBytes + SignatureSize // 405
	MaxWireBytes       = wireLengthBytes + MaxPayloadBytes + SignatureSize // 659
	MaxRelayTokenBytes = MaxWireBytes                                      // 659
)

const redactedText = "[REDACTED]"

var (
	// ErrMalformed is the single fixed error for any syntactically or structurally
	// invalid relay token (AB-08, AB-21). It never contains input bytes.
	ErrMalformed = errors.New("relaytoken: malformed token")

	// ErrRefused is the single fixed error for any well-formed relay token refused
	// by admission policy, key lookup, signature check, clock rules, revocation,
	// replay cache, or state freshness (AB-08, AB-21). It never contains input bytes.
	ErrRefused = errors.New("relaytoken: token refused")

	// ErrInvalidState is the fixed error returned when SetState rejects a verifier
	// state update without modifying the active state (AB-08, AB-21).
	ErrInvalidState = errors.New("relaytoken: invalid verifier state")
)

// Token holds a wire-encoded relay token behind two pointer levels so fmt,
// slog, and reflection cannot expose raw token bytes even inside an unexported
// struct field (AB-21, matching internal/controller/pepper).
type Token struct {
	value **[]byte
}

// NewToken wraps bounded wire bytes in a redacted Token copy.
func NewToken(wire []byte) (Token, error) {
	if len(wire) < MinWireBytes || len(wire) > MaxWireBytes {
		return Token{}, ErrMalformed
	}
	copied := make([]byte, len(wire))
	copy(copied, wire)
	ptr := &copied
	return Token{value: &ptr}, nil
}

// Bytes returns a copy of the wire-encoded token and true if initialized.
func (t Token) Bytes() ([]byte, bool) {
	if t.value == nil || *t.value == nil {
		return nil, false
	}
	src := **t.value
	if len(src) == 0 {
		return nil, false
	}
	out := make([]byte, len(src))
	copy(out, src)
	return out, true
}

// Zero clears the token bytes held in memory (P2-04 section 11, AB-21).
func (t Token) Zero() {
	if t.value == nil || *t.value == nil {
		return
	}
	clear(**t.value)
}

// String redacts the token from ordinary formatting (AB-21).
func (Token) String() string { return redactedText }

// GoString redacts the token from Go-syntax formatting (AB-21).
func (Token) GoString() string { return redactedText }

// Format redacts the token for every fmt verb (AB-21).
func (Token) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts the token when passed to slog (AB-21).
func (Token) LogValue() slog.Value { return slog.StringValue(redactedText) }

// Claims holds the fields carried in a signed RelayTokenPayload (P2-04 section 13.1, ADR-176).
type Claims struct {
	Version             uint8
	KeyID               [KeyIDSize]byte
	TokenID             [TokenIDSize]byte
	ControllerID        string
	RelayID             string
	NetworkID           string
	SourceNodeID        string
	SourceMachinePubKey [PublicKeySize]byte
	SourceNodePubKey    [controlproto.WireGuardPublicKeySize]byte
	DestNodeID          string
	DestNodePubKey      [controlproto.WireGuardPublicKeySize]byte
	TransportScope      uint8
	IssuedAt            int64
	NotBefore           int64
	ExpiresAt           int64
	SessionMax          int64
}

// String redacts token claims from ordinary formatting (AB-21).
func (Claims) String() string { return redactedText }

// GoString redacts token claims from Go-syntax formatting (AB-21).
func (Claims) GoString() string { return redactedText }

// Format redacts token claims for every fmt verb (AB-21).
func (Claims) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts token claims when passed to slog (AB-21).
func (Claims) LogValue() slog.Value { return slog.StringValue(redactedText) }

// Parsed holds validated claims alongside the exact signed payload bytes and
// raw Ed25519 signature extracted from a wire token.
type Parsed struct {
	Claims    Claims
	Payload   []byte
	Signature [SignatureSize]byte
}

// String redacts parsed tokens from ordinary formatting (AB-21).
func (Parsed) String() string { return redactedText }

// GoString redacts parsed tokens from Go-syntax formatting (AB-21).
func (Parsed) GoString() string { return redactedText }

// Format redacts parsed tokens for every fmt verb (AB-21).
func (Parsed) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redactedText)
}

// LogValue redacts parsed tokens when passed to slog (AB-21).
func (Parsed) LogValue() slog.Value { return slog.StringValue(redactedText) }

// KeyID returns the first 8 bytes of SHA-256(KeyIDDomain || publicKey) (P2-04 section 13.1, OD-05).
func KeyID(publicKey [PublicKeySize]byte) [KeyIDSize]byte {
	var buf [len(KeyIDDomain) + PublicKeySize]byte
	n := copy(buf[:], KeyIDDomain)
	copy(buf[n:], publicKey[:])
	sum := sha256.Sum256(buf[:])
	var id [KeyIDSize]byte
	copy(id[:], sum[:KeyIDSize])
	return id
}

// Encode validates c against every rule of section 13.1 and returns the
// canonical RelayTokenPayload bytes (without length prefix or signature).
func (c Claims) Encode() ([]byte, error) {
	if err := validateClaims(c); err != nil {
		return nil, err
	}
	return encodePayload(c), nil
}

// Sign encodes c and signs the canonical payload with raw RFC 8032 Ed25519.
// If c.KeyID is zero it is populated from priv's public half; a non-zero
// c.KeyID that does not match priv's public half is rejected with ErrMalformed.
func (c Claims) Sign(priv ed25519.PrivateKey) (Token, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Token{}, ErrMalformed
	}
	var pub [PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	derived := KeyID(pub)
	if c.KeyID == ([KeyIDSize]byte{}) {
		c.KeyID = derived
	} else if c.KeyID != derived {
		return Token{}, ErrMalformed
	}
	payload, err := c.Encode()
	if err != nil {
		return Token{}, err
	}
	sig := ed25519.Sign(priv, payload)
	wire := make([]byte, 0, wireLengthBytes+len(payload)+SignatureSize)
	// payload length is validated in 339..593 by validateClaims.
	wire = binary.BigEndian.AppendUint16(wire, uint16(len(payload))) // #nosec G115 -- validated 339..593
	wire = append(wire, payload...)
	wire = append(wire, sig...)
	ptr := &wire
	return Token{value: &ptr}, nil
}

// Parse validates wire bounds and decodes a canonical RelayTokenWire into its
// claims, exact signed payload copy, and raw signature (P2-04 section 13.1).
// It does not verify the signature or replay/revocation state.
func Parse(wire []byte) (Parsed, error) {
	// Reject out-of-range inputs before allocating (Hard rule 9, AB-04).
	if len(wire) < MinWireBytes || len(wire) > MaxWireBytes {
		return Parsed{}, ErrMalformed
	}
	payloadLen := int(binary.BigEndian.Uint16(wire[:wireLengthBytes]))
	if payloadLen < MinPayloadBytes || payloadLen > MaxPayloadBytes || payloadLen != len(wire)-wireLengthBytes-SignatureSize {
		return Parsed{}, ErrMalformed
	}
	payload := wire[wireLengthBytes : wireLengthBytes+payloadLen]
	if !bytes.HasPrefix(payload, []byte(Domain)) {
		return Parsed{}, ErrMalformed
	}

	var c Claims
	off := len(Domain)
	c.Version = payload[off]
	off++
	if c.Version != Version {
		return Parsed{}, ErrMalformed
	}
	copy(c.KeyID[:], payload[off:off+KeyIDSize])
	off += KeyIDSize
	copy(c.TokenID[:], payload[off:off+TokenIDSize])
	off += TokenIDSize

	cLen := int(binary.BigEndian.Uint16(payload[off : off+2]))
	off += 2
	if cLen < 1 || cLen > MaxControllerIDBytes || off+cLen+payloadTrailerBytes != len(payload) {
		return Parsed{}, ErrMalformed
	}
	c.ControllerID = string(payload[off : off+cLen])
	off += cLen

	var ok bool
	c.RelayID, off, ok = readUUIDField(payload, off)
	if !ok {
		return Parsed{}, ErrMalformed
	}
	c.NetworkID, off, ok = readUUIDField(payload, off)
	if !ok {
		return Parsed{}, ErrMalformed
	}
	c.SourceNodeID, off, ok = readUUIDField(payload, off)
	if !ok {
		return Parsed{}, ErrMalformed
	}
	copy(c.SourceMachinePubKey[:], payload[off:off+PublicKeySize])
	off += PublicKeySize
	copy(c.SourceNodePubKey[:], payload[off:off+controlproto.WireGuardPublicKeySize])
	off += controlproto.WireGuardPublicKeySize

	c.DestNodeID, off, ok = readUUIDField(payload, off)
	if !ok {
		return Parsed{}, ErrMalformed
	}
	copy(c.DestNodePubKey[:], payload[off:off+controlproto.WireGuardPublicKeySize])
	off += controlproto.WireGuardPublicKeySize

	c.TransportScope = payload[off]
	off++
	c.IssuedAt = int64(binary.BigEndian.Uint64(payload[off : off+8])) // #nosec G115 -- two's complement i64be per spec
	off += 8
	c.NotBefore = int64(binary.BigEndian.Uint64(payload[off : off+8])) // #nosec G115 -- two's complement i64be per spec
	off += 8
	c.ExpiresAt = int64(binary.BigEndian.Uint64(payload[off : off+8])) // #nosec G115 -- two's complement i64be per spec
	off += 8
	c.SessionMax = int64(binary.BigEndian.Uint64(payload[off : off+8])) // #nosec G115 -- two's complement i64be per spec

	if err := validateClaims(c); err != nil {
		return Parsed{}, err
	}

	payloadCopy := make([]byte, len(payload))
	copy(payloadCopy, payload)
	var sig [SignatureSize]byte
	copy(sig[:], wire[wireLengthBytes+payloadLen:])
	return Parsed{
		Claims:    c,
		Payload:   payloadCopy,
		Signature: sig,
	}, nil
}

func readUUIDField(payload []byte, off int) (string, int, bool) {
	if off+2+controlproto.CanonicalUUIDLength > len(payload) {
		return "", 0, false
	}
	n := int(binary.BigEndian.Uint16(payload[off : off+2]))
	if n != controlproto.CanonicalUUIDLength {
		return "", 0, false
	}
	off += 2
	s := string(payload[off : off+controlproto.CanonicalUUIDLength])
	return s, off + controlproto.CanonicalUUIDLength, true
}

func validateClaims(c Claims) error {
	if c.Version != Version {
		return ErrMalformed
	}
	if err := controlproto.ValidateOpaqueID(c.ControllerID, 1, MaxControllerIDBytes); err != nil {
		return ErrMalformed
	}
	if err := controlproto.ValidateCanonicalUUID(c.RelayID); err != nil {
		return ErrMalformed
	}
	if err := controlproto.ValidateCanonicalUUID(c.NetworkID); err != nil {
		return ErrMalformed
	}
	if err := controlproto.ValidateCanonicalUUID(c.SourceNodeID); err != nil {
		return ErrMalformed
	}
	if err := controlproto.ValidateCanonicalUUID(c.DestNodeID); err != nil {
		return ErrMalformed
	}
	if c.SourceNodeID == c.DestNodeID {
		return ErrMalformed
	}
	// ADR-176: refuse an all-zero Ed25519 machine public key.
	if c.SourceMachinePubKey == ([PublicKeySize]byte{}) {
		return ErrMalformed
	}
	// ADR-168: Phase 2 issues and accepts TCP/TLS scope (0x01) only.
	if c.TransportScope != TransportScopeTCPTLS {
		return ErrMalformed
	}
	if c.IssuedAt <= 0 || c.NotBefore < c.IssuedAt {
		return ErrMalformed
	}
	if c.ExpiresAt <= c.NotBefore || c.ExpiresAt-c.IssuedAt > MaxTokenTTLSeconds {
		return ErrMalformed
	}
	if c.SessionMax < c.ExpiresAt || c.SessionMax-c.IssuedAt > MaxSessionSeconds {
		return ErrMalformed
	}
	return nil
}

func encodePayload(c Claims) []byte {
	out := make([]byte, 0, payloadFixedBytes+len(c.ControllerID))
	out = append(out, Domain...)
	out = append(out, c.Version)
	out = append(out, c.KeyID[:]...)
	out = append(out, c.TokenID[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c.ControllerID))) // #nosec G115 -- validated 1..255
	out = append(out, c.ControllerID...)
	out = appendUUIDField(out, c.RelayID)
	out = appendUUIDField(out, c.NetworkID)
	out = appendUUIDField(out, c.SourceNodeID)
	out = append(out, c.SourceMachinePubKey[:]...)
	out = append(out, c.SourceNodePubKey[:]...)
	out = appendUUIDField(out, c.DestNodeID)
	out = append(out, c.DestNodePubKey[:]...)
	out = append(out, c.TransportScope)
	out = binary.BigEndian.AppendUint64(out, uint64(c.IssuedAt))   // #nosec G115 -- two's complement i64be per spec
	out = binary.BigEndian.AppendUint64(out, uint64(c.NotBefore))  // #nosec G115 -- two's complement i64be per spec
	out = binary.BigEndian.AppendUint64(out, uint64(c.ExpiresAt))  // #nosec G115 -- two's complement i64be per spec
	out = binary.BigEndian.AppendUint64(out, uint64(c.SessionMax)) // #nosec G115 -- two's complement i64be per spec
	return out
}

func appendUUIDField(dst []byte, id string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, controlproto.CanonicalUUIDLength)
	return append(dst, id...)
}
