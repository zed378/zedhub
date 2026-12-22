package relayproto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// ChallengeTranscriptDomain is the exact 34-byte ASCII domain prefix for
	// relay state feed challenge authentication (ADR-166, P2-04 section 13.8).
	// It is disjoint from controlproto.ChallengeTranscriptDomain so node and
	// relay signatures can never cross-verify.
	ChallengeTranscriptDomain = "zedhub.relay.v1/relay-challenge/v1"

	transcriptFixedBytes = len(ChallengeTranscriptDomain) + 2 + 2 + CanonicalUUIDLength + NonceSize + 8 // 114

	// MinChallengeTranscriptBytes is the length with a 1-byte controller_id (115).
	MinChallengeTranscriptBytes = transcriptFixedBytes + 1
	// MaxChallengeTranscriptBytes is the length with a 255-byte controller_id (369).
	MaxChallengeTranscriptBytes = transcriptFixedBytes + MaxControllerIDBytes
)

// ChallengeTranscriptParams holds all values bound by the canonical relay
// state feed challenge transcript (ADR-166, P2-04 section 13.8).
type ChallengeTranscriptParams struct {
	ControllerID  string
	RelayID       string
	Nonce         [NonceSize]byte
	SelectedMajor uint32
	SelectedMinor uint32
}

// BuildChallengeTranscript encodes the canonical big-endian transcript:
// domain || u16be(len(controller_id)) || controller_id || u16be(36) || relay_id ||
// nonce(32) || u32be(selected_major) || u32be(selected_minor).
func BuildChallengeTranscript(p ChallengeTranscriptParams) ([]byte, error) {
	if err := validateChallengeTranscriptParams(p); err != nil {
		return nil, err
	}
	cLen := len(p.ControllerID)
	out := make([]byte, 0, transcriptFixedBytes+cLen)
	out = append(out, ChallengeTranscriptDomain...)
	out = binary.BigEndian.AppendUint16(out, uint16(cLen)) // #nosec G115 -- validated 1..255
	out = append(out, p.ControllerID...)
	out = binary.BigEndian.AppendUint16(out, CanonicalUUIDLength)
	out = append(out, p.RelayID...)
	out = append(out, p.Nonce[:]...)
	out = binary.BigEndian.AppendUint32(out, p.SelectedMajor)
	out = binary.BigEndian.AppendUint32(out, p.SelectedMinor)
	return out, nil
}

// ParseChallengeTranscript decodes and validates a canonical relay challenge
// transcript, rejecting wrong domains, truncation, trailing bytes, bad lengths,
// non-canonical UUIDs, and unsupported versions.
func ParseChallengeTranscript(raw []byte) (ChallengeTranscriptParams, error) {
	if len(raw) > MaxChallengeTranscriptBytes {
		return ChallengeTranscriptParams{}, ErrMessageTooLarge
	}
	if len(raw) < MinChallengeTranscriptBytes {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: truncated challenge transcript", ErrMalformedMessage)
	}
	if !bytes.Equal(raw[:len(ChallengeTranscriptDomain)], []byte(ChallengeTranscriptDomain)) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid challenge transcript domain", ErrInvalidField)
	}

	var p ChallengeTranscriptParams
	off := len(ChallengeTranscriptDomain)

	cLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if cLen < 1 || cLen > MaxControllerIDBytes || off+cLen+2+CanonicalUUIDLength+NonceSize+8 != len(raw) {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid controller_id length or trailing bytes", ErrMalformedMessage)
	}
	p.ControllerID = string(raw[off : off+cLen])
	off += cLen

	rLen := int(binary.BigEndian.Uint16(raw[off : off+2]))
	off += 2
	if rLen != CanonicalUUIDLength {
		return ChallengeTranscriptParams{}, fmt.Errorf("%w: invalid relay_id length", ErrInvalidField)
	}
	p.RelayID = string(raw[off : off+CanonicalUUIDLength])
	off += CanonicalUUIDLength

	copy(p.Nonce[:], raw[off:off+NonceSize])
	off += NonceSize

	p.SelectedMajor = binary.BigEndian.Uint32(raw[off : off+4])
	off += 4
	p.SelectedMinor = binary.BigEndian.Uint32(raw[off : off+4])

	if err := validateChallengeTranscriptParams(p); err != nil {
		return ChallengeTranscriptParams{}, err
	}
	return p, nil
}

// SignChallenge signs the canonical relay challenge transcript with raw RFC 8032 Ed25519.
func SignChallenge(priv ed25519.PrivateKey, p ChallengeTranscriptParams) ([SignatureSize]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return [SignatureSize]byte{}, fmt.Errorf("%w: invalid ed25519 private key length", ErrInvalidField)
	}
	transcript, err := BuildChallengeTranscript(p)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	sig := ed25519.Sign(priv, transcript)
	var out [SignatureSize]byte
	copy(out[:], sig)
	return out, nil
}

// VerifyChallenge verifies a raw RFC 8032 Ed25519 signature over the canonical
// relay challenge transcript (AB-08, ADR-166).
func VerifyChallenge(pub [PublicKeySize]byte, p ChallengeTranscriptParams, sig [SignatureSize]byte) error {
	if pub == ([PublicKeySize]byte{}) {
		return fmt.Errorf("%w: zero ed25519 public key", ErrInvalidField)
	}
	transcript, err := BuildChallengeTranscript(p)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub[:]), transcript, sig[:]) {
		return ErrInvalidSignature
	}
	return nil
}

func validateChallengeTranscriptParams(p ChallengeTranscriptParams) error {
	if err := controlproto.ValidateOpaqueID(p.ControllerID, 1, MaxControllerIDBytes); err != nil {
		return fmt.Errorf("%w: invalid controller_id", ErrInvalidField)
	}
	if err := controlproto.ValidateCanonicalUUID(p.RelayID); err != nil {
		return fmt.Errorf("%w: invalid relay_id", ErrInvalidField)
	}
	if p.SelectedMajor != SupportedProtocolMajor || p.SelectedMinor < SupportedProtocolMinorMin || p.SelectedMinor > SupportedProtocolMinorMax {
		return fmt.Errorf("%w: unsupported selected version", ErrUnsupportedVersion)
	}
	return nil
}
