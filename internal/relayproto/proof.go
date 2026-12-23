package relayproto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/controlproto"
)

const (
	// ProofTranscriptDomain is the exact 29-byte ASCII domain prefix for the
	// TLS-session-bound relay node proof transcript (SC-P205-03, P2-05 section 13.4).
	ProofTranscriptDomain = "zedhub.relay.v1/node-proof/v1"

	// TokenSHA256Size is the digest width of SHA-256(token_wire).
	TokenSHA256Size = sha256.Size

	// ProofTranscriptBytes is the exact byte length of the proof transcript (241).
	ProofTranscriptBytes = len(ProofTranscriptDomain) + 1 + 1 + RelayEKMSize + RelayServerNonceSize +
		3*(2+CanonicalUUIDLength) + TokenSHA256Size
)

var (
	// ErrInvalidProofTranscript reports any syntactically or semantically invalid
	// proof transcript without embedding input bytes (AB-04, AB-21).
	ErrInvalidProofTranscript = errors.New("relayproto: invalid proof transcript")

	// ErrInvalidProofSignature reports a failed Ed25519 proof signature or invalid
	// key width without embedding key or signature material (AB-08, AB-21).
	ErrInvalidProofSignature = errors.New("relayproto: invalid proof signature")

	// ErrProofEKMFailed reports a TLS version, ALPN, handshake state, or exporter
	// failure without embedding connection details (AB-10, AB-21).
	ErrProofEKMFailed = errors.New("relayproto: tls exporter failed")
)

// ProofTranscriptParams holds all fields bound by the canonical TLS-session-bound
// proof-of-possession transcript (P2-05 section 13.4, ADR-176).
// Formatting and slog output redact all fields so EKM, nonces, and IDs never leak (AB-21).
type ProofTranscriptParams struct {
	SelectedMajor uint8
	SelectedMinor uint8
	EKM           [RelayEKMSize]byte
	ServerNonce   [RelayServerNonceSize]byte
	RelayID       string
	NetworkID     string
	SourceNodeID  string
	TokenSHA256   [TokenSHA256Size]byte
}

func (ProofTranscriptParams) String() string             { return redactedFrameText }
func (ProofTranscriptParams) GoString() string           { return redactedFrameText }
func (ProofTranscriptParams) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, redactedFrameText) }
func (ProofTranscriptParams) LogValue() slog.Value       { return slog.StringValue(redactedFrameText) }

// ExportRelayEKM verifies that cs is a completed TLS 1.3 session with the
// negotiated ALPN RelayALPN and exports RelayEKMSize bytes under RelayEKMLabel
// with nil context (P2-05 section 13.3, AB-10).
func ExportRelayEKM(cs tls.ConnectionState) ([RelayEKMSize]byte, error) {
	if !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != RelayALPN {
		return [RelayEKMSize]byte{}, ErrProofEKMFailed
	}
	raw, err := cs.ExportKeyingMaterial(RelayEKMLabel, nil, RelayEKMSize)
	if err != nil || len(raw) != RelayEKMSize {
		clear(raw)
		return [RelayEKMSize]byte{}, ErrProofEKMFailed
	}
	var out [RelayEKMSize]byte
	copy(out[:], raw)
	clear(raw)
	return out, nil
}

// BuildProofTranscript encodes the exact 241-byte canonical big-endian transcript
// specified in P2-05 section 13.4 with no padding and no trailing bytes.
func BuildProofTranscript(p ProofTranscriptParams) ([]byte, error) {
	if err := validateProofTranscriptParams(p); err != nil {
		return nil, err
	}
	out := make([]byte, 0, ProofTranscriptBytes)
	out = append(out, ProofTranscriptDomain...)
	out = append(out, p.SelectedMajor, p.SelectedMinor)
	out = append(out, p.EKM[:]...)
	out = append(out, p.ServerNonce[:]...)
	out = appendProofUUIDField(out, p.RelayID)
	out = appendProofUUIDField(out, p.NetworkID)
	out = appendProofUUIDField(out, p.SourceNodeID)
	out = append(out, p.TokenSHA256[:]...)
	return out, nil
}

// DecodeProofTranscript parses and validates a canonical 241-byte proof transcript,
// rejecting wrong domains, length mismatches, non-canonical UUIDs, and unsupported versions.
func DecodeProofTranscript(raw []byte) (ProofTranscriptParams, error) {
	if len(raw) != ProofTranscriptBytes {
		return ProofTranscriptParams{}, ErrInvalidProofTranscript
	}
	if !bytes.Equal(raw[:len(ProofTranscriptDomain)], []byte(ProofTranscriptDomain)) {
		return ProofTranscriptParams{}, ErrInvalidProofTranscript
	}

	var p ProofTranscriptParams
	off := len(ProofTranscriptDomain)
	p.SelectedMajor = raw[off]
	p.SelectedMinor = raw[off+1]
	off += 2

	copy(p.EKM[:], raw[off:off+RelayEKMSize])
	off += RelayEKMSize
	copy(p.ServerNonce[:], raw[off:off+RelayServerNonceSize])
	off += RelayServerNonceSize

	var ok bool
	p.RelayID, off, ok = readProofUUIDField(raw, off)
	if !ok {
		return ProofTranscriptParams{}, ErrInvalidProofTranscript
	}
	p.NetworkID, off, ok = readProofUUIDField(raw, off)
	if !ok {
		return ProofTranscriptParams{}, ErrInvalidProofTranscript
	}
	p.SourceNodeID, off, ok = readProofUUIDField(raw, off)
	if !ok {
		return ProofTranscriptParams{}, ErrInvalidProofTranscript
	}
	copy(p.TokenSHA256[:], raw[off:off+TokenSHA256Size])

	if err := validateProofTranscriptParams(p); err != nil {
		return ProofTranscriptParams{}, err
	}
	return p, nil
}

// SignProof signs the canonical proof transcript with raw RFC 8032 Ed25519
// (no pre-hash, no Ed25519ph/ctx) using the node's machine private key (ADR-176).
func SignProof(priv ed25519.PrivateKey, p ProofTranscriptParams) ([SignatureSize]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return [SignatureSize]byte{}, ErrInvalidProofSignature
	}
	transcript, err := BuildProofTranscript(p)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	sig := ed25519.Sign(priv, transcript)
	clear(transcript)
	var out [SignatureSize]byte
	copy(out[:], sig)
	return out, nil
}

// VerifyProof verifies a raw RFC 8032 Ed25519 signature over the canonical
// proof transcript against the token's source machine public key (ADR-176, AB-08).
func VerifyProof(pub [PublicKeySize]byte, p ProofTranscriptParams, sig [SignatureSize]byte) error {
	if pub == ([PublicKeySize]byte{}) {
		return ErrInvalidProofSignature
	}
	transcript, err := BuildProofTranscript(p)
	if err != nil {
		return err
	}
	ok := ed25519.Verify(ed25519.PublicKey(pub[:]), transcript, sig[:])
	clear(transcript)
	if !ok {
		return ErrInvalidProofSignature
	}
	return nil
}

func validateProofTranscriptParams(p ProofTranscriptParams) error {
	if p.SelectedMajor != RelaySupportedMajor || p.SelectedMinor != RelaySupportedMinor {
		return ErrFrameUnsupportedVersion
	}
	if err := controlproto.ValidateCanonicalUUID(p.RelayID); err != nil {
		return ErrInvalidProofTranscript
	}
	if err := controlproto.ValidateCanonicalUUID(p.NetworkID); err != nil {
		return ErrInvalidProofTranscript
	}
	if err := controlproto.ValidateCanonicalUUID(p.SourceNodeID); err != nil {
		return ErrInvalidProofTranscript
	}
	return nil
}

func appendProofUUIDField(dst []byte, id string) []byte {
	dst = binary.BigEndian.AppendUint16(dst, CanonicalUUIDLength)
	return append(dst, id...)
}

func readProofUUIDField(raw []byte, off int) (string, int, bool) {
	if off+2+CanonicalUUIDLength > len(raw) {
		return "", 0, false
	}
	n := int(binary.BigEndian.Uint16(raw[off : off+2]))
	if n != CanonicalUUIDLength {
		return "", 0, false
	}
	off += 2
	return string(raw[off : off+CanonicalUUIDLength]), off + CanonicalUUIDLength, true
}
