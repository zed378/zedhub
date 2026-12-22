// Package relayproto defines wire bounds, version negotiation, pre-allocation
// protobuf validators, canonical challenge transcripts, and store/verifier
// conversions for the zedhub.relay.v1 relay state feed (P2-04, ADR-166).
package relayproto

import (
	"errors"

	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relaytoken"
)

const (
	// Initial per-message wire size caps for FetchState (ADR-166, P2-04 section 13.8).
	MaxHelloMessageBytes     = 1024      // 1 KiB
	MaxChallengeMessageBytes = 1024      // 1 KiB
	MaxProofMessageBytes     = 1024      // 1 KiB
	MaxStateMessageBytes     = 512 << 10 // 512 KiB = 524,288 bytes

	// Initial collection caps shared with the relay token verifier (P2-04 section 13.7).
	MaxVerificationKeys = relaytoken.MaxVerificationKeys // 4
	MaxCompromisedKeys  = relaytoken.MaxCompromisedKeys  // 16
	MaxBlockEntries     = relaytoken.MaxBlockEntries     // 4096

	// Fixed cryptographic and identifier widths (ADR-054, ADR-062, P2-04 section 13.8).
	NonceSize              = controlproto.NonceSize           // 32
	KeyIDSize              = relaytoken.KeyIDSize             // 8
	PublicKeySize          = relaytoken.PublicKeySize         // 32
	SignatureSize          = relaytoken.SignatureSize         // 64
	CanonicalUUIDLength    = controlproto.CanonicalUUIDLength // 36
	MaxControllerIDBytes   = controlproto.MaxControllerIDBytes
	MaxProtoRecursionDepth = controlproto.MaxProtoRecursionDepth

	// Supported relay state feed version range (ADR-166: 1.0 only).
	SupportedProtocolMajor    uint32 = 1
	SupportedProtocolMinorMin uint32 = 0
	SupportedProtocolMinorMax uint32 = 0
)

var (
	// ErrMessageTooLarge reports a serialized frame or field exceeding wire bounds (AB-04).
	ErrMessageTooLarge = errors.New("relayproto: message exceeds size limit")
	// ErrMalformedMessage reports invalid wire framing, unknown fields, duplicates, or wrong kind (AB-04).
	ErrMalformedMessage = errors.New("relayproto: malformed message")
	// ErrCollectionLimit reports a repeated field exceeding pre-allocation caps (AB-04).
	ErrCollectionLimit = errors.New("relayproto: collection exceeds limit")
	// ErrUnsupportedVersion reports an invalid, inverted, or disjoint feed version range (ADR-166).
	ErrUnsupportedVersion = errors.New("relayproto: unsupported feed version")
	// ErrInvalidField reports a semantically invalid identifier, key, length, or timestamp (AB-04).
	ErrInvalidField = errors.New("relayproto: invalid field")
	// ErrInvalidSignature reports a failed Ed25519 challenge-proof verification (AB-08).
	ErrInvalidSignature = errors.New("relayproto: invalid challenge signature")
	// ErrInvalidState reports an invalid store or wire relay feed state conversion (ADR-166).
	ErrInvalidState = errors.New("relayproto: invalid relay state")
)

// ProtocolVersion identifies a negotiated (major, minor) feed version (ADR-166).
type ProtocolVersion struct {
	Major uint32
	Minor uint32
}
