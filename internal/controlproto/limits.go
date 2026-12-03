// Package controlproto defines shared wire bounds, protocol-version negotiation,
// and pre-allocation protobuf validators for zedhub.control.v1 (P1-06, ADR-046,
// ADR-048, ADR-067, ADR-083).
package controlproto

import (
	"errors"
	"time"
)

const (
	// Initial control protocol bounds (ADR-046, initial values).
	MaxControlMessageBytes    = 1 << 20   // 1 MiB = 1,048,576 bytes
	MaxPeersPerView           = 49        // Q-02 50-node network minus self
	MaxSerializedDeltaBytes   = 256 << 10 // 256 KiB = 262,144 bytes
	MaxSubscriberQueueEntries = 8         // Max queued outbound envelopes per stream
	MaxSubscriberQueueBytes   = 512 << 10 // 512 KiB = 524,288 bytes
	MaxSubscriptionsPerNode   = 1         // Active netmap stream per authenticated node
	MaxControllerStreams      = 250       // Global active Connect streams
	UnaryRPCDeadline          = 10 * time.Second
	AuthHandshakeDeadline     = 15 * time.Second
	StreamWriteDeadline       = 5 * time.Second
	ReconnectBackoffInitial   = 1 * time.Second
	ReconnectBackoffMax       = 60 * time.Second

	// P1 supported protocol version (ADR-083: 1.0 only).
	SupportedProtocolMajor uint32 = 1
	SupportedProtocolMinor uint32 = 0

	// Fixed cryptographic and identifier widths (ADR-040, ADR-054, ADR-062, ADR-072).
	CanonicalUUIDLength     = 36
	NonceSize               = 32
	AttemptIDSize           = 16
	BootEpochSize           = 16
	Ed25519PublicKeySize    = 32
	Ed25519SignatureSize    = 64
	WireGuardPublicKeySize  = 32
	DiscoPublicKeySize      = 32
	MaxControllerIDBytes    = 255
	MaxPreAuthKeyWireBytes  = 128
	MinClientOpIDBytes      = 1
	MaxClientOpIDBytes      = 128
	MaxProtoRecursionDepth  = 16
	MaxAddressesPerNode     = 16  // Initial pre-allocation bound
	MaxEndpointsPerPeer     = 16  // Initial pre-allocation bound
	MaxInboundGrantsPerView = 49  // Initial pre-allocation bound (ADR-055 grant_in4/6)
	MaxSourceIPsPerGrant    = 16  // Initial pre-allocation bound
	MaxGrantIDBytes         = 64  // Initial pre-allocation bound
	MaxCIDRStringBytes      = 64  // Initial pre-allocation bound
	MaxEndpointStringBytes  = 256 // Initial pre-allocation bound
)

var (
	// ErrMessageTooLarge reports a serialized payload exceeding ADR-046 bounds (AB-04).
	ErrMessageTooLarge = errors.New("control message exceeds size limit")
	// ErrDeltaTooLarge reports a serialized delta exceeding 256 KiB (ADR-046).
	ErrDeltaTooLarge = errors.New("netmap delta exceeds size limit")
	// ErrMalformedMessage reports invalid wire framing, unknown fields, or empty wrappers (AB-04).
	ErrMalformedMessage = errors.New("malformed control message")
	// ErrCollectionLimit reports a slice or string count exceeding pre-allocation caps (AB-04).
	ErrCollectionLimit = errors.New("control message exceeds collection limit")
	// ErrUnsupportedVersion reports a disjoint or unsupported protocol version range (ADR-083, AB-10).
	ErrUnsupportedVersion = errors.New("unsupported protocol version")
	// ErrInvalidField reports a semantically invalid identifier, key, CIDR, or enum (AB-04).
	ErrInvalidField = errors.New("invalid control message field")
)

// ProtocolVersion identifies a negotiated (major, minor) pair (ADR-048, ADR-083).
type ProtocolVersion struct {
	Major uint32
	Minor uint32
}
