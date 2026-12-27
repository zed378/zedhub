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

	// ADR-139 (initial values): the controller sends a Keepalive to a stream that
	// asked for it after this much send-idle time. Measured through a Cloudflare
	// Tunnel an idle stream was cut about 120 s after the last data, so the
	// interval leaves a margin of about four. An agent refuses more than
	// KeepaliveAgentMaxPerMinute in any 60 s window (jitter allowance, not a rate
	// the controller targets).
	KeepaliveInterval          = 30 * time.Second
	KeepaliveAgentMaxPerMinute = 6

	// P1 supported protocol version (ADR-083: 1.0 only). Existing callers
	// keep comparing against SupportedProtocolMinor until wired for 1.1.
	SupportedProtocolMajor uint32 = 1
	SupportedProtocolMinor uint32 = 0
	// Negotiable minor range for version-aware entry points (ADR-167, ADR-202).
	MinSupportedProtocolMinor uint32 = 0
	MaxSupportedProtocolMinor uint32 = 2
	// MaxOfferedProtocolMinor is what agents ask for. It stays below 1.2 until
	// they enforce a policy filter (P3-07, ADR-202).
	MaxOfferedProtocolMinor uint32 = 1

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
	MaxAddressesPerNode     = 2  // ADR-090: 1 IPv4 /32 + 1 IPv6 /128
	MaxEndpointsPerPeer     = 1  // ADR-090: at most 1 numeric UDP endpoint per peer
	MaxInboundGrantsPerView = 49 // ADR-046 / ADR-090: 49 unique grants
	MaxSourceIPsPerGrant    = 2  // ADR-090: 1 IPv4 /32 + 1 IPv6 /128
	MaxGrantIDBytes         = 64 // Initial P1 bound
	MaxCIDRStringBytes      = 64 // Initial P1 bound
	MaxEndpointStringBytes  = 64 // Initial P1 bound (numeric ip:port or [ipv6]:port <= 47 bytes)

	// MaxCandidatesPerPeer includes the administrator's endpoint (ADR-127,
	// ADR-169, ADR-180, initial value).
	MaxCandidatesPerPeer = 8

	// Bounds of one policy filter (ADR-202, initial values).
	MaxPolicyRulesPerDirection = 256
	MaxPortRangesPerRule       = 64

	// Relay map and token message bounds (initial values, P2-04 sections 9.3, 9.4, 13.1, 13.7).
	MaxEnabledRelays           = 16
	MaxRelayHostnameBytes      = 253
	MaxRelayAddresses          = 2
	MaxRelayAddressStringBytes = 64 // Canonical IPv6 literal is at most 39 bytes
	MaxRelayTokenPeers         = MaxPeersPerView
	MaxRelayTokenBytes         = 659 // ADR-176: includes 32-byte source_machine_pubkey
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
