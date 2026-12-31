package store

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
)

const (
	// MaxEnabledRelays bounds enabled relays per installation (initial value, P2-04 section 13.7).
	MaxEnabledRelays = 16
	// MaxRelayNameLen bounds relay name length in bytes (initial value, P2-04 section 13.7).
	MaxRelayNameLen = 64
	// MaxRelayHostnameLen bounds relay hostname and TLS server name length in bytes (P2-04 section 13.7).
	MaxRelayHostnameLen = 253
	// DefaultRelayTCPPort is the initial default TCP/TLS relay port (ADR-039).
	DefaultRelayTCPPort uint16 = 443
	// DefaultRelayUDPSTUNPort is the initial default UDP STUN port (ADR-039).
	DefaultRelayUDPSTUNPort uint16 = 3478
	// MaxRelayRevocations caps relay_revocations entries before raising the installation-wide cutoff (initial value, ADR-136).
	MaxRelayRevocations = 4096
	// MaxRelaySigningKeys caps unretired signing keys in the relay verifier set (initial value, P2-04 section 13.7).
	MaxRelaySigningKeys = 4
	// MaxRelayCompromisedKeys caps compromised key identifiers in the relay state feed (initial value, P2-04 section 13.7).
	MaxRelayCompromisedKeys = 16
	// RelayCompromisedKeyRetentionSeconds keeps a compromised key in the feed longer than any session it could
	// have opened: 24 h (ADR-045) plus the 5 min a relay may still trust an old state (initial value, ADR-166).
	RelayCompromisedKeyRetentionSeconds = int64(25 * 60 * 60)
	// MaxRelayTokenClockSkewSeconds is the relay token clock-skew tolerance (initial value, P2-04 section 13.3).
	MaxRelayTokenClockSkewSeconds = int64(30)
	// RelayRevocationRetentionSeconds covers the maximum 24 h relay session cutoff (initial value, ADR-045, P2-04 section 16).
	RelayRevocationRetentionSeconds = int64(24 * 60 * 60)
	// RelayKeyExpiryMarginSeconds is the 5 min ADR-045 node-key margin required for relay token issuance.
	RelayKeyExpiryMarginSeconds = KeyExpiryMarginSeconds
	// RelayKeyActivateLeadSeconds is the routine rotation pending lead time before activation (initial value, P2-04 section 14.2).
	RelayKeyActivateLeadSeconds = int64(2 * 60)
	// RelayKeyVerifyOverlapSeconds is the routine rotation verify-only overlap window (initial value, P2-04 section 14.2).
	RelayKeyVerifyOverlapSeconds = int64(10 * 60)
	// MaxRelayMapNetworks bounds fan-out outbox updates on relay-map mutations (initial value, ADR-141).
	MaxRelayMapNetworks = 4096
	// RelayKeyIDLength is the byte length of a relay signing key identifier (P2-04 section 13.1).
	RelayKeyIDLength = 8
	// RelayMapUpdatedChangeKind is the netmap_outbox change_kind emitted on relay-map mutations (P2-04 section 16).
	RelayMapUpdatedChangeKind = "relay_map.updated"

	// Relay audit action names (P2-04 section 17.1).
	AuditActionRelayAdd         = "relay.add"
	AuditActionRelayUpdate      = "relay.update"
	AuditActionRelayEnable      = "relay.enable"
	AuditActionRelayDisable     = "relay.disable"
	AuditActionRelayRemove      = "relay.remove"
	AuditActionRelayKeyGenerate = "relay_key.generate"
	AuditActionRelayKeyRotate   = "relay_key.rotate"
	AuditActionRelayKeyRetire   = "relay_key.retire"
	AuditActionRelayTokenRevoke = "relay_token.revoke" // #nosec G101 -- audit action name, not a credential
)

// RelayRevocationReason classifies why a node cutoff was inserted into relay_revocations (ADR-136, P2-04 section 16).
type RelayRevocationReason string

const (
	RelayRevocationNodeDisabled RelayRevocationReason = "node_disabled"
	RelayRevocationNodeRemoved  RelayRevocationReason = "node_removed"
	RelayRevocationNodeExpired  RelayRevocationReason = "node_expired"
	RelayRevocationKeyRotated   RelayRevocationReason = "key_rotated"
	RelayRevocationManual       RelayRevocationReason = "manual"
	RelayRevocationRestore      RelayRevocationReason = "restore"
)

// IsValid reports whether r is permitted by the relay_revocations CHECK constraint.
func (r RelayRevocationReason) IsValid() bool {
	switch r {
	case RelayRevocationNodeDisabled,
		RelayRevocationNodeRemoved,
		RelayRevocationNodeExpired,
		RelayRevocationKeyRotated,
		RelayRevocationManual,
		RelayRevocationRestore:
		return true
	default:
		return false
	}
}

// Relay represents an installation-global operator-configured relay row (ADR-026, ADR-039, ADR-166, ADR-168).
type Relay struct {
	RelayID        ID
	Name           string
	Hostname       string
	TLSServerName  string
	TCPPort        uint16
	UDPRelayPort   uint16 // Must remain 0 in Phase 2 (ADR-168).
	UDPSTUNPort    uint16
	IPv4Addr       *[4]byte
	IPv6Addr       *[16]byte
	IdentityPubKey [32]byte
	Enabled        bool
	CreatedAt      int64
	UpdatedAt      int64
	RemovedAt      *int64
}

// SameSettings reports whether two relays have equal admin-editable settings.
// Enabled state and timestamps are not compared: they have their own transitions.
func (r *Relay) SameSettings(o *Relay) bool {
	return r.Name == o.Name && r.Hostname == o.Hostname && r.TLSServerName == o.TLSServerName &&
		r.TCPPort == o.TCPPort && r.UDPRelayPort == o.UDPRelayPort && r.UDPSTUNPort == o.UDPSTUNPort &&
		equalOptional(r.IPv4Addr, o.IPv4Addr) && equalOptional(r.IPv6Addr, o.IPv6Addr) &&
		r.IdentityPubKey == o.IdentityPubKey
}

func equalOptional[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// RelayMapView pairs the enabled relay list (sorted by relay_id) with the monotonic map revision for netmap compilation.
type RelayMapView struct {
	Revision uint64
	Relays   []Relay
}

// RelaySigningKey holds public signing-key metadata; private key bytes are never persisted (P2-04 section 14.1).
type RelaySigningKey struct {
	KeyID       [RelayKeyIDLength]byte
	PublicKey   [32]byte
	CreatedAt   int64
	ActivateAt  int64
	VerifyUntil *int64
	RetiredAt   *int64
	// CompromisedAt is set only on a retired key whose open relay sessions must end (P2-04 section 14.2).
	CompromisedAt *int64
}

// MaySign reports whether the key may sign tokens. Rotation bounds a key by the
// activation of its successor plus the overlap, so from that activation on it
// only verifies, even if the successor was retired since (ADR-240).
func (k RelaySigningKey) MaySign(nowUnix int64) bool {
	return k.RetiredAt == nil && k.CompromisedAt == nil && k.ActivateAt <= nowUnix &&
		(k.VerifyUntil == nil || nowUnix < *k.VerifyUntil-RelayKeyVerifyOverlapSeconds)
}

// RelayRevocation represents a per-node cutoff entry in relay_revocations (ADR-136, ADR-166).
type RelayRevocation struct {
	RevocationID       ID
	NetworkID          ID
	NodeID             ID
	RevokedBeforeUnixS int64
	ExpiresAt          int64
	Reason             RelayRevocationReason
	CreatedAt          int64
}

// RelayFeedState holds a consistent snapshot for the relay state feed (ADR-166, P2-04 section 13.8).
type RelayFeedState struct {
	Revision           uint64
	SigningKeys        []RelaySigningKey
	Revocations        []RelayRevocation
	CompromisedKeyIDs  [][RelayKeyIDLength]byte
	RevokedBeforeUnixS *int64
	ControllerTimeUnix int64
}

// RelayTokenEligibility holds verified node keys and expiry times for issuing a pair relay token (P2-04 section 15.1).
type RelayTokenEligibility struct {
	NetworkID        ID
	SourceNodeID     ID
	SourceNodePubKey [32]byte
	SourceKeyExpires int64
	DestNodeID       ID
	DestNodePubKey   [32]byte
	DestKeyExpires   int64
}

// ListRelaysRequest configures cursor-paginated relay listing. Removed tombstones are omitted by default.
type ListRelaysRequest struct {
	PageRequest
	IncludeRemoved bool
}

// CreateRelayParams defines inputs for adding an enabled relay with atomic audit and outbox publication.
type CreateRelayParams struct {
	RelayID        ID
	Name           string
	Hostname       string
	TLSServerName  string
	TCPPort        uint16
	UDPRelayPort   uint16
	UDPSTUNPort    uint16
	IPv4Addr       *[4]byte
	IPv6Addr       *[16]byte
	IdentityPubKey [32]byte
	NowUnix        int64
	Audit          AuditInput
}

// Validate checks relay creation inputs against P2-04 section 13.7 and ADR-168.
func (p CreateRelayParams) Validate() error {
	if p.RelayID.IsZero() {
		return fmt.Errorf("%w: relay_id is required", ErrInvalidInput)
	}
	if err := validateRelayFields(p.Name, p.Hostname, p.TLSServerName, p.TCPPort, p.UDPRelayPort, p.IPv4Addr, p.IPv6Addr, p.IdentityPubKey); err != nil {
		return err
	}
	return p.Audit.Validate()
}

// UpdateRelayParams defines inputs for updating mutable fields of a non-removed relay.
type UpdateRelayParams struct {
	RelayID ID
	// Expected is the relay the caller read before building this full replacement.
	// The update fails with ErrConflict when the stored settings differ from it, so
	// two concurrent partial edits cannot silently undo each other.
	Expected       *Relay
	Name           string
	Hostname       string
	TLSServerName  string
	TCPPort        uint16
	UDPRelayPort   uint16
	UDPSTUNPort    uint16
	IPv4Addr       *[4]byte
	IPv6Addr       *[16]byte
	IdentityPubKey [32]byte
	NowUnix        int64
	Audit          AuditInput
}

// Validate checks relay update inputs against P2-04 section 13.7 and ADR-168.
func (p UpdateRelayParams) Validate() error {
	if p.RelayID.IsZero() {
		return fmt.Errorf("%w: relay_id is required", ErrInvalidInput)
	}
	if p.Expected == nil || p.Expected.RelayID != p.RelayID {
		return fmt.Errorf("%w: the expected current relay is required", ErrInvalidInput)
	}
	if err := validateRelayFields(p.Name, p.Hostname, p.TLSServerName, p.TCPPort, p.UDPRelayPort, p.IPv4Addr, p.IPv6Addr, p.IdentityPubKey); err != nil {
		return err
	}
	return p.Audit.Validate()
}

// RelayStateParams defines inputs for enabling, disabling, or removing a relay.
type RelayStateParams struct {
	RelayID ID
	NowUnix int64
	Audit   AuditInput
}

// Validate checks relay state-transition inputs.
func (p RelayStateParams) Validate() error {
	if p.RelayID.IsZero() {
		return fmt.Errorf("%w: relay_id is required", ErrInvalidInput)
	}
	return p.Audit.Validate()
}

// CreateRelaySigningKeyParams defines inputs for inserting pending signing-key metadata (no private bytes).
type CreateRelaySigningKeyParams struct {
	KeyID      [RelayKeyIDLength]byte
	PublicKey  [32]byte
	CreatedAt  int64
	ActivateAt int64
	Audit      AuditInput
}

// Validate checks pending signing-key metadata inputs.
func (p CreateRelaySigningKeyParams) Validate() error {
	if p.KeyID == ([RelayKeyIDLength]byte{}) {
		return fmt.Errorf("%w: signing key_id is required", ErrInvalidInput)
	}
	if p.PublicKey == ([32]byte{}) {
		return fmt.Errorf("%w: signing public_key is required", ErrInvalidInput)
	}
	if p.ActivateAt < p.CreatedAt {
		return fmt.Errorf("%w: activate_at precedes created_at", ErrInvalidInput)
	}
	return p.Audit.Validate()
}

// RetireRelaySigningKeyParams defines inputs for retiring a relay signing key with zero overlap.
//
// Compromised also ends the relay sessions admitted under the key. It is accepted for a key that is already
// retired, because exposure can be found later.
type RetireRelaySigningKeyParams struct {
	KeyID       [RelayKeyIDLength]byte
	NowUnix     int64
	Compromised bool
	Audit       AuditInput
}

// Validate checks signing-key retirement inputs.
func (p RetireRelaySigningKeyParams) Validate() error {
	if p.KeyID == ([RelayKeyIDLength]byte{}) {
		return fmt.Errorf("%w: signing key_id is required", ErrInvalidInput)
	}
	return p.Audit.Validate()
}

// RotateRelaySigningKeyParams defines inputs for atomically rotating from an active
// signing key to a new pending signing key (P2-04 section 14.2).
type RotateRelaySigningKeyParams struct {
	KeyID                 [RelayKeyIDLength]byte
	PublicKey             [32]byte
	CreatedAt             int64
	ActivateAt            int64
	ExpectedPreviousKeyID [RelayKeyIDLength]byte
	Audit                 AuditInput
}

// Validate checks atomic signing-key rotation inputs.
func (p RotateRelaySigningKeyParams) Validate() error {
	if p.KeyID == ([RelayKeyIDLength]byte{}) {
		return fmt.Errorf("%w: signing key_id is required", ErrInvalidInput)
	}
	if p.PublicKey == ([32]byte{}) {
		return fmt.Errorf("%w: signing public_key is required", ErrInvalidInput)
	}
	if p.ActivateAt <= p.CreatedAt {
		return fmt.Errorf("%w: activate_at must follow created_at", ErrInvalidInput)
	}
	if p.ActivateAt > math.MaxInt64-RelayKeyVerifyOverlapSeconds {
		return fmt.Errorf("%w: signing key overlap exceeds timestamp range", ErrInvalidInput)
	}
	return p.Audit.Validate()
}

// RelaySigningKeyRotation holds the new pending key and the previous active key
// updated in the same transaction.
type RelaySigningKeyRotation struct {
	New      *RelaySigningKey
	Previous *RelaySigningKey
}

// RetireAndReplaceRelaySigningKeyParams defines inputs for retiring a signing key
// under BEGIN IMMEDIATE with sole-active protection or atomic compromise replacement
// (P2-04 section 14.2).
type RetireAndReplaceRelaySigningKeyParams struct {
	KeyID          [RelayKeyIDLength]byte
	NowUnix        int64
	Compromised    bool
	ForceNoSigning bool
	Replacement    *CreateRelaySigningKeyParams
	Audit          AuditInput
}

// Validate checks atomic retire/replace inputs.
func (p RetireAndReplaceRelaySigningKeyParams) Validate() error {
	if p.KeyID == ([RelayKeyIDLength]byte{}) {
		return fmt.Errorf("%w: signing key_id is required", ErrInvalidInput)
	}
	if p.Compromised && p.ForceNoSigning {
		return fmt.Errorf("%w: force-no-signing cannot be combined with compromised", ErrInvalidInput)
	}
	if !p.Compromised && p.Replacement != nil {
		return fmt.Errorf("%w: replacement key is valid only for compromised retirement", ErrInvalidInput)
	}
	if p.Replacement != nil {
		if p.Replacement.KeyID == ([RelayKeyIDLength]byte{}) {
			return fmt.Errorf("%w: replacement signing key_id is required", ErrInvalidInput)
		}
		if p.Replacement.PublicKey == ([32]byte{}) {
			return fmt.Errorf("%w: replacement signing public_key is required", ErrInvalidInput)
		}
		if p.Replacement.KeyID == p.KeyID {
			return fmt.Errorf("%w: replacement key_id must differ from retired key_id", ErrInvalidInput)
		}
		if p.Replacement.CreatedAt != p.NowUnix || p.Replacement.ActivateAt != p.NowUnix {
			return fmt.Errorf("%w: replacement key must activate immediately", ErrInvalidInput)
		}
	}
	return p.Audit.Validate()
}

// RelaySigningKeyRetireResult holds the retired key and any immediate replacement
// created in the same transaction.
type RelaySigningKeyRetireResult struct {
	Retired     *RelaySigningKey
	Replacement *RelaySigningKey
}

// RevokeRelayTokensParams defines inputs for manual per-node relay token revocation (ADR-136, ADR-166).
// The node itself stays active, so a new token issued after NowUnix is permitted.
type RevokeRelayTokensParams struct {
	NodeID  ID
	NowUnix int64
	Audit   AuditInput
}

// Validate checks manual relay token revocation inputs.
func (p RevokeRelayTokensParams) Validate() error {
	if p.NodeID.IsZero() {
		return fmt.Errorf("%w: node_id is required", ErrInvalidInput)
	}
	if p.NowUnix < 0 || p.NowUnix > math.MaxInt64-RelayRevocationRetentionSeconds {
		return fmt.Errorf("%w: invalid relay revocation timestamp", ErrInvalidInput)
	}
	return p.Audit.Validate()
}

func validateRelayFields(name, hostname, tlsServerName string, tcpPort, udpRelayPort uint16, ipv4 *[4]byte, ipv6 *[16]byte, identityPubKey [32]byte) error {
	if err := ValidateRelayName(name); err != nil {
		return err
	}
	if err := ValidateRelayHost(hostname); err != nil {
		return fmt.Errorf("%w: invalid relay hostname", ErrInvalidInput)
	}
	if err := ValidateRelayHost(tlsServerName); err != nil {
		return fmt.Errorf("%w: invalid relay tls_server_name", ErrInvalidInput)
	}
	if tcpPort == 0 {
		return fmt.Errorf("%w: tcp_port must be in 1..65535", ErrInvalidInput)
	}
	// ADR-168: Phase 2 ships TCP/TLS only; UDP relay port is fixed to 0.
	if udpRelayPort != 0 {
		return fmt.Errorf("%w: udp_relay_port must be 0 in Phase 2", ErrInvalidInput)
	}
	if ipv4 != nil {
		addr := netip.AddrFrom4(*ipv4)
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("%w: invalid relay ipv4 address", ErrInvalidInput)
		}
	}
	if ipv6 != nil {
		addr := netip.AddrFrom16(*ipv6)
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() {
			return fmt.Errorf("%w: invalid relay ipv6 address", ErrInvalidInput)
		}
	}
	if identityPubKey == ([32]byte{}) {
		return fmt.Errorf("%w: relay identity_pubkey is required", ErrInvalidInput)
	}
	return nil
}

// ValidateRelayName enforces the same naming rules as network names (P2-04 section 13.7).
func ValidateRelayName(name string) error {
	if name == "" || len(name) > MaxRelayNameLen || name != strings.TrimSpace(name) {
		return fmt.Errorf("%w: invalid relay name", ErrInvalidInput)
	}
	if looksLikeUUID(name) {
		return fmt.Errorf("%w: relay name cannot use UUID format", ErrInvalidInput)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return fmt.Errorf("%w: invalid relay name", ErrInvalidInput)
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("%w: invalid relay name", ErrInvalidInput)
		}
	}
	return nil
}

// ValidateRelayHost accepts a canonical non-unspecified, non-multicast, non-4-in-6 IP literal
// or a DNS hostname without scheme, port, path, query, whitespace, or control characters.
func ValidateRelayHost(host string) error {
	if len(host) < 1 || len(host) > MaxRelayHostnameLen {
		return fmt.Errorf("%w: invalid host length", ErrInvalidInput)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.String() != host {
			return fmt.Errorf("%w: invalid IP literal", ErrInvalidInput)
		}
		return nil
	}
	if !isValidDNSName(host) {
		return fmt.Errorf("%w: invalid DNS hostname", ErrInvalidInput)
	}
	return nil
}

func isValidDNSName(s string) bool {
	if s == "" || len(s) > MaxRelayHostnameLen {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAlphaNum && c != '-' {
				return false
			}
		}
	}
	return true
}

func looksLikeUUID(s string) bool {
	if len(s) != CanonicalIDLength {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
