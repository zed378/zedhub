package controlproto

import (
	"fmt"
	"net/netip"
	"strings"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

// ValidateRelayMap validates a protocol 1.1 RelayMap (P2-04 sections 9.3, 13.7,
// ADR-167, ADR-168): non-zero revision, 0..16 entries, strictly ascending
// canonical relay_id values, valid entries, and no unknown fields.
func ValidateRelayMap(m *controlv1.RelayMap) error {
	if m == nil {
		return fmt.Errorf("%w: nil relay map", ErrInvalidField)
	}
	if hasUnknownFields(m.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if m.Revision == 0 {
		return fmt.Errorf("%w: relay_map revision must be non-zero", ErrInvalidField)
	}
	if len(m.Relays) > MaxEnabledRelays {
		return fmt.Errorf("%w: relay_map relays exceed %d", ErrCollectionLimit, MaxEnabledRelays)
	}
	var prevID string
	for i, entry := range m.Relays {
		if err := ValidateRelayEntry(entry); err != nil {
			return err
		}
		if i > 0 && entry.RelayId <= prevID {
			return fmt.Errorf("%w: relay_map entries must be strictly ascending by relay_id", ErrInvalidField)
		}
		prevID = entry.RelayId
	}
	return nil
}

// ValidateRelayEntry validates one RelayEntry (P2-04 sections 9.3, 13.7, ADR-168).
func ValidateRelayEntry(e *controlv1.RelayEntry) error {
	if e == nil {
		return fmt.Errorf("%w: nil relay entry", ErrInvalidField)
	}
	if hasUnknownFields(e.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if err := ValidateCanonicalUUID(e.RelayId); err != nil {
		return err
	}
	if err := validateRelayHost(e.Hostname); err != nil {
		return fmt.Errorf("%w: invalid relay hostname", ErrInvalidField)
	}
	if err := validateRelayHost(e.TlsServerName); err != nil {
		return fmt.Errorf("%w: invalid relay tls_server_name", ErrInvalidField)
	}
	if e.TcpPort == 0 || e.TcpPort > 65535 {
		return fmt.Errorf("%w: relay tcp_port must be in 1..65535", ErrInvalidField)
	}
	// ADR-168: Phase 2 ships TCP/TLS only; UDP relay port is fixed to 0.
	if e.UdpRelayPort != 0 {
		return fmt.Errorf("%w: relay udp_relay_port must be 0 in Phase 2", ErrInvalidField)
	}
	if e.UdpStunPort > 65535 {
		return fmt.Errorf("%w: relay udp_stun_port must be in 0..65535", ErrInvalidField)
	}
	return validateRelayAddresses(e.Addresses)
}

// validateRelayHost mirrors store.ValidateRelayHost semantics without importing
// internal/controller/store (P2-04 section 13.7).
func validateRelayHost(host string) error {
	if len(host) < 1 || len(host) > MaxRelayHostnameBytes {
		return fmt.Errorf("%w: invalid host length", ErrInvalidField)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.String() != host {
			return fmt.Errorf("%w: invalid IP literal", ErrInvalidField)
		}
		return nil
	}
	if !isValidDNSName(host) {
		return fmt.Errorf("%w: invalid DNS hostname", ErrInvalidField)
	}
	return nil
}

func isValidDNSName(s string) bool {
	if s == "" || len(s) > MaxRelayHostnameBytes {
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

func validateRelayAddresses(addrs []string) error {
	if len(addrs) > MaxRelayAddresses {
		return fmt.Errorf("%w: relay addresses exceed %d", ErrCollectionLimit, MaxRelayAddresses)
	}
	var seenV4, seenV6 bool
	for _, a := range addrs {
		if len(a) == 0 || len(a) > MaxRelayAddressStringBytes {
			return fmt.Errorf("%w: invalid relay address length", ErrInvalidField)
		}
		addr, err := netip.ParseAddr(a)
		if err != nil || !addr.IsValid() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.String() != a {
			return fmt.Errorf("%w: invalid relay address literal", ErrInvalidField)
		}
		if addr.Is4() {
			if seenV4 {
				return fmt.Errorf("%w: duplicate relay IPv4 address", ErrInvalidField)
			}
			seenV4 = true
		} else {
			if seenV6 {
				return fmt.Errorf("%w: duplicate relay IPv6 address", ErrInvalidField)
			}
			seenV6 = true
		}
	}
	return nil
}

// ValidateRelayTokenRequest validates a protocol 1.1 RelayTokenRequest
// (P2-04 section 9.4, ADR-164, ADR-167).
func ValidateRelayTokenRequest(req *controlv1.RelayTokenRequest) error {
	if req == nil {
		return fmt.Errorf("%w: nil relay token request", ErrMalformedMessage)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if req.RequestId == 0 {
		return fmt.Errorf("%w: relay token request_id must be non-zero", ErrInvalidField)
	}
	if err := ValidateCanonicalUUID(req.RelayId); err != nil {
		return err
	}
	if len(req.DestNodeIds) == 0 {
		return fmt.Errorf("%w: relay token request requires at least 1 peer", ErrInvalidField)
	}
	if len(req.DestNodeIds) > MaxRelayTokenPeers {
		return fmt.Errorf("%w: relay token request peers exceed %d", ErrCollectionLimit, MaxRelayTokenPeers)
	}
	seen := make(map[string]struct{}, len(req.DestNodeIds))
	for _, id := range req.DestNodeIds {
		if err := ValidateCanonicalUUID(id); err != nil {
			return err
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("%w: duplicate dest_node_id in relay token request", ErrInvalidField)
		}
		seen[id] = struct{}{}
	}
	return nil
}

// ValidateRelayTokenResponse validates a protocol 1.1 RelayTokenResponse
// (P2-04 sections 9.4, 13.1, ADR-164, ADR-167).
func ValidateRelayTokenResponse(resp *controlv1.RelayTokenResponse) error {
	if resp == nil {
		return fmt.Errorf("%w: nil relay token response", ErrMalformedMessage)
	}
	if hasUnknownFields(resp.ProtoReflect()) {
		return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	if resp.RequestId == 0 {
		return fmt.Errorf("%w: relay token response request_id must be non-zero", ErrInvalidField)
	}
	if err := ValidateCanonicalUUID(resp.RelayId); err != nil {
		return err
	}
	if len(resp.Results) == 0 {
		return fmt.Errorf("%w: relay token response requires at least 1 result", ErrInvalidField)
	}
	if len(resp.Results) > MaxRelayTokenPeers {
		return fmt.Errorf("%w: relay token response results exceed %d", ErrCollectionLimit, MaxRelayTokenPeers)
	}
	seen := make(map[string]struct{}, len(resp.Results))
	for _, res := range resp.Results {
		if res == nil {
			return fmt.Errorf("%w: nil relay token result", ErrInvalidField)
		}
		if hasUnknownFields(res.ProtoReflect()) {
			return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
		}
		if err := ValidateCanonicalUUID(res.DestNodeId); err != nil {
			return err
		}
		if _, dup := seen[res.DestNodeId]; dup {
			return fmt.Errorf("%w: duplicate dest_node_id in relay token response", ErrInvalidField)
		}
		if len(res.Token) > MaxRelayTokenBytes {
			return fmt.Errorf("%w: relay token exceeds %d bytes", ErrMessageTooLarge, MaxRelayTokenBytes)
		}
		seen[res.DestNodeId] = struct{}{}
	}
	return nil
}

// ValidateRelayTokenResponseMatchesRequest verifies that resp is a valid answer
// to req: identical request_id, relay_id, and peer IDs in the exact same order
// (P2-04 section 9.4, ADR-164).
func ValidateRelayTokenResponseMatchesRequest(req *controlv1.RelayTokenRequest, resp *controlv1.RelayTokenResponse) error {
	if err := ValidateRelayTokenRequest(req); err != nil {
		return err
	}
	if err := ValidateRelayTokenResponse(resp); err != nil {
		return err
	}
	if resp.RequestId != req.RequestId {
		return fmt.Errorf("%w: relay token response request_id mismatch", ErrInvalidField)
	}
	if resp.RelayId != req.RelayId {
		return fmt.Errorf("%w: relay token response relay_id mismatch", ErrInvalidField)
	}
	if len(resp.Results) != len(req.DestNodeIds) {
		return fmt.Errorf("%w: relay token response peer count mismatch", ErrInvalidField)
	}
	for i, wantID := range req.DestNodeIds {
		if resp.Results[i].DestNodeId != wantID {
			return fmt.Errorf("%w: relay token response peer mismatch at index %d", ErrInvalidField, i)
		}
	}
	return nil
}
