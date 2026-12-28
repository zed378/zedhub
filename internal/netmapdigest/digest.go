// Package netmapdigest implements ADR-088 canonical binary SHA-256 digests
// for NetmapSnapshot authorization consistency and NetmapEnvelope duplicate detection.
package netmapdigest

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	// AuthorizationDigestDomain is the exact ADR-088 domain prefix for AuthorizationDigest.
	AuthorizationDigestDomain = "zedhub.netmap.v1/authorization-digest/v1"
	// AuthorizationDigestDomainV2 binds a present policy, including deny-all (ADR-202).
	AuthorizationDigestDomainV2 = "zedhub.netmap.v1/authorization-digest/v2"
	// AuthorizationDigestDomainV3 adds subnet routes and their rules (ADR-214).
	AuthorizationDigestDomainV3 = "zedhub.netmap.v1/authorization-digest/v3"
	// AuthorizationDigestDomainV4 adds exit rules (ADR-216).
	AuthorizationDigestDomainV4 = "zedhub.netmap.v1/authorization-digest/v4"
	// EnvelopeDigestDomain is the exact ADR-088 domain prefix for EnvelopeDigest.
	EnvelopeDigestDomain = "zedhub.netmap.v1/envelope-digest/v1"
	// EnvelopeDigestDomainV2 is the P2-04 / ADR-167 domain prefix used when a RelayMap is present.
	EnvelopeDigestDomainV2 = "zedhub.netmap.v1/envelope-digest/v2"
	// EnvelopeDigestDomainV3 is the P2-02 / ADR-167 / ADR-174 domain prefix used
	// when any PeerView carries a disco_public_key.
	EnvelopeDigestDomainV3 = "zedhub.netmap.v1/envelope-digest/v3"
	// EnvelopeDigestDomainV4 is the ADR-180 domain prefix used when any PeerView
	// carries a home_relay_id or candidates (P2-03, P2-06).
	EnvelopeDigestDomainV4 = "zedhub.netmap.v1/envelope-digest/v4"
	// EnvelopeDigestDomainV5 binds a snapshot filter or a complete delta replacement (ADR-202).
	EnvelopeDigestDomainV5 = "zedhub.netmap.v1/envelope-digest/v5"
	// EnvelopeDigestDomainV6 binds names and the DNS configuration (ADR-209).
	EnvelopeDigestDomainV6 = "zedhub.netmap.v1/envelope-digest/v6"
	// EnvelopeDigestDomainV7 adds subnet routes and their rules (ADR-214).
	EnvelopeDigestDomainV7 = "zedhub.netmap.v1/envelope-digest/v7"
	// EnvelopeDigestDomainV8 adds exit rules (ADR-216).
	EnvelopeDigestDomainV8 = "zedhub.netmap.v1/envelope-digest/v8"
)

// Presence flags of the optional peer fields in the v4 encoding.
const (
	peerFlagDiscoKey   = 0x01
	peerFlagHomeRelay  = 0x02
	peerFlagCandidates = 0x04
)

var (
	// ErrInvalidInput indicates a nil or out-of-bounds netmap structure passed to digest encoding.
	ErrInvalidInput = errors.New("netmapdigest: invalid netmap structure")
)

func validateMinor(minor uint32) error {
	if minor < controlproto.MinSupportedProtocolMinor || minor > controlproto.MaxSupportedProtocolMinor {
		return fmt.Errorf("%w: %w", ErrInvalidInput, controlproto.ErrUnsupportedVersion)
	}
	return nil
}

// AuthorizationDigest computes the canonical ADR-088 SHA-256 digest of a
// materialized 1.0 NetmapSnapshot, covering identity, keys, addresses, grants,
// may_initiate_echo, and node-key expiry while excluding peer endpoints.
func AuthorizationDigest(snap *controlv1.NetmapSnapshot) ([32]byte, error) {
	return AuthorizationDigestForVersion(snap, controlproto.SupportedProtocolMinor)
}

// AuthorizationDigestForVersion excludes path information across versions (ADR-171).
// A present filter alone selects v2 (ADR-202).
func AuthorizationDigestForVersion(snap *controlv1.NetmapSnapshot, minor uint32) ([32]byte, error) {
	preimage, err := authorizationPreimageForVersion(snap, minor)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(preimage), nil
}

// EnvelopeDigest computes the canonical ADR-088 SHA-256 digest over all fields
// of a 1.0 NetmapEnvelope, including endpoints, lease metadata, and timestamps.
func EnvelopeDigest(env *controlv1.NetmapEnvelope) ([32]byte, error) {
	return EnvelopeDigestForVersion(env, controlproto.SupportedProtocolMinor)
}

// EnvelopeDigestForVersion selects the domain by fields present, preserving the
// previous encoding when a newer stream carries no new fields (ADR-167, ADR-202).
func EnvelopeDigestForVersion(env *controlv1.NetmapEnvelope, minor uint32) ([32]byte, error) {
	preimage, err := envelopePreimageForVersion(env, minor)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(preimage), nil
}

func authorizationPreimage(snap *controlv1.NetmapSnapshot) ([]byte, error) {
	return authorizationPreimageForVersion(snap, controlproto.SupportedProtocolMinor)
}

func authorizationPreimageForVersion(snap *controlv1.NetmapSnapshot, minor uint32) ([]byte, error) {
	if err := validateMinor(minor); err != nil {
		return nil, err
	}
	if snap == nil || snap.GetSelf() == nil {
		return nil, fmt.Errorf("%w: snapshot and self are required", ErrInvalidInput)
	}
	// Hard rule 16 / ADR-088: digests cannot silently omit unknown protobuf fields.
	if hasUnknownFields(snap.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown protobuf fields prohibited", ErrInvalidInput)
	}
	if snap.GetRelayMap() != nil && minor < 1 {
		return nil, fmt.Errorf("%w: relay_map prohibited on protocol 1.0", ErrInvalidInput)
	}
	if len(snap.GetPeers()) > controlproto.MaxPeersPerView {
		return nil, fmt.Errorf("%w: peer count exceeds %d", ErrInvalidInput, controlproto.MaxPeersPerView)
	}
	if len(snap.GetInboundGrants()) > controlproto.MaxInboundGrantsPerView {
		return nil, fmt.Errorf("%w: inbound grant count exceeds %d", ErrInvalidInput, controlproto.MaxInboundGrantsPerView)
	}

	if rm := snap.GetRelayMap(); rm != nil {
		if err := controlproto.ValidateRelayMap(rm); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
	}

	// Names give no access, so they are checked here but left out (ADR-209).
	if err := controlproto.ValidateDNSFields(snap.Self, snap.Peers, snap.DnsConfig, false, minor); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	if err := controlproto.ValidateRouteFields(snap.Peers, snap.PolicyFilter, true, minor); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	if err := controlproto.ValidateExitFields(snap.PolicyFilter, minor); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	domain := AuthorizationDigestDomain
	if f := snap.GetPolicyFilter(); f != nil {
		if minor < 2 || len(snap.InboundGrants) != 0 {
			return nil, fmt.Errorf("%w: unexpected policy filter", ErrInvalidInput)
		}
		ids := make(map[string]struct{}, len(snap.Peers))
		for _, p := range snap.Peers {
			ids[p.GetNodeId()] = struct{}{}
		}
		if err := controlproto.ValidatePolicyFilter(f, ids, snap.Self.NodeId); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		domain = AuthorizationDigestDomainV2
		switch {
		case controlproto.HasExits(f):
			domain = AuthorizationDigestDomainV4
		case controlproto.HasRoutes(snap.Peers, f):
			domain = AuthorizationDigestDomainV3
		}
	}
	out := make([]byte, 0, 512)
	out = append(out, domain...)

	var err error
	out, err = appendSelfNode(out, snap.GetSelf())
	if err != nil {
		return nil, err
	}
	sortedPeers, _, err := sortAndValidatePeers(snap.GetPeers(), minor)
	if err != nil {
		return nil, err
	}
	out, err = appendPeerFields(out, sortedPeers, false)
	if err != nil {
		return nil, err
	}
	out, err = appendSortedGrants(out, snap.GetInboundGrants())
	if err != nil {
		return nil, err
	}
	if snap.PolicyFilter != nil {
		if out, err = appendPolicyFilter(out, snap.PolicyFilter); err != nil {
			return nil, err
		}
	}
	return appendRoutesAndExits(out, domain, sortedPeers, snap.PolicyFilter)
}

func envelopePreimage(env *controlv1.NetmapEnvelope) ([]byte, error) {
	return envelopePreimageForVersion(env, controlproto.SupportedProtocolMinor)
}

func envelopePreimageForVersion(env *controlv1.NetmapEnvelope, minor uint32) ([]byte, error) {
	if err := validateMinor(minor); err != nil {
		return nil, err
	}
	if env == nil {
		return nil, fmt.Errorf("%w: nil netmap envelope", ErrInvalidInput)
	}
	// Hard rule 16 / ADR-088: digests cannot silently omit unknown protobuf fields.
	if hasUnknownFields(env.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown protobuf fields prohibited", ErrInvalidInput)
	}
	if err := controlproto.ValidateCanonicalUUID(env.GetNetworkId()); err != nil {
		return nil, fmt.Errorf("%w: invalid network_id", ErrInvalidInput)
	}
	if err := controlproto.ValidateCanonicalUUID(env.GetRecipientNodeId()); err != nil {
		return nil, fmt.Errorf("%w: invalid recipient_node_id", ErrInvalidInput)
	}

	var (
		payloadRM   *controlv1.RelayMap
		filter      *controlv1.PolicyFilter
		self        *controlv1.SelfNode
		dns         *controlv1.DnsConfig
		sortedPeers []*controlv1.PeerView
		used        byte
		err         error
	)
	switch p := env.GetPayload().(type) {
	case *controlv1.NetmapEnvelope_Snapshot:
		if p == nil || p.Snapshot == nil || p.Snapshot.GetSelf() == nil {
			return nil, fmt.Errorf("%w: nil snapshot or self", ErrInvalidInput)
		}
		if len(p.Snapshot.GetPeers()) > controlproto.MaxPeersPerView {
			return nil, fmt.Errorf("%w: peer count exceeds %d", ErrInvalidInput, controlproto.MaxPeersPerView)
		}
		if len(p.Snapshot.GetInboundGrants()) > controlproto.MaxInboundGrantsPerView {
			return nil, fmt.Errorf("%w: inbound grant count exceeds %d", ErrInvalidInput, controlproto.MaxInboundGrantsPerView)
		}
		payloadRM = p.Snapshot.GetRelayMap()
		filter = p.Snapshot.GetPolicyFilter()
		self, dns = p.Snapshot.GetSelf(), p.Snapshot.GetDnsConfig()
		sortedPeers, used, err = sortAndValidatePeers(p.Snapshot.GetPeers(), minor)
		if err != nil {
			return nil, err
		}
	case *controlv1.NetmapEnvelope_Delta:
		if p == nil || p.Delta == nil {
			return nil, fmt.Errorf("%w: nil delta", ErrInvalidInput)
		}
		if len(p.Delta.GetUpsertPeers()) > controlproto.MaxPeersPerView {
			return nil, fmt.Errorf("%w: upsert_peers count exceeds %d", ErrInvalidInput, controlproto.MaxPeersPerView)
		}
		if len(p.Delta.GetRemovePeerIds()) > controlproto.MaxPeersPerView {
			return nil, fmt.Errorf("%w: remove_peer_ids count exceeds %d", ErrInvalidInput, controlproto.MaxPeersPerView)
		}
		payloadRM = p.Delta.GetRelayMapUpdate()
		filter = p.Delta.GetPolicyFilterUpdate()
		self, dns = p.Delta.GetSelfUpdate(), p.Delta.GetDnsConfigUpdate()
		sortedPeers, used, err = sortAndValidatePeers(p.Delta.GetUpsertPeers(), minor)
		if err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: missing netmap payload", ErrInvalidInput)
	}
	if payloadRM != nil && minor < 1 {
		return nil, fmt.Errorf("%w: relay map prohibited on protocol 1.0", ErrInvalidInput)
	}
	if err := controlproto.ValidateDNSFields(self, sortedPeers, dns, env.GetDelta() != nil, minor); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	routed := controlproto.HasRoutes(sortedPeers, filter)
	if filter != nil || routed {
		if err := controlproto.ValidateNetmapEnvelopeForVersion(env, minor); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
	}
	domain := EnvelopeDigestDomain
	switch {
	case controlproto.HasExits(filter):
		domain = EnvelopeDigestDomainV8
	case routed:
		domain = EnvelopeDigestDomainV7
	case dns != nil || named(self, sortedPeers):
		domain = EnvelopeDigestDomainV6
	case filter != nil:
		domain = EnvelopeDigestDomainV5
	case used&(peerFlagHomeRelay|peerFlagCandidates) != 0:
		domain = EnvelopeDigestDomainV4
	case used != 0:
		domain = EnvelopeDigestDomainV3
	case payloadRM != nil:
		domain = EnvelopeDigestDomainV2
	}

	out := make([]byte, 0, 512)
	out = append(out, domain...)
	out = binary.BigEndian.AppendUint32(out, env.GetProtocolMajor())
	out = binary.BigEndian.AppendUint32(out, env.GetProtocolMinor())
	out, err = appendStr(out, env.GetNetworkId())
	if err != nil {
		return nil, err
	}
	out, err = appendStr(out, env.GetRecipientNodeId())
	if err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint64(out, env.GetHistoryEpoch())
	out = binary.BigEndian.AppendUint64(out, env.GetSeq())
	out = binary.BigEndian.AppendUint64(out, env.GetBaseSeq())
	out = binary.BigEndian.AppendUint64(out, env.GetPolicyRevision())
	out = binary.BigEndian.AppendUint64(out, uint64(env.GetGeneratedUnixNs()))   // #nosec G115 -- ADR-088 encodes signed times as two's complement
	out = binary.BigEndian.AppendUint64(out, uint64(env.GetLeaseIssuedUnixS()))  // #nosec G115 -- ADR-088 encodes signed times as two's complement
	out = binary.BigEndian.AppendUint64(out, uint64(env.GetLeaseExpiresUnixS())) // #nosec G115 -- ADR-088 encodes signed times as two's complement

	switch p := env.GetPayload().(type) {
	case *controlv1.NetmapEnvelope_Snapshot:
		out = append(out, 1)
		out, err = appendSelfNode(out, p.Snapshot.GetSelf())
		if err != nil {
			return nil, err
		}
		out, err = appendPeerFields(out, sortedPeers, true)
		if err != nil {
			return nil, err
		}
		out, err = appendSortedGrants(out, p.Snapshot.GetInboundGrants())
		if err != nil {
			return nil, err
		}
	case *controlv1.NetmapEnvelope_Delta:
		out = append(out, 2)
		if su := p.Delta.GetSelfUpdate(); su != nil {
			out = append(out, 1)
			out, err = appendSelfNode(out, su)
			if err != nil {
				return nil, err
			}
		} else {
			out = append(out, 0)
		}
		out, err = appendPeerFields(out, sortedPeers, true)
		if err != nil {
			return nil, err
		}
		for _, rid := range p.Delta.GetRemovePeerIds() {
			if err := controlproto.ValidateCanonicalUUID(rid); err != nil {
				return nil, fmt.Errorf("%w: invalid remove_peer_id", ErrInvalidInput)
			}
		}
		out, err = appendSortedStrings(out, p.Delta.GetRemovePeerIds())
		if err != nil {
			return nil, err
		}
		if fu := p.Delta.GetFilterUpdate(); fu != nil {
			if len(fu.GetGrants()) > controlproto.MaxInboundGrantsPerView {
				return nil, fmt.Errorf("%w: filter_update grant count exceeds %d", ErrInvalidInput, controlproto.MaxInboundGrantsPerView)
			}
			out = append(out, 1, boolByte(fu.GetReplaceAll()))
			out, err = appendSortedGrants(out, fu.GetGrants())
			if err != nil {
				return nil, err
			}
		} else {
			out = append(out, 0)
		}
	default:
		return nil, fmt.Errorf("%w: missing netmap payload", ErrInvalidInput)
	}
	out, err = appendExtensions(out, domain, sortedPeers, payloadRM)
	if err != nil {
		return nil, err
	}
	withDNS := domain == EnvelopeDigestDomainV6 || domain == EnvelopeDigestDomainV7 || domain == EnvelopeDigestDomainV8
	if withDNS {
		out = append(out, boolByte(filter != nil))
	}
	if filter != nil {
		if out, err = appendPolicyFilter(out, filter); err != nil {
			return nil, err
		}
	}
	if withDNS {
		if out, err = appendDNS(out, self, sortedPeers, dns); err != nil {
			return nil, err
		}
	}
	return appendRoutesAndExits(out, domain, sortedPeers, filter)
}

// appendRoutesAndExits writes the parts that the domain promises. A domain with
// exits always holds the route part too, so that the two cannot be confused.
func appendRoutesAndExits(dst []byte, domain string, sorted []*controlv1.PeerView, f *controlv1.PolicyFilter) ([]byte, error) {
	exits := domain == AuthorizationDigestDomainV4 || domain == EnvelopeDigestDomainV8
	if !exits && domain != AuthorizationDigestDomainV3 && domain != EnvelopeDigestDomainV7 {
		return dst, nil
	}
	dst, err := appendRoutes(dst, sorted, f)
	if err != nil || !exits {
		return dst, err
	}
	return appendRules(dst, f.GetInboundExitRules(), f.GetOutboundExitRules())
}

// appendRoutes writes one list for each peer, also an empty one, so that a route
// cannot move to another peer.
func appendRoutes(dst []byte, sorted []*controlv1.PeerView, f *controlv1.PolicyFilter) ([]byte, error) {
	var err error
	for _, p := range sorted {
		if dst, err = appendList(dst, p.GetRoutes()); err != nil {
			return nil, err
		}
	}
	for _, rules := range [][]*controlv1.RouteRule{f.GetInboundRouteRules(), f.GetOutboundRouteRules()} {
		if dst, err = appendCount(dst, len(rules)); err != nil {
			return nil, err
		}
		for _, rule := range rules {
			if dst, err = appendStr(dst, rule.PeerNodeId); err != nil {
				return nil, err
			}
			if dst, err = appendStr(dst, rule.DestinationPrefix); err != nil {
				return nil, err
			}
			dst = binary.BigEndian.AppendUint32(dst, uint32(rule.Protocol)) // #nosec G115 -- ValidateRouteFields accepts 1..3
			if dst, err = appendPorts(dst, rule.DestinationPorts); err != nil {
				return nil, err
			}
		}
	}
	return dst, nil
}

func appendPorts(dst []byte, ports []*controlv1.PortRange) ([]byte, error) {
	dst, err := appendCount(dst, len(ports))
	if err != nil {
		return nil, err
	}
	for _, port := range ports {
		dst = binary.BigEndian.AppendUint32(dst, port.FromPort)
		dst = binary.BigEndian.AppendUint32(dst, port.ToPort)
	}
	return dst, nil
}

func named(self *controlv1.SelfNode, peers []*controlv1.PeerView) bool {
	return self.GetNodeName() != "" || slices.ContainsFunc(peers, func(p *controlv1.PeerView) bool { return p.GetNodeName() != "" })
}

// appendDNS writes one name for the node and for each peer, also an empty one, so
// that a name cannot move to another node. The order of servers has a meaning.
func appendDNS(dst []byte, self *controlv1.SelfNode, sorted []*controlv1.PeerView, dns *controlv1.DnsConfig) ([]byte, error) {
	texts := []string{self.GetNodeName()}
	for _, p := range sorted {
		texts = append(texts, p.GetNodeName())
	}
	var err error
	for _, s := range texts {
		if dst, err = appendStr(dst, s); err != nil {
			return nil, err
		}
	}
	dst = append(dst, boolByte(dns != nil))
	if dns == nil {
		return dst, nil
	}
	if dst, err = appendStr(dst, dns.GetBaseDomain()); err != nil {
		return nil, err
	}
	if dst, err = appendStr(dst, dns.GetNetworkName()); err != nil {
		return nil, err
	}
	if dst, err = appendList(dst, dns.GetOverlayPrefixes()); err != nil {
		return nil, err
	}
	if dst, err = appendCount(dst, len(dns.GetSplitRoutes())); err != nil {
		return nil, err
	}
	for _, r := range dns.GetSplitRoutes() {
		if dst, err = appendStr(dst, r.GetDomain()); err != nil {
			return nil, err
		}
		if dst, err = appendList(dst, r.GetServers()); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

// appendList keeps the order of items.
func appendList(dst []byte, items []string) ([]byte, error) {
	dst, err := appendCount(dst, len(items))
	for i := 0; err == nil && i < len(items); i++ {
		dst, err = appendStr(dst, items[i])
	}
	return dst, err
}

// appendExtensions appends the Phase 2 fields in the layout of domain.
func appendExtensions(dst []byte, domain string, sorted []*controlv1.PeerView, rm *controlv1.RelayMap) ([]byte, error) {
	var err error
	switch domain {
	case EnvelopeDigestDomainV4, EnvelopeDigestDomainV5, EnvelopeDigestDomainV6, EnvelopeDigestDomainV7, EnvelopeDigestDomainV8:
		dst, err = appendPeerOptionalFields(dst, sorted)
	case EnvelopeDigestDomainV3:
		dst, err = appendPeerDiscoKeys(dst, sorted)
	default:
		if rm == nil {
			return dst, nil
		}
		return appendRelayMap(dst, rm)
	}
	if err != nil {
		return nil, err
	}
	if rm == nil {
		return append(dst, 0), nil
	}
	return appendRelayMap(append(dst, 1), rm)
}

// ADR-202: validation fixes tuple order. Separate counts bind each rule to its direction.
func appendPolicyFilter(dst []byte, filter *controlv1.PolicyFilter) ([]byte, error) {
	return appendRules(dst, filter.InboundRules, filter.OutboundRules)
}

func appendRules(dst []byte, lists ...[]*controlv1.PolicyRule) ([]byte, error) {
	var err error
	for _, rules := range lists {
		dst, err = appendCount(dst, len(rules))
		if err != nil {
			return nil, err
		}
		for _, rule := range rules {
			dst, err = appendStr(dst, rule.PeerNodeId)
			if err != nil {
				return nil, err
			}
			dst = binary.BigEndian.AppendUint32(dst, uint32(rule.Family))   // #nosec G115 -- ValidatePolicyFilter accepts 1..2
			dst = binary.BigEndian.AppendUint32(dst, uint32(rule.Protocol)) // #nosec G115 -- ValidatePolicyFilter accepts 1..3
			if dst, err = appendPorts(dst, rule.DestinationPorts); err != nil {
				return nil, err
			}
		}
	}
	return dst, nil
}

func appendRelayMap(dst []byte, rm *controlv1.RelayMap) ([]byte, error) {
	if err := controlproto.ValidateRelayMap(rm); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	var err error
	dst = binary.BigEndian.AppendUint64(dst, rm.GetRevision())
	dst, err = appendCount(dst, len(rm.GetRelays()))
	if err != nil {
		return nil, err
	}
	for _, r := range rm.GetRelays() {
		dst, err = appendStr(dst, r.GetRelayId())
		if err != nil {
			return nil, err
		}
		dst, err = appendStr(dst, r.GetHostname())
		if err != nil {
			return nil, err
		}
		dst, err = appendStr(dst, r.GetTlsServerName())
		if err != nil {
			return nil, err
		}
		dst = binary.BigEndian.AppendUint32(dst, r.GetTcpPort())
		dst = binary.BigEndian.AppendUint32(dst, r.GetUdpRelayPort())
		dst = binary.BigEndian.AppendUint32(dst, r.GetUdpStunPort())
		dst, err = appendSortedStrings(dst, r.GetAddresses())
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func appendSelfNode(dst []byte, s *controlv1.SelfNode) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil self node", ErrInvalidInput)
	}
	if err := controlproto.ValidateSelfNode(s); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	var err error
	dst, err = appendStr(dst, s.GetNodeId())
	if err != nil {
		return nil, err
	}
	dst, err = appendStr(dst, s.GetNetworkId())
	if err != nil {
		return nil, err
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(s.GetLifecycleState())) // #nosec G115 -- ValidateSelfNode checks range 1..5
	dst, err = appendBytes(dst, s.GetNodePublicKey())
	if err != nil {
		return nil, err
	}
	dst, err = appendSortedStrings(dst, s.GetAddresses())
	if err != nil {
		return nil, err
	}
	dst = binary.BigEndian.AppendUint64(dst, uint64(s.GetNodeKeyExpiresUnixS())) // #nosec G115 -- ADR-088 encodes signed times as two's complement
	return dst, nil
}

// peerFlags names the optional fields that p carries.
func peerFlags(p *controlv1.PeerView) byte {
	var flags byte
	if len(p.GetDiscoPublicKey()) != 0 {
		flags |= peerFlagDiscoKey
	}
	if p.GetHomeRelayId() != "" {
		flags |= peerFlagHomeRelay
	}
	if len(p.GetCandidates()) != 0 {
		flags |= peerFlagCandidates
	}
	return flags
}

// sortAndValidatePeers also returns the union of the peerFlags of all peers.
func sortAndValidatePeers(peers []*controlv1.PeerView, minor uint32) ([]*controlv1.PeerView, byte, error) {
	sorted := make([]*controlv1.PeerView, len(peers))
	copy(sorted, peers)
	var seenDiscoKeys map[[controlproto.DiscoPublicKeySize]byte]struct{}
	var used byte
	for _, p := range sorted {
		if p == nil {
			return nil, 0, fmt.Errorf("%w: nil peer view", ErrInvalidInput)
		}
		if err := controlproto.ValidateCanonicalUUID(p.GetNodeId()); err != nil {
			return nil, 0, fmt.Errorf("%w: invalid peer node_id", ErrInvalidInput)
		}
		if len(p.GetNodePublicKey()) != controlproto.WireGuardPublicKeySize {
			return nil, 0, fmt.Errorf("%w: invalid peer node_public_key", ErrInvalidInput)
		}
		if p.GetLifecycleState() < controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_PENDING ||
			p.GetLifecycleState() > controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_REMOVED {
			return nil, 0, fmt.Errorf("%w: invalid peer lifecycle_state", ErrInvalidInput)
		}
		if len(p.GetAllowedIps()) > controlproto.MaxAddressesPerNode {
			return nil, 0, fmt.Errorf("%w: peer allowed_ips exceed bound", ErrInvalidInput)
		}
		if len(p.GetEndpoints()) > controlproto.MaxEndpointsPerPeer {
			return nil, 0, fmt.Errorf("%w: peer endpoints exceed bound", ErrInvalidInput)
		}
		// ADR-090 / AB-04: bound field bytes before sorting or encoding them.
		for _, cidr := range p.GetAllowedIps() {
			if len(cidr) > controlproto.MaxCIDRStringBytes {
				return nil, 0, fmt.Errorf("%w: peer allowed_ip exceeds bound", ErrInvalidInput)
			}
		}
		for _, endpoint := range p.GetEndpoints() {
			if len(endpoint) > controlproto.MaxEndpointStringBytes {
				return nil, 0, fmt.Errorf("%w: peer endpoint exceeds bound", ErrInvalidInput)
			}
		}
		if dk := p.GetDiscoPublicKey(); len(dk) != 0 {
			if minor < 1 {
				return nil, 0, fmt.Errorf("%w: disco_public_key prohibited on protocol 1.0", ErrInvalidInput)
			}
			if err := controlproto.ValidateDiscoPublicKey(dk); err != nil {
				return nil, 0, fmt.Errorf("%w: %w", ErrInvalidInput, err)
			}
			var k [controlproto.DiscoPublicKeySize]byte
			copy(k[:], dk)
			if seenDiscoKeys == nil {
				seenDiscoKeys = make(map[[controlproto.DiscoPublicKeySize]byte]struct{}, len(sorted))
			}
			if _, dup := seenDiscoKeys[k]; dup {
				return nil, 0, fmt.Errorf("%w: duplicate peer disco_public_key", ErrInvalidInput)
			}
			seenDiscoKeys[k] = struct{}{}
		}
		if err := controlproto.ValidatePeerPathFields(p, minor); err != nil {
			return nil, 0, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		used |= peerFlags(p)
	}
	slices.SortFunc(sorted, func(a, b *controlv1.PeerView) int {
		return strings.Compare(a.GetNodeId(), b.GetNodeId())
	})
	return sorted, used, nil
}

func appendPeerFields(dst []byte, sorted []*controlv1.PeerView, includeEndpoints bool) ([]byte, error) {
	var err error
	dst, err = appendCount(dst, len(sorted))
	if err != nil {
		return nil, err
	}
	for _, p := range sorted {
		dst, err = appendStr(dst, p.GetNodeId())
		if err != nil {
			return nil, err
		}
		dst, err = appendBytes(dst, p.GetNodePublicKey())
		if err != nil {
			return nil, err
		}
		dst, err = appendSortedStrings(dst, p.GetAllowedIps())
		if err != nil {
			return nil, err
		}
		if includeEndpoints {
			dst, err = appendSortedStrings(dst, p.GetEndpoints())
			if err != nil {
				return nil, err
			}
		}
		dst = binary.BigEndian.AppendUint32(dst, uint32(p.GetLifecycleState()))      // #nosec G115 -- validated 1..5 above
		dst = binary.BigEndian.AppendUint64(dst, uint64(p.GetNodeKeyExpiresUnixS())) // #nosec G115 -- ADR-088 encodes signed times as two's complement
		dst = append(dst, boolByte(p.GetMayInitiateEcho()))
	}
	return dst, nil
}

func appendPeerDiscoKeys(dst []byte, sorted []*controlv1.PeerView) ([]byte, error) {
	var err error
	for _, p := range sorted {
		dst, err = appendBytes(dst, p.GetDiscoPublicKey())
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func appendPeerOptionalFields(dst []byte, sorted []*controlv1.PeerView) ([]byte, error) {
	var err error
	for _, p := range sorted {
		flags := peerFlags(p)
		dst = append(dst, flags)
		if flags&peerFlagDiscoKey != 0 {
			if dst, err = appendBytes(dst, p.GetDiscoPublicKey()); err != nil {
				return nil, err
			}
		}
		if flags&peerFlagHomeRelay != 0 {
			if dst, err = appendStr(dst, p.GetHomeRelayId()); err != nil {
				return nil, err
			}
		}
		if flags&peerFlagCandidates != 0 {
			if dst, err = appendSortedStrings(dst, p.GetCandidates()); err != nil {
				return nil, err
			}
		}
	}
	return dst, nil
}

func appendSortedGrants(dst []byte, grants []*controlv1.InboundEchoGrant) ([]byte, error) {
	sorted := make([]*controlv1.InboundEchoGrant, len(grants))
	copy(sorted, grants)
	for _, g := range sorted {
		if g == nil {
			return nil, fmt.Errorf("%w: nil inbound grant", ErrInvalidInput)
		}
		if err := controlproto.ValidateOpaqueID(g.GetGrantId(), 1, controlproto.MaxGrantIDBytes); err != nil {
			return nil, fmt.Errorf("%w: invalid grant_id", ErrInvalidInput)
		}
		if err := controlproto.ValidateCanonicalUUID(g.GetSourceNodeId()); err != nil {
			return nil, fmt.Errorf("%w: invalid grant source_node_id", ErrInvalidInput)
		}
		if len(g.GetSourceIps()) > controlproto.MaxSourceIPsPerGrant {
			return nil, fmt.Errorf("%w: grant source_ips exceed bound", ErrInvalidInput)
		}
		// ADR-090 / AB-04: grant strings have the same bounded CIDR encoding.
		for _, cidr := range g.GetSourceIps() {
			if len(cidr) > controlproto.MaxCIDRStringBytes {
				return nil, fmt.Errorf("%w: grant source_ip exceeds bound", ErrInvalidInput)
			}
		}
	}
	slices.SortFunc(sorted, func(a, b *controlv1.InboundEchoGrant) int {
		if c := strings.Compare(a.GetSourceNodeId(), b.GetSourceNodeId()); c != 0 {
			return c
		}
		return strings.Compare(a.GetGrantId(), b.GetGrantId())
	})

	var err error
	dst, err = appendCount(dst, len(sorted))
	if err != nil {
		return nil, err
	}
	for _, g := range sorted {
		dst, err = appendStr(dst, g.GetGrantId())
		if err != nil {
			return nil, err
		}
		dst, err = appendStr(dst, g.GetSourceNodeId())
		if err != nil {
			return nil, err
		}
		dst, err = appendSortedStrings(dst, g.GetSourceIps())
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func appendSortedStrings(dst []byte, items []string) ([]byte, error) {
	sorted := make([]string, len(items))
	copy(sorted, items)
	slices.Sort(sorted)

	var err error
	dst, err = appendCount(dst, len(sorted))
	if err != nil {
		return nil, err
	}
	for _, s := range sorted {
		dst, err = appendStr(dst, s)
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func appendStr(dst []byte, s string) ([]byte, error) {
	var err error
	dst, err = appendCount(dst, len(s))
	if err != nil {
		return nil, err
	}
	return append(dst, s...), nil
}

func appendBytes(dst []byte, b []byte) ([]byte, error) {
	var err error
	dst, err = appendCount(dst, len(b))
	if err != nil {
		return nil, err
	}
	return append(dst, b...), nil
}

func appendCount(dst []byte, n int) ([]byte, error) {
	if n < 0 || n > controlproto.MaxControlMessageBytes {
		return nil, fmt.Errorf("%w: length out of bounds", ErrInvalidInput)
	}
	return binary.BigEndian.AppendUint32(dst, uint32(n)), nil // #nosec G115 -- bounded [0, MaxControlMessageBytes]
}

func boolByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

func hasUnknownFields(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	unknown := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind {
			return true
		}
		if fd.IsList() {
			list := v.List()
			for i := 0; i < list.Len(); i++ {
				if hasUnknownFields(list.Get(i).Message()) {
					unknown = true
					return false
				}
			}
			return true
		}
		if fd.IsMap() {
			if fd.MapValue().Kind() == protoreflect.MessageKind {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					if hasUnknownFields(mv.Message()) {
						unknown = true
						return false
					}
					return true
				})
			}
			return !unknown
		}
		if hasUnknownFields(v.Message()) {
			unknown = true
			return false
		}
		return true
	})
	return unknown
}
