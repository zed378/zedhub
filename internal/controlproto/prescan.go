package controlproto

import (
	"fmt"
	"math"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/zed378/zedhub/internal/dnsconf"
	"github.com/zed378/zedhub/internal/joincode"
	"github.com/zed378/zedhub/internal/subnet"
)

type wireKind uint8

const (
	kindAgentMessage wireKind = iota + 1
	kindControllerMessage
	kindVersionHelloRequest
	kindVersionHelloResponse
	kindIssueChallengeRequest
	kindMachineChallenge
	kindProveChallengeRequest
	kindProofResponse
	kindSubscribeNetmapRequest
	kindNetmapEnvelope
	kindNetmapSnapshot
	kindNetmapDelta
	kindSelfNode
	kindPeerView
	kindInboundEchoGrant
	kindInboundFilterUpdate
	kindEnrollRequest
	kindEnrollResponse
	kindControlEnvelope
	kindKeepalive
	kindRelayMap
	kindRelayEntry
	kindRelayTokenRequest
	kindRelayTokenResponse
	kindRelayTokenResult
	kindSetDiscoKeyRequest
	kindSetDiscoKeyResponse
	kindCallMeMaybeRequest
	kindCallMeMaybeResponse
	kindCallMeMaybeHint
	kindSetHomeRelayRequest
	kindSetHomeRelayResponse
	kindPublishCandidatesRequest
	kindPublishedCandidate
	kindPublishCandidatesResponse
	kindPolicyFilter
	kindPolicyRule
	kindPortRange
	kindEnrollPending
	kindRotateNodeKeyRequest
	kindRotateNodeKeyResponse
	kindDnsConfig
	kindSplitDnsRoute
	kindRouteRule
	kindSetAdvertisedRoutesRequest
	kindSetAdvertisedRoutesResponse
	kindSetExitOfferRequest
	kindSetExitOfferResponse
)

type fieldRule struct {
	wireType  protowire.Type
	maxBytes  int
	maxCount  int
	nested    wireKind
	minMinor  uint32
	maxVarint uint64
}

var messageRules = map[wireKind]map[protowire.Number]fieldRule{
	kindControlEnvelope: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindAgentMessage: {
		1: {wireType: protowire.BytesType, maxBytes: 512, maxCount: 1, nested: kindVersionHelloRequest},
		2: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindIssueChallengeRequest},
		3: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindProveChallengeRequest},
		4: {wireType: protowire.BytesType, maxBytes: 2048, maxCount: 1, nested: kindEnrollRequest},
		5: {wireType: protowire.BytesType, maxBytes: 512, maxCount: 1, nested: kindSubscribeNetmapRequest},
		// ADR-167: Phase 2 messages require at least protocol 1.1.
		6:  {wireType: protowire.BytesType, maxBytes: 4096, maxCount: 1, nested: kindRelayTokenRequest, minMinor: 1},
		7:  {wireType: protowire.BytesType, maxBytes: 64, maxCount: 1, nested: kindSetDiscoKeyRequest, minMinor: 1},
		8:  {wireType: protowire.BytesType, maxBytes: 64, maxCount: 1, nested: kindCallMeMaybeRequest, minMinor: 1},
		9:  {wireType: protowire.BytesType, maxBytes: 64, maxCount: 1, nested: kindSetHomeRelayRequest, minMinor: 1},
		10: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindPublishCandidatesRequest, minMinor: 1},
		11: {wireType: protowire.BytesType, maxBytes: 128, maxCount: 1, nested: kindRotateNodeKeyRequest, minMinor: 3},
		12: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindSetAdvertisedRoutesRequest, minMinor: SubnetRoutesMinor},
		13: {wireType: protowire.BytesType, maxBytes: 8, maxCount: 1, nested: kindSetExitOfferRequest, minMinor: ExitNodesMinor},
	},
	kindControllerMessage: {
		1:  {wireType: protowire.BytesType, maxBytes: 256, maxCount: 1, nested: kindVersionHelloResponse},
		2:  {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindMachineChallenge},
		3:  {wireType: protowire.BytesType, maxBytes: 64, maxCount: 1, nested: kindProofResponse},
		4:  {wireType: protowire.BytesType, maxBytes: 2048, maxCount: 1, nested: kindEnrollResponse},
		5:  {wireType: protowire.BytesType, maxBytes: MaxControlMessageBytes, maxCount: 1, nested: kindNetmapEnvelope},
		6:  {wireType: protowire.BytesType, maxBytes: 0, maxCount: 1, nested: kindKeepalive},
		7:  {wireType: protowire.BytesType, maxBytes: 65536, maxCount: 1, nested: kindRelayTokenResponse, minMinor: 1},
		8:  {wireType: protowire.BytesType, maxBytes: 2, maxCount: 1, nested: kindSetDiscoKeyResponse, minMinor: 1},
		9:  {wireType: protowire.BytesType, maxBytes: 0, maxCount: 1, nested: kindCallMeMaybeResponse, minMinor: 1},
		10: {wireType: protowire.BytesType, maxBytes: 64, maxCount: 1, nested: kindCallMeMaybeHint, minMinor: 1},
		11: {wireType: protowire.BytesType, maxBytes: 16, maxCount: 1, nested: kindSetHomeRelayResponse, minMinor: 1},
		12: {wireType: protowire.BytesType, maxBytes: 16, maxCount: 1, nested: kindPublishCandidatesResponse, minMinor: 1},
		13: {wireType: protowire.BytesType, maxBytes: 512, maxCount: 1, nested: kindEnrollPending, minMinor: 3},
		14: {wireType: protowire.BytesType, maxBytes: 2048, maxCount: 1, nested: kindRotateNodeKeyResponse, minMinor: 3},
		15: {wireType: protowire.BytesType, maxBytes: 16, maxCount: 1, nested: kindSetAdvertisedRoutesResponse, minMinor: SubnetRoutesMinor},
		16: {wireType: protowire.BytesType, maxBytes: 2, maxCount: 1, nested: kindSetExitOfferResponse, minMinor: ExitNodesMinor},
	},
	kindVersionHelloRequest: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1},
		4: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindKeepalive: {},
	kindVersionHelloResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindIssueChallengeRequest: {
		1: {wireType: protowire.BytesType, maxBytes: Ed25519PublicKeySize, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		4: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
	},
	kindMachineChallenge: {
		1: {wireType: protowire.BytesType, maxBytes: NonceSize, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: AttemptIDSize, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: BootEpochSize, maxCount: 1},
		4: {wireType: protowire.BytesType, maxBytes: MaxControllerIDBytes, maxCount: 1},
		5: {wireType: protowire.VarintType, maxCount: 1},
		6: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindProveChallengeRequest: {
		1: {wireType: protowire.BytesType, maxBytes: AttemptIDSize, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: Ed25519PublicKeySize, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: Ed25519SignatureSize, maxCount: 1},
		4: {wireType: protowire.VarintType, maxCount: 1},
		5: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		6: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		7: {wireType: protowire.VarintType, maxCount: 1},
		8: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindProofResponse: {},
	kindSubscribeNetmapRequest: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1},
		4: {wireType: protowire.VarintType, maxCount: 1},
		5: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindNetmapEnvelope: {
		1:  {wireType: protowire.VarintType, maxCount: 1},
		2:  {wireType: protowire.VarintType, maxCount: 1},
		3:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		4:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		5:  {wireType: protowire.VarintType, maxCount: 1},
		6:  {wireType: protowire.VarintType, maxCount: 1},
		7:  {wireType: protowire.VarintType, maxCount: 1},
		8:  {wireType: protowire.VarintType, maxCount: 1},
		9:  {wireType: protowire.VarintType, maxCount: 1},
		10: {wireType: protowire.BytesType, maxBytes: MaxControlMessageBytes, maxCount: 1, nested: kindNetmapSnapshot},
		11: {wireType: protowire.BytesType, maxBytes: MaxSerializedDeltaBytes, maxCount: 1, nested: kindNetmapDelta},
		12: {wireType: protowire.VarintType, maxCount: 1},
		13: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindNetmapSnapshot: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: 1, nested: kindSelfNode},
		2: {wireType: protowire.BytesType, maxBytes: 16384, maxCount: MaxPeersPerView, nested: kindPeerView},
		3: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: MaxInboundGrantsPerView, nested: kindInboundEchoGrant},
		4: {wireType: protowire.BytesType, maxBytes: 32768, maxCount: 1, nested: kindRelayMap, minMinor: 1},
		5: {wireType: protowire.BytesType, maxBytes: MaxControlMessageBytes, maxCount: 1, nested: kindPolicyFilter, minMinor: 2},
		6: {wireType: protowire.BytesType, maxBytes: 24576, maxCount: 1, nested: kindDnsConfig, minMinor: DNSMinor},
	},
	kindNetmapDelta: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: 1, nested: kindSelfNode},
		2: {wireType: protowire.BytesType, maxBytes: 16384, maxCount: MaxPeersPerView, nested: kindPeerView},
		3: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: MaxPeersPerView},
		4: {wireType: protowire.BytesType, maxBytes: MaxSerializedDeltaBytes, maxCount: 1, nested: kindInboundFilterUpdate},
		5: {wireType: protowire.BytesType, maxBytes: 32768, maxCount: 1, nested: kindRelayMap, minMinor: 1},
		6: {wireType: protowire.BytesType, maxBytes: MaxSerializedDeltaBytes, maxCount: 1, nested: kindPolicyFilter, minMinor: 2},
		7: {wireType: protowire.BytesType, maxBytes: 24576, maxCount: 1, nested: kindDnsConfig, minMinor: DNSMinor},
	},
	kindDnsConfig: {
		1: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxBaseDomainBytes, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxLabelBytes, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: MaxPrefixBytes, maxCount: MaxAddressesPerNode},
		4: {wireType: protowire.BytesType, maxBytes: 512, maxCount: dnsconf.MaxSplitRoutes, nested: kindSplitDnsRoute},
	},
	kindSplitDnsRoute: {
		1: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxDomainBytes, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxServerBytes, maxCount: dnsconf.MaxServersPerRoute},
	},
	kindPolicyFilter: {
		1: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindPolicyRule},
		2: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindPolicyRule},
		3: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindRouteRule, minMinor: SubnetRoutesMinor},
		4: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindRouteRule, minMinor: SubnetRoutesMinor},
		5: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindPolicyRule, minMinor: ExitNodesMinor},
		6: {wireType: protowire.BytesType, maxCount: MaxPolicyRulesPerDirection, nested: kindPolicyRule, minMinor: ExitNodesMinor},
	},
	kindRouteRule: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: subnet.MaxPrefixBytes, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxInt32},
		4: {wireType: protowire.BytesType, maxCount: MaxPortRangesPerRule, nested: kindPortRange},
	},
	kindSetAdvertisedRoutesRequest: {
		1: {wireType: protowire.BytesType, maxBytes: subnet.MaxPrefixBytes, maxCount: subnet.MaxPerNode},
	},
	kindSetAdvertisedRoutesResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxUint32},
	},
	kindSetExitOfferRequest: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindSetExitOfferResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindPolicyRule: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxInt32},
		3: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxInt32},
		4: {wireType: protowire.BytesType, maxCount: MaxPortRangesPerRule, nested: kindPortRange},
	},
	kindPortRange: {
		1: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxUint32},
		2: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxUint32},
	},
	kindRelayMap: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: MaxEnabledRelays, nested: kindRelayEntry},
	},
	kindRelayEntry: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: MaxRelayHostnameBytes, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: MaxRelayHostnameBytes, maxCount: 1},
		4: {wireType: protowire.VarintType, maxCount: 1},
		5: {wireType: protowire.VarintType, maxCount: 1},
		6: {wireType: protowire.VarintType, maxCount: 1},
		7: {wireType: protowire.BytesType, maxBytes: MaxRelayAddressStringBytes, maxCount: MaxRelayAddresses},
	},
	kindRelayTokenRequest: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: MaxRelayTokenPeers},
	},
	kindRelayTokenResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: MaxRelayTokenPeers, nested: kindRelayTokenResult},
	},
	kindRelayTokenResult: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: MaxRelayTokenBytes, maxCount: 1},
	},
	kindRotateNodeKeyRequest: {
		1: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: DiscoPublicKeySize, maxCount: 1},
	},
	kindRotateNodeKeyResponse: {
		1: {wireType: protowire.BytesType, maxBytes: 2048, maxCount: 1, nested: kindSelfNode},
	},
	kindSetDiscoKeyRequest: {
		1: {wireType: protowire.BytesType, maxBytes: DiscoPublicKeySize, maxCount: 1},
	},
	kindSetDiscoKeyResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindCallMeMaybeRequest: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
	},
	kindCallMeMaybeResponse: {},
	kindCallMeMaybeHint: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
	},
	kindSetHomeRelayRequest: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
	},
	kindSetHomeRelayResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindPublishCandidatesRequest: {
		1: {wireType: protowire.BytesType, maxBytes: 80, maxCount: MaxCandidatesPerPeer, nested: kindPublishedCandidate},
	},
	kindPublishedCandidate: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: MaxEndpointStringBytes, maxCount: 1},
	},
	kindPublishCandidatesResponse: {
		1: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindSelfNode: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1},
		4: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize, maxCount: 1},
		5: {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxAddressesPerNode},
		6: {wireType: protowire.VarintType, maxCount: 1},
		7: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxLabelBytes, maxCount: 1, minMinor: DNSMinor},
	},
	kindPeerView: {
		1:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		2:  {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize, maxCount: 1},
		3:  {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxAddressesPerNode},
		4:  {wireType: protowire.BytesType, maxBytes: MaxEndpointStringBytes, maxCount: MaxEndpointsPerPeer},
		5:  {wireType: protowire.VarintType, maxCount: 1},
		6:  {wireType: protowire.VarintType, maxCount: 1},
		7:  {wireType: protowire.VarintType, maxCount: 1},
		8:  {wireType: protowire.BytesType, maxBytes: DiscoPublicKeySize, maxCount: 1, minMinor: 1},
		9:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1, minMinor: 1},
		10: {wireType: protowire.BytesType, maxBytes: MaxEndpointStringBytes, maxCount: MaxCandidatesPerPeer, minMinor: 1},
		11: {wireType: protowire.BytesType, maxBytes: dnsconf.MaxLabelBytes, maxCount: 1, minMinor: DNSMinor},
		12: {wireType: protowire.BytesType, maxBytes: subnet.MaxPrefixBytes, maxCount: subnet.MaxPerNode, minMinor: SubnetRoutesMinor},
	},
	kindInboundEchoGrant: {
		1: {wireType: protowire.BytesType, maxBytes: MaxGrantIDBytes, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxSourceIPsPerGrant},
	},
	kindInboundFilterUpdate: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: MaxInboundGrantsPerView, nested: kindInboundEchoGrant},
	},
	kindEnrollRequest: {
		1: {wireType: protowire.BytesType, maxBytes: 1024, maxCount: 1, nested: kindProveChallengeRequest},
		2: {wireType: protowire.BytesType, maxBytes: MaxPreAuthKeyWireBytes, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize, maxCount: 1},
		4: {wireType: protowire.BytesType, maxBytes: DiscoPublicKeySize, maxCount: 1},
		5: {wireType: protowire.BytesType, maxBytes: MaxClientOpIDBytes, maxCount: 1},
		6: {wireType: protowire.VarintType, maxCount: 1, minMinor: 3},
	},
	kindEnrollPending: {
		1: {wireType: protowire.VarintType, maxCount: 1, maxVarint: math.MaxInt32},
		2: {wireType: protowire.BytesType, maxBytes: joincode.Length, maxCount: 1},
		3: {wireType: protowire.BytesType, maxBytes: MaxLoginOriginBytes, maxCount: 1},
		4: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindEnrollResponse: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: 1, nested: kindSelfNode},
	},
}

type prescanMeta struct {
	sawDelta    bool
	sawPolicy   bool
	netmapMinor uint64
}

// prescanMessage walks raw protobuf wire bytes before proto.Unmarshal runs,
// rejecting oversized messages, unknown fields, deep nesting, and oversized
// repeated collections before allocating slices (Hard rule 9, AB-04).
func prescanMessage(raw []byte, kind wireKind, allowEmpty bool) error {
	return prescanMessageForVersion(raw, kind, allowEmpty, SupportedProtocolMinor)
}

func prescanMessageForVersion(raw []byte, kind wireKind, allowEmpty bool, minor uint32) error {
	if err := validateMinor(minor); err != nil {
		return err
	}
	if len(raw) > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	if minor < 2 && (kind == kindPolicyFilter || kind == kindPolicyRule || kind == kindPortRange) {
		return ErrMalformedMessage
	}
	if len(raw) == 0 {
		if allowEmpty {
			return nil
		}
		return ErrMalformedMessage
	}
	var meta prescanMeta
	if err := prescanFields(raw, kind, minor, 0, &meta); err != nil {
		return err
	}
	if (meta.sawDelta || kind == kindNetmapDelta) && len(raw) > MaxSerializedDeltaBytes {
		return ErrDeltaTooLarge
	}
	// ADR-202: the codec scans with the widest field set. The minor can follow the payload.
	if (kind == kindControllerMessage || kind == kindNetmapEnvelope) && meta.sawPolicy && meta.netmapMinor < 2 {
		return fmt.Errorf("%w: policy filter requires protocol 1.2", ErrMalformedMessage)
	}
	return nil
}

func prescanFields(raw []byte, kind wireKind, minor uint32, depth int, meta *prescanMeta) error {
	if depth > MaxProtoRecursionDepth {
		return fmt.Errorf("%w: recursion limit exceeded", ErrMalformedMessage)
	}
	rules, ok := messageRules[kind]
	if !ok {
		return ErrMalformedMessage
	}
	var counts [16]int
	var oneofCount int
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return fmt.Errorf("%w: invalid wire tag", ErrMalformedMessage)
		}
		b = b[n:]

		if typ == protowire.StartGroupType || typ == protowire.EndGroupType {
			return fmt.Errorf("%w: group wire type unsupported", ErrMalformedMessage)
		}

		rule, known := rules[num]
		// ADR-167: fields with minMinor > minor behave as unknown on older streams.
		if !known || rule.minMinor > minor || rule.wireType != typ {
			return fmt.Errorf("%w: unexpected field or wire type", ErrMalformedMessage)
		}

		if rule.maxCount > 0 {
			idx := int(num)
			if idx < len(counts) {
				counts[idx]++
				if counts[idx] > rule.maxCount {
					if rule.maxCount == 1 {
						return fmt.Errorf("%w: repeated singular field %d", ErrMalformedMessage, num)
					}
					return fmt.Errorf("%w: field count exceeds %d", ErrCollectionLimit, rule.maxCount)
				}
			}
		}

		if (kind == kindNetmapEnvelope && (num == 10 || num == 11)) ||
			kind == kindAgentMessage || kind == kindControllerMessage {
			oneofCount++
			if oneofCount > 1 {
				return fmt.Errorf("%w: multiple oneof payloads prohibited", ErrMalformedMessage)
			}
		}

		if kind == kindNetmapEnvelope && num == 11 {
			meta.sawDelta = true
		}
		if kind == kindNetmapEnvelope && num == 2 {
			value, size := protowire.ConsumeVarint(b)
			if size < 0 || value > math.MaxUint32 {
				return fmt.Errorf("%w: invalid protocol minor", ErrMalformedMessage)
			}
			meta.netmapMinor = value
			b = b[size:]
			continue
		}
		if rule.nested == kindPolicyFilter {
			meta.sawPolicy = true
		}

		valLen, err := consumeFieldPayload(b, typ, rule, minor, depth, meta)
		if err != nil {
			return err
		}
		b = b[valLen:]
	}
	return nil
}

func consumeFieldPayload(b []byte, typ protowire.Type, rule fieldRule, minor uint32, depth int, meta *prescanMeta) (int, error) {
	switch typ {
	case protowire.VarintType:
		value, vn := protowire.ConsumeVarint(b)
		// AB-04: protobuf truncates oversized varints to the destination width.
		if vn < 0 || (rule.maxVarint != 0 && value > rule.maxVarint) {
			return 0, fmt.Errorf("%w: invalid varint", ErrMalformedMessage)
		}
		return vn, nil
	case protowire.BytesType:
		payload, bn := protowire.ConsumeBytes(b)
		if bn < 0 {
			return 0, fmt.Errorf("%w: invalid length-delimited field", ErrMalformedMessage)
		}
		if rule.maxBytes > 0 && len(payload) > rule.maxBytes {
			if rule.nested == kindNetmapDelta {
				return 0, ErrDeltaTooLarge
			}
			return 0, fmt.Errorf("%w: field bytes exceed %d", ErrMessageTooLarge, rule.maxBytes)
		}
		if rule.nested != 0 {
			if err := prescanFields(payload, rule.nested, minor, depth+1, meta); err != nil {
				return 0, err
			}
		}
		return bn, nil
	default:
		return 0, fmt.Errorf("%w: unsupported wire type", ErrMalformedMessage)
	}
}
