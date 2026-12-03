package controlproto

import (
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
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
)

type fieldRule struct {
	wireType protowire.Type
	maxBytes int
	maxCount int
	nested   wireKind
}

var messageRules = map[wireKind]map[protowire.Number]fieldRule{
	kindControlEnvelope: {
		1: {wireType: protowire.VarintType},
		2: {wireType: protowire.VarintType},
	},
	kindAgentMessage: {
		1: {wireType: protowire.BytesType, maxBytes: 512, nested: kindVersionHelloRequest},
		2: {wireType: protowire.BytesType, maxBytes: 1024, nested: kindIssueChallengeRequest},
		3: {wireType: protowire.BytesType, maxBytes: 1024, nested: kindProveChallengeRequest},
		4: {wireType: protowire.BytesType, maxBytes: 2048, nested: kindEnrollRequest},
		5: {wireType: protowire.BytesType, maxBytes: 512, nested: kindSubscribeNetmapRequest},
	},
	kindControllerMessage: {
		1: {wireType: protowire.BytesType, maxBytes: 256, nested: kindVersionHelloResponse},
		2: {wireType: protowire.BytesType, maxBytes: 1024, nested: kindMachineChallenge},
		3: {wireType: protowire.BytesType, maxBytes: 64, nested: kindProofResponse},
		4: {wireType: protowire.BytesType, maxBytes: 2048, nested: kindEnrollResponse},
		5: {wireType: protowire.BytesType, maxBytes: MaxControlMessageBytes, nested: kindNetmapEnvelope},
	},
	kindVersionHelloRequest: {
		1: {wireType: protowire.VarintType},
		2: {wireType: protowire.VarintType},
		3: {wireType: protowire.VarintType},
		4: {wireType: protowire.VarintType},
	},
	kindVersionHelloResponse: {
		1: {wireType: protowire.VarintType},
		2: {wireType: protowire.VarintType},
	},
	kindIssueChallengeRequest: {
		1: {wireType: protowire.BytesType, maxBytes: Ed25519PublicKeySize},
		2: {wireType: protowire.VarintType},
		3: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		4: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
	},
	kindMachineChallenge: {
		1: {wireType: protowire.BytesType, maxBytes: NonceSize},
		2: {wireType: protowire.BytesType, maxBytes: AttemptIDSize},
		3: {wireType: protowire.BytesType, maxBytes: BootEpochSize},
		4: {wireType: protowire.BytesType, maxBytes: MaxControllerIDBytes},
		5: {wireType: protowire.VarintType},
		6: {wireType: protowire.VarintType},
	},
	kindProveChallengeRequest: {
		1: {wireType: protowire.BytesType, maxBytes: AttemptIDSize},
		2: {wireType: protowire.BytesType, maxBytes: Ed25519PublicKeySize},
		3: {wireType: protowire.BytesType, maxBytes: Ed25519SignatureSize},
		4: {wireType: protowire.VarintType},
		5: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		6: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		7: {wireType: protowire.VarintType},
		8: {wireType: protowire.VarintType},
	},
	kindProofResponse: {},
	kindSubscribeNetmapRequest: {
		1: {wireType: protowire.VarintType},
		2: {wireType: protowire.VarintType},
		3: {wireType: protowire.VarintType},
		4: {wireType: protowire.VarintType},
	},
	kindNetmapEnvelope: {
		1:  {wireType: protowire.VarintType},
		2:  {wireType: protowire.VarintType},
		3:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		4:  {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		5:  {wireType: protowire.VarintType},
		6:  {wireType: protowire.VarintType},
		7:  {wireType: protowire.VarintType},
		8:  {wireType: protowire.VarintType},
		9:  {wireType: protowire.VarintType},
		10: {wireType: protowire.BytesType, maxBytes: MaxControlMessageBytes, nested: kindNetmapSnapshot},
		11: {wireType: protowire.BytesType, maxBytes: MaxSerializedDeltaBytes, nested: kindNetmapDelta},
		12: {wireType: protowire.VarintType},
		13: {wireType: protowire.VarintType},
	},
	kindNetmapSnapshot: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, nested: kindSelfNode},
		2: {wireType: protowire.BytesType, maxBytes: 16384, maxCount: MaxPeersPerView, nested: kindPeerView},
		3: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: MaxInboundGrantsPerView, nested: kindInboundEchoGrant},
	},
	kindNetmapDelta: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, nested: kindSelfNode},
		2: {wireType: protowire.BytesType, maxBytes: 16384, maxCount: MaxPeersPerView, nested: kindPeerView},
		3: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength, maxCount: MaxPeersPerView},
		4: {wireType: protowire.BytesType, maxBytes: MaxSerializedDeltaBytes, nested: kindInboundFilterUpdate},
	},
	kindSelfNode: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		3: {wireType: protowire.VarintType},
		4: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize},
		5: {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxAddressesPerNode},
		6: {wireType: protowire.VarintType},
	},
	kindPeerView: {
		1: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		2: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize},
		3: {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxAddressesPerNode},
		4: {wireType: protowire.BytesType, maxBytes: MaxEndpointStringBytes, maxCount: MaxEndpointsPerPeer},
		5: {wireType: protowire.VarintType},
		6: {wireType: protowire.VarintType},
		7: {wireType: protowire.VarintType},
	},
	kindInboundEchoGrant: {
		1: {wireType: protowire.BytesType, maxBytes: MaxGrantIDBytes},
		2: {wireType: protowire.BytesType, maxBytes: CanonicalUUIDLength},
		3: {wireType: protowire.BytesType, maxBytes: MaxCIDRStringBytes, maxCount: MaxSourceIPsPerGrant},
	},
	kindInboundFilterUpdate: {
		1: {wireType: protowire.VarintType},
		2: {wireType: protowire.BytesType, maxBytes: 4096, maxCount: MaxInboundGrantsPerView, nested: kindInboundEchoGrant},
	},
	kindEnrollRequest: {
		1: {wireType: protowire.BytesType, maxBytes: 1024, nested: kindProveChallengeRequest},
		2: {wireType: protowire.BytesType, maxBytes: MaxPreAuthKeyWireBytes},
		3: {wireType: protowire.BytesType, maxBytes: WireGuardPublicKeySize},
		4: {wireType: protowire.BytesType, maxBytes: DiscoPublicKeySize},
		5: {wireType: protowire.BytesType, maxBytes: MaxClientOpIDBytes},
	},
	kindEnrollResponse: {
		1: {wireType: protowire.BytesType, maxBytes: 4096, nested: kindSelfNode},
	},
}

type prescanMeta struct {
	sawDelta bool
}

// prescanMessage walks raw protobuf wire bytes before proto.Unmarshal runs,
// rejecting oversized messages, unknown fields, deep nesting, and oversized
// repeated collections before allocating slices (Hard rule 9, AB-04).
func prescanMessage(raw []byte, kind wireKind, allowEmpty bool) error {
	if len(raw) > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	if len(raw) == 0 {
		if allowEmpty {
			return nil
		}
		return ErrMalformedMessage
	}
	var meta prescanMeta
	if err := prescanFields(raw, kind, 0, &meta); err != nil {
		return err
	}
	if meta.sawDelta && len(raw) > MaxSerializedDeltaBytes {
		return ErrDeltaTooLarge
	}
	return nil
}

func prescanFields(raw []byte, kind wireKind, depth int, meta *prescanMeta) error {
	if depth > MaxProtoRecursionDepth {
		return fmt.Errorf("%w: recursion limit exceeded", ErrMalformedMessage)
	}
	rules, ok := messageRules[kind]
	if !ok {
		return ErrMalformedMessage
	}
	var counts [16]int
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
		if !known || rule.wireType != typ {
			return fmt.Errorf("%w: unexpected field or wire type", ErrMalformedMessage)
		}

		if rule.maxCount > 0 {
			idx := int(num)
			if idx < len(counts) {
				counts[idx]++
				if counts[idx] > rule.maxCount {
					return fmt.Errorf("%w: field count exceeds %d", ErrCollectionLimit, rule.maxCount)
				}
			}
		}

		if kind == kindNetmapEnvelope && num == 11 {
			meta.sawDelta = true
		}

		valLen, err := consumeFieldPayload(b, typ, rule, depth, meta)
		if err != nil {
			return err
		}
		b = b[valLen:]
	}
	return nil
}

func consumeFieldPayload(b []byte, typ protowire.Type, rule fieldRule, depth int, meta *prescanMeta) (int, error) {
	switch typ {
	case protowire.VarintType:
		_, vn := protowire.ConsumeVarint(b)
		if vn < 0 {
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
			if err := prescanFields(payload, rule.nested, depth+1, meta); err != nil {
				return 0, err
			}
		}
		return bn, nil
	default:
		return 0, fmt.Errorf("%w: unsupported wire type", ErrMalformedMessage)
	}
}
