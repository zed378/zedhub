package relayproto

import (
	"fmt"
	"math"

	"google.golang.org/protobuf/encoding/protowire"
)

type wireKind uint8

const (
	kindFetchStateRequestHello wireKind = iota + 1
	kindFetchStateRequestProof
	kindFetchStateResponseChallenge
	kindFetchStateResponseState
	kindRelayHello
	kindRelayChallenge
	kindRelayProof
	kindRelayState
	kindRelayVerificationKey
	kindRelayBlock
)

// Max serialized sizes of nested messages within RelayState (varint max 10 bytes).
const (
	maxVerificationKeyBytes = 64  // key_id(10) + public_key(34) + not_after(11) = 55
	maxBlockBytes           = 128 // network_id(38) + node_id(38) + revoked_before(11) = 87
)

type fieldRule struct {
	wireType   protowire.Type
	minBytes   int
	maxBytes   int
	exactBytes int
	maxCount   int
	maxUint32  bool
	nested     wireKind
}

var messageRules = map[wireKind]map[protowire.Number]fieldRule{
	kindFetchStateRequestHello: {
		1: {wireType: protowire.BytesType, maxBytes: MaxHelloMessageBytes, maxCount: 1, nested: kindRelayHello},
	},
	kindFetchStateRequestProof: {
		2: {wireType: protowire.BytesType, maxBytes: MaxProofMessageBytes, maxCount: 1, nested: kindRelayProof},
	},
	kindFetchStateResponseChallenge: {
		1: {wireType: protowire.BytesType, maxBytes: MaxChallengeMessageBytes, maxCount: 1, nested: kindRelayChallenge},
	},
	kindFetchStateResponseState: {
		2: {wireType: protowire.BytesType, maxBytes: MaxStateMessageBytes, maxCount: 1, nested: kindRelayState},
	},
	kindRelayHello: {
		1: {wireType: protowire.BytesType, exactBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
		3: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
		4: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
		5: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
	},
	kindRelayChallenge: {
		1: {wireType: protowire.BytesType, exactBytes: NonceSize, maxCount: 1},
		2: {wireType: protowire.BytesType, minBytes: 1, maxBytes: MaxControllerIDBytes, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
		4: {wireType: protowire.VarintType, maxCount: 1, maxUint32: true},
	},
	kindRelayProof: {
		1: {wireType: protowire.BytesType, exactBytes: SignatureSize, maxCount: 1},
	},
	kindRelayState: {
		1: {wireType: protowire.VarintType, maxCount: 1},
		2: {wireType: protowire.BytesType, maxBytes: maxVerificationKeyBytes, maxCount: MaxVerificationKeys, nested: kindRelayVerificationKey},
		3: {wireType: protowire.BytesType, exactBytes: KeyIDSize, maxCount: MaxCompromisedKeys},
		4: {wireType: protowire.BytesType, maxBytes: maxBlockBytes, maxCount: MaxBlockEntries, nested: kindRelayBlock},
		5: {wireType: protowire.VarintType, maxCount: 1},
		6: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindRelayVerificationKey: {
		1: {wireType: protowire.BytesType, exactBytes: KeyIDSize, maxCount: 1},
		2: {wireType: protowire.BytesType, exactBytes: PublicKeySize, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1},
	},
	kindRelayBlock: {
		1: {wireType: protowire.BytesType, exactBytes: CanonicalUUIDLength, maxCount: 1},
		2: {wireType: protowire.BytesType, exactBytes: CanonicalUUIDLength, maxCount: 1},
		3: {wireType: protowire.VarintType, maxCount: 1},
	},
}

// prescanMessage walks raw protobuf wire bytes before proto.Unmarshal runs,
// rejecting oversized messages, wrong directions/kinds, unknown fields,
// duplicate singular fields, oversized collections, and bad fixed lengths
// before allocating slices (Hard rule 9, AB-04, ADR-166).
func prescanMessage(raw []byte, kind wireKind, maxBytes int) error {
	if len(raw) > maxBytes {
		return ErrMessageTooLarge
	}
	if len(raw) == 0 {
		return ErrMalformedMessage
	}
	return prescanFields(raw, kind, 0)
}

func prescanFields(raw []byte, kind wireKind, depth int) error {
	if depth > MaxProtoRecursionDepth {
		return fmt.Errorf("%w: recursion limit exceeded", ErrMalformedMessage)
	}
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty message payload", ErrMalformedMessage)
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
			if idx >= len(counts) {
				return fmt.Errorf("%w: field number out of range", ErrMalformedMessage)
			}
			counts[idx]++                    // #nosec G602 -- idx is checked against len(counts) above.
			if counts[idx] > rule.maxCount { // #nosec G602 -- idx is checked against len(counts) above.
				if rule.maxCount == 1 {
					return fmt.Errorf("%w: repeated singular field %d", ErrMalformedMessage, num)
				}
				return fmt.Errorf("%w: field count exceeds %d", ErrCollectionLimit, rule.maxCount)
			}
		}

		valLen, err := consumeFieldPayload(b, typ, rule, depth)
		if err != nil {
			return err
		}
		b = b[valLen:]
	}
	return nil
}

func consumeFieldPayload(b []byte, typ protowire.Type, rule fieldRule, depth int) (int, error) {
	switch typ {
	case protowire.VarintType:
		val, vn := protowire.ConsumeVarint(b)
		if vn < 0 {
			return 0, fmt.Errorf("%w: invalid varint", ErrMalformedMessage)
		}
		// Reject varints exceeding uint32 range so proto.Unmarshal cannot silently truncate.
		if rule.maxUint32 && val > math.MaxUint32 {
			return 0, fmt.Errorf("%w: uint32 overflow", ErrMalformedMessage)
		}
		return vn, nil
	case protowire.BytesType:
		payload, bn := protowire.ConsumeBytes(b)
		if bn < 0 {
			return 0, fmt.Errorf("%w: invalid length-delimited field", ErrMalformedMessage)
		}
		if rule.exactBytes > 0 && len(payload) != rule.exactBytes {
			return 0, fmt.Errorf("%w: field length must be %d", ErrInvalidField, rule.exactBytes)
		}
		if rule.minBytes > 0 && len(payload) < rule.minBytes {
			return 0, fmt.Errorf("%w: field length below %d", ErrInvalidField, rule.minBytes)
		}
		if rule.maxBytes > 0 && len(payload) > rule.maxBytes {
			return 0, fmt.Errorf("%w: field bytes exceed %d", ErrMessageTooLarge, rule.maxBytes)
		}
		if rule.nested != 0 {
			if err := prescanFields(payload, rule.nested, depth+1); err != nil {
				return 0, err
			}
		}
		return bn, nil
	default:
		return 0, fmt.Errorf("%w: unsupported wire type", ErrMalformedMessage)
	}
}
