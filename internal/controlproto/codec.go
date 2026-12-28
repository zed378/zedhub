package controlproto

import (
	"fmt"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
)

// BoundedCodec enforces ADR-046 pre-allocation wire bounds and rejects unknown
// fields inside gRPC framing before proto.Unmarshal allocates slices (Hard rule 9).
//
// gRPC framing does not know which version a stream selected, so the codec checks
// each message against the version the message itself declares, or against the
// highest supported version when it declares none. The stream code must still
// validate every message against the selected version (ADR-167).
type BoundedCodec struct{}

// Name returns "proto" so standard application/grpc content types match.
func (BoundedCodec) Name() string {
	return "proto"
}

// Marshal serializes a protobuf message after enforcing the 1 MiB envelope bound
// (and 256 KiB delta bound for NetmapDelta).
func (BoundedCodec) Marshal(v any) (mem.BufferSlice, error) {
	msg, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported message type", ErrMalformedMessage)
	}
	size := proto.Size(msg)
	if size > MaxControlMessageBytes {
		return nil, ErrMessageTooLarge
	}
	switch m := msg.(type) {
	case *controlv1.AgentMessage:
		if err := ValidateAgentMessageForVersion(m, agentFrameMinor(m)); err != nil {
			return nil, err
		}
	case *controlv1.ControllerMessage:
		if err := ValidateControllerMessageForVersion(m, controllerFrameMinor(m)); err != nil {
			return nil, err
		}
	case *controlv1.NetmapEnvelope:
		if err := ValidateNetmapEnvelopeForVersion(m, clampMinor(m.GetProtocolMinor())); err != nil {
			return nil, err
		}
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxControlMessageBytes {
		return nil, ErrMessageTooLarge
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

// Unmarshal pre-scans raw bytes before allocating slices and validates typed payloads.
func (BoundedCodec) Unmarshal(data mem.BufferSlice, v any) error {
	if data.Len() > MaxControlMessageBytes {
		return ErrMessageTooLarge
	}
	buf := data.Materialize()
	switch target := v.(type) {
	case *controlv1.AgentMessage:
		return decodeFrame(buf, target, kindAgentMessage, func() error {
			return ValidateAgentMessageForVersion(target, agentFrameMinor(target))
		})
	case *controlv1.ControllerMessage:
		return decodeFrame(buf, target, kindControllerMessage, func() error {
			return ValidateControllerMessageForVersion(target, controllerFrameMinor(target))
		})
	case *controlv1.NetmapEnvelope:
		return decodeFrame(buf, target, kindNetmapEnvelope, func() error {
			return ValidateNetmapEnvelopeForVersion(target, clampMinor(target.GetProtocolMinor()))
		})
	default:
		// AB-04: direct decoding must enforce the same collection caps as nested frames.
		if kind, ok := policyWireKind(target); ok {
			if err := prescanMessageForVersion(buf, kind, true, MaxSupportedProtocolMinor); err != nil {
				return err
			}
		}
		msg, ok := v.(proto.Message)
		if !ok {
			return fmt.Errorf("%w: unsupported target type", ErrMalformedMessage)
		}
		if err := boundedUnmarshal.Unmarshal(buf, msg); err != nil {
			return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
		}
		if hasUnknownFields(msg.ProtoReflect()) {
			return fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
		}
		return nil
	}
}

func policyWireKind(target any) (wireKind, bool) {
	switch target.(type) {
	case *controlv1.NetmapSnapshot:
		return kindNetmapSnapshot, true
	case *controlv1.NetmapDelta:
		return kindNetmapDelta, true
	case *controlv1.PolicyFilter:
		return kindPolicyFilter, true
	case *controlv1.PolicyRule:
		return kindPolicyRule, true
	case *controlv1.RouteRule:
		return kindRouteRule, true
	case *controlv1.PortRange:
		return kindPortRange, true
	default:
		return 0, false
	}
}

// ADR-202: prescan checks filter presence against the wire minor before allocation.
// Typed validation then uses the frame's declared minor, not the agent offer limit.
func decodeFrame(raw []byte, target proto.Message, kind wireKind, validate func() error) error {
	if err := prescanMessageForVersion(raw, kind, false, MaxSupportedProtocolMinor); err != nil {
		return err
	}
	if err := boundedUnmarshal.Unmarshal(raw, target); err != nil {
		proto.Reset(target)
		return fmt.Errorf("%w: %w", ErrMalformedMessage, err)
	}
	if err := validate(); err != nil {
		proto.Reset(target)
		return err
	}
	return nil
}

func agentFrameMinor(m *controlv1.AgentMessage) uint32 {
	switch p := m.GetPayload().(type) {
	case *controlv1.AgentMessage_Proof:
		return clampMinor(p.Proof.GetSelectedMinor())
	case *controlv1.AgentMessage_Enroll:
		return clampMinor(p.Enroll.GetProof().GetSelectedMinor())
	case *controlv1.AgentMessage_NetmapRequest:
		return clampMinor(p.NetmapRequest.GetProtocolMinor())
	default:
		return MaxSupportedProtocolMinor
	}
}

func controllerFrameMinor(m *controlv1.ControllerMessage) uint32 {
	switch p := m.GetPayload().(type) {
	case *controlv1.ControllerMessage_Hello:
		return clampMinor(p.Hello.GetSelectedMinor())
	case *controlv1.ControllerMessage_Challenge:
		return clampMinor(p.Challenge.GetSelectedMinor())
	case *controlv1.ControllerMessage_Netmap:
		return clampMinor(p.Netmap.GetProtocolMinor())
	default:
		return MaxSupportedProtocolMinor
	}
}

// clampMinor keeps an unsupported declared minor from selecting a rule set. The
// validator then refuses the message because the declared value does not match.
func clampMinor(minor uint32) uint32 {
	return min(minor, MaxSupportedProtocolMinor)
}

var _ encoding.CodecV2 = BoundedCodec{}
