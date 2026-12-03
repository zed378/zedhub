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
		if err := ValidateAgentMessage(m); err != nil {
			return nil, err
		}
	case *controlv1.ControllerMessage:
		if err := ValidateControllerMessage(m); err != nil {
			return nil, err
		}
	case *controlv1.NetmapEnvelope:
		if err := ValidateNetmapEnvelope(m); err != nil {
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
		return DecodeAgentMessageInto(buf, target)
	case *controlv1.ControllerMessage:
		return DecodeControllerMessageInto(buf, target)
	case *controlv1.NetmapEnvelope:
		return DecodeNetmapEnvelopeInto(buf, target)
	default:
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

var _ encoding.CodecV2 = BoundedCodec{}
