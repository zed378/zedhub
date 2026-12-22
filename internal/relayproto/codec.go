package relayproto

import (
	"fmt"

	"github.com/zed378/zedhub/internal/controlproto"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// Codec implements grpc/encoding.CodecV2 with name "proto". It enforces
// relayproto wire limits, prescan rules, and validation in both directions for
// zedhub.relay.v1 stream messages, and delegates every other message type to
// controlproto.BoundedCodec unchanged (Hard rule 9, AB-04, ADR-166).
type Codec struct{}

// Name returns "proto" so standard application/grpc content types match.
func (Codec) Name() string {
	return "proto"
}

// Marshal validates and bounds relay stream envelopes before serializing them.
// Non-relay message types delegate unchanged to controlproto.BoundedCodec.
func (Codec) Marshal(v any) (mem.BufferSlice, error) {
	switch m := v.(type) {
	case *relayv1.FetchStateRequest:
		return marshalFetchStateRequest(m)
	case *relayv1.FetchStateResponse:
		return marshalFetchStateResponse(m)
	default:
		return controlproto.BoundedCodec{}.Marshal(v)
	}
}

// Unmarshal pre-scans and validates relay stream envelopes before returning.
// On failure, target is reset so partial state cannot leak. Non-relay message
// types delegate unchanged to controlproto.BoundedCodec.
func (Codec) Unmarshal(data mem.BufferSlice, v any) error {
	switch target := v.(type) {
	case *relayv1.FetchStateRequest:
		return unmarshalFetchStateRequest(data, target)
	case *relayv1.FetchStateResponse:
		return unmarshalFetchStateResponse(data, target)
	default:
		return controlproto.BoundedCodec{}.Unmarshal(data, v)
	}
}

func marshalFetchStateRequest(m *relayv1.FetchStateRequest) (mem.BufferSlice, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil request", ErrMalformedMessage)
	}
	if hasUnknownFields(m.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	size := proto.Size(m)
	var maxBytes int
	switch p := m.GetPayload().(type) {
	case *relayv1.FetchStateRequest_Hello:
		maxBytes = MaxHelloMessageBytes
		if size > maxBytes {
			return nil, ErrMessageTooLarge
		}
		if err := ValidateRelayHello(p.Hello); err != nil {
			return nil, err
		}
	case *relayv1.FetchStateRequest_Proof:
		maxBytes = MaxProofMessageBytes
		if size > maxBytes {
			return nil, ErrMessageTooLarge
		}
		if err := ValidateRelayProof(p.Proof); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unexpected request payload", ErrMalformedMessage)
	}
	return marshalBounded(m, maxBytes)
}

func marshalFetchStateResponse(m *relayv1.FetchStateResponse) (mem.BufferSlice, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil response", ErrMalformedMessage)
	}
	if hasUnknownFields(m.ProtoReflect()) {
		return nil, fmt.Errorf("%w: unknown fields prohibited", ErrMalformedMessage)
	}
	size := proto.Size(m)
	var maxBytes int
	switch p := m.GetPayload().(type) {
	case *relayv1.FetchStateResponse_Challenge:
		maxBytes = MaxChallengeMessageBytes
		if size > maxBytes {
			return nil, ErrMessageTooLarge
		}
		if err := ValidateRelayChallenge(p.Challenge); err != nil {
			return nil, err
		}
	case *relayv1.FetchStateResponse_State:
		maxBytes = MaxStateMessageBytes
		if size > maxBytes {
			return nil, ErrMessageTooLarge
		}
		if err := ValidateRelayState(p.State); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: unexpected response payload", ErrMalformedMessage)
	}
	return marshalBounded(m, maxBytes)
}

func marshalBounded(msg proto.Message, maxBytes int) (mem.BufferSlice, error) {
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBytes {
		return nil, ErrMessageTooLarge
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

func unmarshalFetchStateRequest(data mem.BufferSlice, target *relayv1.FetchStateRequest) error {
	if target == nil {
		return fmt.Errorf("%w: nil request target", ErrMalformedMessage)
	}
	proto.Reset(target)
	if data.Len() > max(MaxHelloMessageBytes, MaxProofMessageBytes) {
		return ErrMessageTooLarge
	}
	buf := data.Materialize()
	num, typ, n := protowire.ConsumeTag(buf)
	if n < 0 || typ != protowire.BytesType {
		return fmt.Errorf("%w: invalid wire tag", ErrMalformedMessage)
	}
	switch num {
	case 1:
		hello, err := DecodeRelayHello(buf)
		if err != nil {
			return err
		}
		target.Payload = &relayv1.FetchStateRequest_Hello{Hello: hello}
		return nil
	case 2:
		proof, err := DecodeRelayProof(buf)
		if err != nil {
			return err
		}
		target.Payload = &relayv1.FetchStateRequest_Proof{Proof: proof}
		return nil
	default:
		return fmt.Errorf("%w: unexpected request field", ErrMalformedMessage)
	}
}

func unmarshalFetchStateResponse(data mem.BufferSlice, target *relayv1.FetchStateResponse) error {
	if target == nil {
		return fmt.Errorf("%w: nil response target", ErrMalformedMessage)
	}
	proto.Reset(target)
	if data.Len() > max(MaxChallengeMessageBytes, MaxStateMessageBytes) {
		return ErrMessageTooLarge
	}
	buf := data.Materialize()
	num, typ, n := protowire.ConsumeTag(buf)
	if n < 0 || typ != protowire.BytesType {
		return fmt.Errorf("%w: invalid wire tag", ErrMalformedMessage)
	}
	switch num {
	case 1:
		ch, err := DecodeRelayChallenge(buf)
		if err != nil {
			return err
		}
		target.Payload = &relayv1.FetchStateResponse_Challenge{Challenge: ch}
		return nil
	case 2:
		st, err := DecodeRelayState(buf)
		if err != nil {
			return err
		}
		target.Payload = &relayv1.FetchStateResponse_State{State: st}
		return nil
	default:
		return fmt.Errorf("%w: unexpected response field", ErrMalformedMessage)
	}
}

var _ encoding.CodecV2 = Codec{}
