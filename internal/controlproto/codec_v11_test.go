package controlproto

import (
	"errors"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
)

// ADR-167: the codec carries both versions, and a message that declares 1.0 may not
// carry 1.1 fields. The selected version is enforced again by the stream code.
func TestBoundedCodecCarriesBothMinorsADR167(t *testing.T) {
	netmap := func(env *controlv1.NetmapEnvelope) proto.Message {
		return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: env}}
	}
	hello := func(minor uint32) proto.Message {
		return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Hello{
			Hello: &controlv1.VersionHelloResponse{SelectedMajor: 1, SelectedMinor: minor},
		}}
	}
	offer := func(low, high uint32) proto.Message {
		return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_Hello{
			Hello: &controlv1.VersionHelloRequest{MinimumMajor: 1, MaximumMajor: 1, MinimumMinor: low, MaximumMinor: high},
		}}
	}
	for _, tc := range []struct {
		name string
		msg  proto.Message
		want error
	}{
		{"hello 1.0", hello(0), nil},
		{"hello 1.1", hello(1), nil},
		{"hello 1.2", hello(2), nil},
		{"hello 1.3", hello(3), nil},
		{"hello 1.4", hello(4), nil},
		{"hello 1.6", hello(6), ErrUnsupportedVersion},
		{"offer 1.0 only", offer(0, 0), nil},
		{"offer 1.0 to 1.1", offer(0, 1), nil},
		{"offer 1.2 only", offer(2, 2), nil},
		{"offer 1.3 only", offer(3, 3), nil},
		{"offer 1.4 only", offer(4, 4), nil},
		{"offer 1.6 only", offer(6, 6), ErrUnsupportedVersion},
		{"snapshot 1.0", netmap(validStrictSnapshot(0, nil)), nil},
		{"snapshot 1.1 with relay map", netmap(validStrictSnapshot(1, validRelayMap())), nil},
		{"snapshot 1.0 with relay map", netmap(validStrictSnapshot(0, validRelayMap())), ErrMalformedMessage},
		{"delta 1.0 with relay map", netmap(validDelta(0, validRelayMap())), ErrMalformedMessage},
		{"snapshot 1.2", netmap(validStrictSnapshot(2, validRelayMap())), nil},
		{"snapshot 1.3", netmap(validStrictSnapshot(3, validRelayMap())), nil},
		{"snapshot 1.4", netmap(validStrictSnapshot(4, validRelayMap())), nil},
		{"snapshot 1.6", netmap(validStrictSnapshot(6, nil)), ErrUnsupportedVersion},
		{"token request", &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_RelayTokenRequest{RelayTokenRequest: validTokenRequest()}}, nil},
		{"token response", &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_RelayTokenResponse{RelayTokenResponse: validTokenResponse()}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (BoundedCodec{}).Marshal(tc.msg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Marshal err = %v, want %v", err, tc.want)
			}
			raw, err := proto.Marshal(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			got := tc.msg.ProtoReflect().New().Interface()
			err = (BoundedCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, got)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Unmarshal err = %v, want %v", err, tc.want)
			}
			if tc.want == nil && !proto.Equal(got, tc.msg) {
				t.Fatal("round trip changed the message")
			}
			if tc.want != nil && proto.Size(got) != 0 {
				t.Fatal("a refused message stayed in the target")
			}
		})
	}
}
