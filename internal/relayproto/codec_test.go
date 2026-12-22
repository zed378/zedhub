package relayproto

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestCodecNameAndInterface(t *testing.T) {
	var c encoding.CodecV2 = Codec{}
	if got := c.Name(); got != "proto" {
		t.Fatalf("Codec.Name() = %q, want %q", got, "proto")
	}
}

func TestCodecMarshalUnmarshalRoundTrip(t *testing.T) {
	c := Codec{}
	for _, tc := range []struct {
		name string
		msg  proto.Message
		newT func() proto.Message
	}{
		{"hello", wrapHello(validHello()), func() proto.Message { return &relayv1.FetchStateRequest{} }},
		{"proof", wrapProof(validProof()), func() proto.Message { return &relayv1.FetchStateRequest{} }},
		{"challenge", wrapChallenge(validChallenge()), func() proto.Message { return &relayv1.FetchStateResponse{} }},
		{"state", wrapState(validState()), func() proto.Message { return &relayv1.FetchStateResponse{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bufs, err := c.Marshal(tc.msg)
			if err != nil {
				t.Fatalf("Marshal(%s): %v", tc.name, err)
			}
			target := tc.newT()
			if err := c.Unmarshal(bufs, target); err != nil {
				t.Fatalf("Unmarshal(%s): %v", tc.name, err)
			}
			if !proto.Equal(target, tc.msg) {
				t.Fatalf("round-trip mismatch for %s", tc.name)
			}
		})
	}
}

func TestCodecRejectsInvalidRelayMessagesBothDirections(t *testing.T) {
	c := Codec{}

	// Marshal refusals: empty envelopes, nil pointers, invalid fields, size limits, unknown fields.
	var nilReq *relayv1.FetchStateRequest
	var nilResp *relayv1.FetchStateResponse
	badHello := validHello()
	badHello.RelayId = "INVALID"
	badProof := &relayv1.RelayProof{Signature: []byte{1, 2, 3}}
	badChallenge := validChallenge()
	badChallenge.Nonce = []byte{1, 2}
	badState := validState()
	badState.Revision = 0
	oversizedState := &relayv1.RelayState{
		Revision:            1,
		ControllerTimeUnixS: testTimeUnix,
		Blocks:              make([]*relayv1.RelayBlock, MaxBlockEntries+1),
	}
	for i := range oversizedState.Blocks {
		oversizedState.Blocks[i] = &relayv1.RelayBlock{
			NetworkId:          testNetworkID,
			NodeId:             testUUID(i + 1),
			RevokedBeforeUnixS: testTimeUnix,
		}
	}
	reqWithUnknown := wrapHello(validHello())
	var unk []byte
	unk = protowire.AppendTag(unk, 99, protowire.VarintType)
	unk = protowire.AppendVarint(unk, 1)
	reqWithUnknown.ProtoReflect().SetUnknown(unk)

	respWithUnknown := wrapChallenge(validChallenge())
	respWithUnknown.ProtoReflect().SetUnknown(unk)

	for _, tc := range []struct {
		name string
		msg  any
	}{
		{"nil request", nilReq},
		{"nil response", nilResp},
		{"empty request", &relayv1.FetchStateRequest{}},
		{"empty response", &relayv1.FetchStateResponse{}},
		{"bad hello uuid", wrapHello(badHello)},
		{"bad proof sig", wrapProof(badProof)},
		{"bad challenge nonce", wrapChallenge(badChallenge)},
		{"state zero revision", wrapState(badState)},
		{"state too many blocks", wrapState(oversizedState)},
		{"request outer unknown field", reqWithUnknown},
		{"response outer unknown field", respWithUnknown},
		{"hello inner nil", &relayv1.FetchStateRequest{Payload: &relayv1.FetchStateRequest_Hello{}}},
		{"proof inner nil", &relayv1.FetchStateRequest{Payload: &relayv1.FetchStateRequest_Proof{}}},
		{"challenge inner nil", &relayv1.FetchStateResponse{Payload: &relayv1.FetchStateResponse_Challenge{}}},
		{"state inner nil", &relayv1.FetchStateResponse{Payload: &relayv1.FetchStateResponse_State{}}},
		{"non-proto type", "not a proto"},
	} {
		t.Run("marshal_"+tc.name, func(t *testing.T) {
			if _, err := c.Marshal(tc.msg); err == nil {
				t.Fatalf("Marshal(%s): expected error, got nil", tc.name)
			}
		})
	}

	// Unmarshal refusals: oversized, wrong direction, unknown fields, both oneofs set,
	// nil target, and target reset on error.
	helloBytes := mustMarshal(t, wrapHello(validHello()))
	proofBytes := mustMarshal(t, wrapProof(validProof()))
	challengeBytes := mustMarshal(t, wrapChallenge(validChallenge()))
	stateBytes := mustMarshal(t, wrapState(validState()))

	bothReq := append(append([]byte(nil), helloBytes...), proofBytes...)
	bothResp := append(append([]byte(nil), challengeBytes...), stateBytes...)
	overChallenge := append(append([]byte(nil), challengeBytes...), bytes.Repeat([]byte{0}, MaxChallengeMessageBytes)...)

	var badTag []byte
	badTag = protowire.AppendTag(badTag, 3, protowire.VarintType)
	badTag = protowire.AppendVarint(badTag, 1)

	for _, tc := range []struct {
		name   string
		data   []byte
		target func() any
		want   error
	}{
		{"req empty", nil, func() any { return &relayv1.FetchStateRequest{} }, ErrMalformedMessage},
		{"resp empty", nil, func() any { return &relayv1.FetchStateResponse{} }, ErrMalformedMessage},
		{"req oversized", make([]byte, MaxHelloMessageBytes+1), func() any { return &relayv1.FetchStateRequest{} }, ErrMessageTooLarge},
		{"resp oversized", make([]byte, MaxStateMessageBytes+1), func() any { return &relayv1.FetchStateResponse{} }, ErrMessageTooLarge},
		{"challenge oversized", overChallenge, func() any { return &relayv1.FetchStateResponse{} }, ErrMessageTooLarge},
		{"req gets challenge", challengeBytes, func() any { return &relayv1.FetchStateRequest{} }, ErrInvalidField},
		{"req gets state", stateBytes, func() any { return &relayv1.FetchStateRequest{} }, ErrMalformedMessage},
		{"resp gets hello", helloBytes, func() any { return &relayv1.FetchStateResponse{} }, ErrInvalidField},
		{"resp gets proof", proofBytes, func() any { return &relayv1.FetchStateResponse{} }, ErrMalformedMessage},
		{"req both hello and proof", bothReq, func() any { return &relayv1.FetchStateRequest{} }, ErrMalformedMessage},
		{"resp both challenge and state", bothResp, func() any { return &relayv1.FetchStateResponse{} }, ErrMalformedMessage},
		{"req unknown field tag", badTag, func() any { return &relayv1.FetchStateRequest{} }, ErrMalformedMessage},
		{"resp unknown field tag", badTag, func() any { return &relayv1.FetchStateResponse{} }, ErrMalformedMessage},
		{"req unknown outer tail", append(append([]byte(nil), helloBytes...), unk...), func() any { return &relayv1.FetchStateRequest{} }, ErrMalformedMessage},
		{"resp unknown outer tail", append(append([]byte(nil), stateBytes...), unk...), func() any { return &relayv1.FetchStateResponse{} }, ErrMalformedMessage},
		{"req nil target", helloBytes, func() any { var p *relayv1.FetchStateRequest; return p }, ErrMalformedMessage},
		{"resp nil target", challengeBytes, func() any { var p *relayv1.FetchStateResponse; return p }, ErrMalformedMessage},
		{"req invalid hello", mustMarshal(t, wrapHello(badHello)), func() any { return &relayv1.FetchStateRequest{} }, ErrInvalidField},
		{"resp invalid state rev 0", mustMarshal(t, wrapState(badState)), func() any { return &relayv1.FetchStateResponse{} }, ErrInvalidState},
	} {
		t.Run("unmarshal_"+tc.name, func(t *testing.T) {
			target := tc.target()
			// Pre-populate valid target to ensure failed Unmarshal clears it.
			switch dst := target.(type) {
			case *relayv1.FetchStateRequest:
				if dst != nil {
					dst.Payload = &relayv1.FetchStateRequest_Hello{Hello: validHello()}
				}
			case *relayv1.FetchStateResponse:
				if dst != nil {
					dst.Payload = &relayv1.FetchStateResponse_Challenge{Challenge: validChallenge()}
				}
			}
			err := c.Unmarshal(mem.BufferSlice{mem.SliceBuffer(tc.data)}, target)
			if err == nil {
				t.Fatalf("Unmarshal(%s): expected error, got nil", tc.name)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Unmarshal(%s): err = %v, want %v", tc.name, err, tc.want)
			}
			switch dst := target.(type) {
			case *relayv1.FetchStateRequest:
				if dst != nil && dst.Payload != nil {
					t.Fatalf("Unmarshal(%s) did not reset request target on error", tc.name)
				}
			case *relayv1.FetchStateResponse:
				if dst != nil && dst.Payload != nil {
					t.Fatalf("Unmarshal(%s) did not reset response target on error", tc.name)
				}
			}
		})
	}
}

func TestCodecDelegatesOtherTypesToControlBoundedCodec(t *testing.T) {
	c := Codec{}
	bounded := controlproto.BoundedCodec{}

	ctrlMsg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Keepalive{
			Keepalive: &controlv1.Keepalive{},
		},
	}
	gotBufs, err := c.Marshal(ctrlMsg)
	if err != nil {
		t.Fatalf("Codec.Marshal(ControllerMessage): %v", err)
	}
	wantBufs, err := bounded.Marshal(ctrlMsg)
	if err != nil {
		t.Fatalf("BoundedCodec.Marshal(ControllerMessage): %v", err)
	}
	if !bytes.Equal(gotBufs.Materialize(), wantBufs.Materialize()) {
		t.Fatal("delegated marshal output differs from controlproto.BoundedCodec")
	}

	var decoded controlv1.ControllerMessage
	if err := c.Unmarshal(gotBufs, &decoded); err != nil {
		t.Fatalf("Codec.Unmarshal(ControllerMessage): %v", err)
	}
	if !proto.Equal(&decoded, ctrlMsg) {
		t.Fatal("delegated unmarshal mismatch")
	}

	// Unknown field on a control message must be rejected just like BoundedCodec.
	var unk []byte
	unk = protowire.AppendTag(unk, 99, protowire.VarintType)
	unk = protowire.AppendVarint(unk, 1)
	rawWithUnk := append(wantBufs.Materialize(), unk...)
	var badDecoded controlv1.ControllerMessage
	err = c.Unmarshal(mem.BufferSlice{mem.SliceBuffer(rawWithUnk)}, &badDecoded)
	if !errors.Is(err, controlproto.ErrMalformedMessage) {
		t.Fatalf("Codec.Unmarshal(control unknown) err = %v, want controlproto.ErrMalformedMessage", err)
	}

	// Non-relay, non-control proto (e.g. direct RelayHello) delegates to BoundedCodec too.
	hello := validHello()
	hBufs, err := c.Marshal(hello)
	if err != nil {
		t.Fatalf("Codec.Marshal(RelayHello): %v", err)
	}
	var hGot relayv1.RelayHello
	if err := c.Unmarshal(hBufs, &hGot); err != nil {
		t.Fatalf("Codec.Unmarshal(RelayHello): %v", err)
	}
	if !proto.Equal(&hGot, hello) {
		t.Fatal("delegated RelayHello round-trip mismatch")
	}

	// Overlong controller_id in RelayChallenge fails on Unmarshal (boundary check).
	overCh := validChallenge()
	overCh.ControllerId = strings.Repeat("x", MaxControllerIDBytes+1)
	if _, err := c.Marshal(wrapChallenge(overCh)); err == nil {
		t.Fatal("expected Marshal to reject overlong controller_id")
	}

	// Exact max positive int64 revision round-trips through Codec.
	maxRev := &relayv1.RelayState{Revision: math.MaxUint64, ControllerTimeUnixS: math.MaxInt64}
	sBufs, err := c.Marshal(wrapState(maxRev))
	if err != nil {
		t.Fatalf("Marshal(maxRev): %v", err)
	}
	var sGot relayv1.FetchStateResponse
	if err := c.Unmarshal(sBufs, &sGot); err != nil {
		t.Fatalf("Unmarshal(maxRev): %v", err)
	}
	if !proto.Equal(sGot.GetState(), maxRev) {
		t.Fatal("maxRev round-trip mismatch")
	}
}

func FuzzCodecUnmarshalFetchStateRequest(f *testing.F) {
	f.Add(mustMarshal(f, wrapHello(validHello())))
	f.Add(mustMarshal(f, wrapProof(validProof())))
	f.Add([]byte{})
	f.Add([]byte{0x0a, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		c := Codec{}
		var req relayv1.FetchStateRequest
		err := c.Unmarshal(mem.BufferSlice{mem.SliceBuffer(data)}, &req)
		if err != nil {
			if req.Payload != nil {
				t.Fatal("non-nil payload left after failed request Unmarshal")
			}
			return
		}
		out, err := c.Marshal(&req)
		if err != nil {
			t.Fatalf("Marshal after accepted Unmarshal failed: %v", err)
		}
		var req2 relayv1.FetchStateRequest
		if err := c.Unmarshal(out, &req2); err != nil {
			t.Fatalf("second Unmarshal failed: %v", err)
		}
		if !proto.Equal(&req, &req2) {
			t.Fatal("request codec round-trip mismatch")
		}
	})
}

func FuzzCodecUnmarshalFetchStateResponse(f *testing.F) {
	f.Add(mustMarshal(f, wrapChallenge(validChallenge())))
	f.Add(mustMarshal(f, wrapState(validState())))
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		c := Codec{}
		var resp relayv1.FetchStateResponse
		err := c.Unmarshal(mem.BufferSlice{mem.SliceBuffer(data)}, &resp)
		if err != nil {
			if resp.Payload != nil {
				t.Fatal("non-nil payload left after failed response Unmarshal")
			}
			return
		}
		out, err := c.Marshal(&resp)
		if err != nil {
			t.Fatalf("Marshal after accepted Unmarshal failed: %v", err)
		}
		var resp2 relayv1.FetchStateResponse
		if err := c.Unmarshal(out, &resp2); err != nil {
			t.Fatalf("second Unmarshal failed: %v", err)
		}
		if !proto.Equal(&resp, &resp2) {
			t.Fatal("response codec round-trip mismatch")
		}
	})
}
