package abuse

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	agentctl "github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// AB-04/ADR-139: a keepalive cannot smuggle unknown authority or exceed framing bounds.
func TestAB26_ControlKeepalive_EmptyPayloadAndWrapperBounds(t *testing.T) {
	valid, err := proto.Marshal(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}})
	if err != nil {
		t.Fatal(err)
	}
	if msg, err := controlproto.DecodeControllerMessage(valid); err != nil || msg.GetKeepalive() == nil {
		t.Fatal("empty keepalive rejected")
	}
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
	nested := protowire.AppendBytes(protowire.AppendTag(nil, 6, protowire.BytesType), unknown)
	for name, raw := range map[string][]byte{
		"unknown_payload": nested,
		"unknown_wrapper": append(append([]byte(nil), valid...), unknown...),
		"truncated":       {0x32, 0x02, 0x08},
		"oversized":       bytes.Repeat([]byte{0}, controlproto.MaxControlMessageBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := controlproto.DecodeControllerMessage(raw); err == nil {
				t.Fatal("hostile keepalive accepted")
			} else if name == "oversized" && !errors.Is(err, controlproto.ErrMessageTooLarge) {
				t.Fatal("oversized wrapper did not hit size limit")
			}
		})
	}
}

// ADR-139: real agent receive handling must close before delivering authority
// after an early keepalive or the seventh keepalive in a rolling minute.
func TestAB26_ControlKeepalive_AgentRateCapAndOrdering(t *testing.T) {
	for _, early := range []bool{false, true} {
		name := "seventh_message"
		if early {
			name = "before_snapshot"
		}
		t.Run(name, func(t *testing.T) {
			pki := newSyntheticPKI(t, "controller.test")
			flow := &compatKeepaliveFlow{subscribed: make(chan bool, 1)}
			addr := startCompatServiceServer(t, pki, &compatLegacyServer{flow: flow, script: func(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
				if !early {
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 1)}}); err != nil {
						return err
					}
				}
				count := 7
				if early {
					count = 1
				}
				for i := 0; i < count; i++ {
					if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}}}); err != nil {
						return err
					}
				}
				if err := stream.Send(&controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_Netmap{Netmap: makeValidSnapshot(abCtrlNetUUID, abCtrlNodeUUID, 2)}}); err != nil {
					return err
				}
				<-stream.Context().Done()
				return stream.Context().Err()
			}})
			handler := &mockAgentNetmap{ch: make(chan *controlv1.NetmapEnvelope, 3)}
			client, err := agentctl.NewClient(agentctl.ClientConfig{ControllerURL: "https://" + addr, RootCAs: pki.caPool,
				Authenticator: newMockAgentAuth(t, abCtrlNetUUID, abCtrlNodeUUID), NetmapHandler: handler})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := client.DialAndRunOnce(ctx); err == nil || ctx.Err() != nil {
				t.Fatal("protocol violation did not promptly close stream")
			}
			want := 1
			if early {
				want = 0
			}
			if len(handler.ch) != want {
				t.Fatalf("delivered %d netmaps after hostile keepalive, want %d", len(handler.ch), want)
			}
		})
	}
}
