package control

import (
	"errors"
	"testing"

	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func exitAnswer(accepted bool) *controlv1.ControllerMessage {
	return &controlv1.ControllerMessage{Payload: &controlv1.ControllerMessage_SetExitOfferResponse{SetExitOfferResponse: &controlv1.SetExitOfferResponse{Accepted: accepted}}}
}

func TestAB19_ExitOfferOnProtocol16(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		answers := make(chan OfferAnswer, 2)
		requests := make(chan *controlv1.SetExitOfferRequest, 1)
		startOfferClient(t, 6, nil, &ExitConfig{IPv4: true, OnAnswer: func(a OfferAnswer) { answers <- a }}, func(stream controllerStream) error {
			msg, err := stream.Recv()
			if err != nil {
				return err
			}
			requests <- msg.GetSetExitOffer()
			if err := stream.Send(exitAnswer(accepted)); err != nil {
				return err
			}
			_, err = stream.Recv()
			return err
		})
		if req := receive(t, requests, "exit offer"); !req.GetIpv4() || req.GetIpv6() {
			t.Fatalf("offer %+v", req)
		}
		want := OfferRefused
		if accepted {
			want = OfferAccepted
		}
		if got := receive(t, answers, "answer"); got != want {
			t.Fatalf("answer %v, want %v", got, want)
		}
	}

	answers := make(chan OfferAnswer, 1)
	startOfferClient(t, 5, nil, &ExitConfig{IPv4: true, OnAnswer: func(a OfferAnswer) { answers <- a }}, func(stream controllerStream) error {
		_, err := stream.Recv()
		return err
	})
	if got := receive(t, answers, "answer on 1.5"); got != OfferUnsupported {
		t.Fatalf("answer %v on protocol 1.5", got)
	}

	done := startOfferClient(t, 6, nil, nil, func(stream controllerStream) error {
		if err := stream.Send(exitAnswer(true)); err != nil {
			return err
		}
		<-stream.Context().Done()
		return nil
	})
	if err := receive(t, done, "stream to end"); !errors.Is(err, errUnexpectedOfferAnswer) {
		t.Fatalf("stream ended with %v", err)
	}
}
