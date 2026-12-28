package transport

import (
	"bytes"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
)

func exitMessage(ipv4, ipv6 bool) *controlv1.AgentMessage {
	return &controlv1.AgentMessage{Payload: &controlv1.AgentMessage_SetExitOffer{
		SetExitOffer: &controlv1.SetExitOfferRequest{Ipv4: ipv4, Ipv6: ipv6},
	}}
}

// AB-19: the offer belongs to the node of the session, and a refusal keeps the
// stream open.
func TestAB19_ExitOfferAnswersKeepStreamOpen(t *testing.T) {
	const canary = "synthetic store failure"
	routes := &stubRoutes{seen: make(chan store.ID, 3), exit: func(ipv4, ipv6 bool) error {
		if ipv4 && ipv6 {
			return errors.New(canary)
		}
		return nil
	}}
	h := newRoutesHarness(t, routes)
	stream := h.subscribe(p11NodeID, 6)
	for _, tc := range []struct{ ipv4, ipv6, want bool }{{true, false, true}, {true, true, false}, {false, false, true}} {
		resp := exchange(t, stream, exitMessage(tc.ipv4, tc.ipv6)).GetSetExitOfferResponse()
		if resp == nil || resp.GetAccepted() != tc.want {
			t.Fatalf("%+v: answer %v", tc, resp)
		}
		if node := <-routes.seen; node.String() != p11NodeID {
			t.Fatalf("stored for %s, want the authenticated node", node)
		}
	}
	if bytes.Contains(h.logs.Bytes(), []byte(canary)) {
		t.Fatal("the store error reached the log")
	}

	stream = newRoutesHarness(t, nil).subscribe(p11NodeID, 6)
	if resp := exchange(t, stream, exitMessage(true, false)).GetSetExitOfferResponse(); resp == nil || resp.GetAccepted() {
		t.Fatalf("answer without a service = %v", resp)
	}
}

func TestAB04_ExitOfferLimits(t *testing.T) {
	routes := &stubRoutes{seen: make(chan store.ID, 16), exit: func(bool, bool) error { return nil }}
	stream := newRoutesHarness(t, routes).subscribe(p11NodeID, 5)
	if err := stream.Send(exitMessage(true, false)); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, stream, codes.InvalidArgument)
	if len(routes.seen) != 0 {
		t.Fatal("an offer of an older protocol was stored")
	}
	stream = newRoutesHarness(t, routes).subscribe(p11NodeID, 6)
	for range discoKeysPerWindow {
		exchange(t, stream, exitMessage(true, false))
	}
	if err := stream.Send(exitMessage(true, false)); err != nil {
		t.Fatal(err)
	}
	wantClosed(t, stream, codes.ResourceExhausted)
}
