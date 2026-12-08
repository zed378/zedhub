package lifecycle

import (
	"context"
	"fmt"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// AB-04/AB-20: a direct dispatch must not reinterpret an unsupported envelope
// as v1 and execute its state-changing payload (P1-11).
func TestAB04_AB20_LocalUnsupportedVersionCannotStopOverlay(t *testing.T) {
	for _, version := range []uint32{0, 2, ^uint32(0)} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			r := &fakeRuntime{}
			h, err := New(Dependencies{Runtime: r})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), localapi.Request{
				Version: version, Method: "down", Payload: []byte(`{}`),
			})
			if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" {
				t.Errorf("unsupported version was not refused: ok=%v error=%v handlerErr=%v", resp.OK, resp.Error, err)
			}
			if r.downCalls != 0 {
				t.Errorf("unsupported version stopped overlay: Down calls=%d", r.downCalls)
			}
			resp, err = h.Handle(context.Background(), localapi.Request{
				Version: localapi.ProtocolVersion, Method: "down", Payload: []byte(`{}`),
			})
			if err != nil || !resp.OK || r.downCalls != 1 {
				t.Errorf("supported version did not stop overlay exactly once: ok=%v calls=%d err=%v", resp.OK, r.downCalls, err)
			}
		})
	}
}
