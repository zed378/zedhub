package lifecycle

import (
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// AB-04/AB-20: direct handler calls must reject the same ambiguous JSON as the
// socket codec before dispatching any operation.
func TestAB04_LocalPayloadStrictBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, method, raw string
	}{
		{"duplicate-target", "ping", `{"target":"first","target":"second"}`},
		{"escaped-duplicate-count", "ping", `{"target":"peer","count":1,"\u0063ount":2}`},
		{"invalid-utf8", "ping", "{\"target\":\"\xff\"}"},
		{"lone-high-surrogate", "ping", `{"target":"\ud800"}`},
		{"lone-low-surrogate", "ping", `{"target":"\udfff"}`},
		{"trailing-object", "down", `{} {}`},
		{"unknown-field", "down", `{"unknown":true}`},
		{"duplicate-field", "down", `{"unknown":1,"unknown":2}`},
		{"oversized", "down", "{" + strings.Repeat(" ", localapi.MaxRequestBytes) + "}"},
		{"trailing-object", "status", `{} {}`},
		{"unknown-field", "status", `{"unknown":true}`},
		{"invalid-utf8-field", "status", "{\"\xff\":true}"},
	} {
		t.Run(tc.method+"/"+tc.name, func(t *testing.T) {
			r := &fakeRuntime{}
			h, err := New(Dependencies{Runtime: r, Status: fakeStatus{value: Status{State: "down"}}})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), localapi.Request{
				Version: localapi.ProtocolVersion, Method: tc.method, Payload: []byte(tc.raw),
			})
			if err != nil || resp.OK || resp.Error == nil {
				t.Fatalf("malformed payload: response=%+v err=%v", resp, err)
			}
			if resp.Error.Code != "INVALID_ARGUMENT" {
				t.Fatalf("malformed payload code = %s, want INVALID_ARGUMENT", resp.Error.Code)
			}
			if r.downCalls != 0 {
				t.Fatal("invalid payload reached runtime")
			}
		})
	}
}

func TestLocalEmptyPayloadDefaultsPreserved(t *testing.T) {
	for _, method := range []string{"down", "status"} {
		for _, raw := range []string{"", "{}", " {} \n"} {
			t.Run(method+"/"+raw, func(t *testing.T) {
				r := &fakeRuntime{}
				h, err := New(Dependencies{Runtime: r, Status: fakeStatus{value: Status{State: "down"}}})
				if err != nil {
					t.Fatal(err)
				}
				resp, err := h.Handle(context.Background(), localapi.Request{
					Version: localapi.ProtocolVersion, Method: method, Payload: []byte(raw),
				})
				if err != nil || !resp.OK {
					t.Fatalf("empty payload rejected: %+v %v", resp, err)
				}
			})
		}
	}
}
