package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

type abandonRuntime struct {
	calls  []string
	err    error
	cancel context.CancelFunc
}

func (r *abandonRuntime) AbandonPending(context.Context) error {
	r.calls = append(r.calls, "abandon")
	if r.cancel != nil {
		r.cancel()
	}
	return r.err
}
func (r *abandonRuntime) Up(context.Context, string, string, string) error {
	r.calls = append(r.calls, "up")
	return nil
}
func (*abandonRuntime) Down(context.Context) error { return nil }

type abandonError string

func (e abandonError) Error() string          { return "SYNTHETIC_SECRET_abandon" }
func (e abandonError) LocalErrorCode() string { return string(e) }

func TestAB21_AbandonBeforeUpAndFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		cancel bool
		code   string
		calls  []string
	}{
		{name: "new enrollment", calls: []string{"abandon", "up"}},
		{name: "enrolled", err: abandonError("INVALID_ARGUMENT"), code: "INVALID_ARGUMENT", calls: []string{"abandon"}},
		{name: "busy", err: abandonError("BUSY"), code: "BUSY", calls: []string{"abandon"}},
		{name: "dependency failure", err: errors.New("SYNTHETIC_SECRET_abandon"), code: "INTERNAL", calls: []string{"abandon"}},
		{name: "cancelled after abandon", cancel: true, code: "TIMEOUT", calls: []string{"abandon"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runtime := &abandonRuntime{err: tc.err}
			if tc.cancel {
				runtime.cancel = cancel
			}
			h, err := New(Dependencies{Runtime: runtime})
			if err != nil {
				t.Fatal(err)
			}
			raw := json.RawMessage(`{"abandon_pending":true,"preauth_key":"SYNTHETIC_SECRET_input"}`)
			resp, err := h.Handle(ctx, localapi.Request{Version: 1, Method: "up", Payload: raw})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(runtime.calls, tc.calls) {
				t.Fatalf("calls=%v want=%v", runtime.calls, tc.calls)
			}
			if tc.code == "" {
				if !resp.OK || resp.Error != nil {
					t.Fatal("up refused")
				}
			} else if resp.OK || resp.Error == nil || resp.Error.Code != tc.code {
				t.Fatalf("wrong failure category: %+v", resp.Error)
			}
			encoded, err := json.Marshal(resp)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "SYNTHETIC_SECRET") {
				t.Fatal("response leaked input or dependency error")
			}
			for _, b := range raw {
				if b != 0 {
					t.Fatal("borrowed payload not wiped")
				}
			}
		})
	}
}

func TestAB20_AbandonUnsupportedAndMissingKeyRefused(t *testing.T) {
	legacy := &fakeRuntime{}
	h, err := New(Dependencies{Runtime: legacy})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", map[string]any{"abandon_pending": true, "preauth_key": "synthetic"}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" || legacy.upCalls != 0 {
		t.Fatal("unsupported abandonment did not fail closed")
	}
	runtime := &abandonRuntime{}
	h, err = New(Dependencies{Runtime: runtime})
	if err != nil {
		t.Fatal(err)
	}
	resp, err = h.Handle(context.Background(), request("up", map[string]any{"abandon_pending": true}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" || len(runtime.calls) != 0 {
		t.Fatal("missing credential mutated pending state")
	}
	resp, err = h.Handle(context.Background(), request("up", map[string]any{"abandon_pending": false}))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Error != nil || !reflect.DeepEqual(runtime.calls, []string{"up"}) {
		t.Fatal("ordinary up changed")
	}
}
