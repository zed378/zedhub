package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

type codedError string

func (e codedError) Error() string          { return "SYNTHETIC_EXIT_CAUSE" }
func (e codedError) LocalErrorCode() string { return string(e) }

type fakeExits struct {
	calls  []string
	err    error
	chosen bool
}

func (f *fakeExits) ListExits() localapi.ExitResult {
	return localapi.ExitResult{Exits: []localapi.ExitNode{{NodeID: "n", Name: "berlin", Families: []string{"ipv4"}}}}
}
func (f *fakeExits) SelectExit(_ context.Context, r localapi.ExitRequest) error {
	f.calls = append(f.calls, "set "+r.Node)
	return f.err
}
func (f *fakeExits) ClearExit(context.Context) error {
	f.calls = append(f.calls, "clear")
	return f.err
}
func (f *fakeExits) ExitChosen() bool { return f.chosen }

type downOnly struct{ Runtime }

func (downOnly) Down(context.Context) error { return nil }

func TestExitDispatch(t *testing.T) {
	call := func(deps Dependencies, method, payload string) localapi.Response {
		t.Helper()
		h, err := New(deps)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), localapi.Request{Version: localapi.ProtocolVersion, Method: method, Payload: json.RawMessage(payload)})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	exits := &fakeExits{chosen: true}
	for _, payload := range []string{`{"action":"list"}`, `{"action":"set","node":"berlin"}`, `{"action":"clear"}`} {
		if resp := call(Dependencies{Exits: exits}, "exit", payload); !resp.OK || !strings.Contains(string(resp.Payload), "berlin") {
			t.Errorf("%s: %+v", payload, resp)
		}
	}
	if len(exits.calls) != 2 || exits.calls[0] != "set berlin" || exits.calls[1] != "clear" {
		t.Errorf("calls %v", exits.calls)
	}
	if resp := call(Dependencies{}, "exit", `{"action":"list"}`); resp.OK || resp.Error.Code != localapi.CodeUnimplemented {
		t.Errorf("without exits: %+v", resp)
	}
	for err, want := range map[error]string{
		codedError(localapi.CodeDNSRequired): localapi.CodeDNSRequired, codedError(localapi.CodeExitOffered): localapi.CodeExitOffered,
		codedError(localapi.CodeDNSNotManaged): localapi.CodeDNSNotManaged, codedError("OTHER"): "INTERNAL", errors.New("x"): "INTERNAL",
	} {
		exits.err = err
		resp := call(Dependencies{Exits: exits}, "exit", `{"action":"clear"}`)
		if resp.OK || resp.Error.Code != want || strings.Contains(resp.Error.Message, "SYNTHETIC") {
			t.Errorf("%v: %+v", err, resp.Error)
		}
	}
	if resp := call(Dependencies{Runtime: downOnly{}, Exits: exits}, "down", `{}`); !strings.Contains(string(resp.Payload), `"exitSelected":true`) {
		t.Errorf("down hides that traffic stays blocked: %s", resp.Payload)
	}
}
