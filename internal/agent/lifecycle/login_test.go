package lifecycle

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type loginFakeRuntime struct {
	fakeRuntime
	loginCalls int
	newCode    bool
}

func (r *loginFakeRuntime) UpLogin(_ context.Context, url, network string, newCode bool) error {
	r.loginCalls++
	r.url, r.network, r.newCode = url, network, newCode
	return r.err
}

func TestUpLogin_ValidationRefusesInvalidCombinations(t *testing.T) {
	rt := &loginFakeRuntime{}
	h, err := New(Dependencies{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []localapi.UpRequest{
		{Login: true, PreauthKey: "synthetic"},
		{NewCode: true},
		{Login: true, AbandonPending: true},
	} {
		resp, err := h.Handle(context.Background(), request("up", req))
		if err != nil {
			t.Fatal(err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" {
			t.Fatalf("req %+v = %+v, want INVALID_ARGUMENT", req, resp)
		}
	}
	if rt.loginCalls != 0 || rt.upCalls != 0 {
		t.Fatal("invalid login request reached runtime")
	}
}

func TestUpLogin_ReturnsPendingResult(t *testing.T) {
	const fp = "0123-4567-89ab-cdef-0123-4567-89ab-cdef"
	rt := &loginFakeRuntime{}
	rt.err = &agentruntime.PendingError{
		Reason:             "login",
		UserCode:           "ABCD-EFGH",
		LoginOrigin:        "https://controller.example",
		MachineFingerprint: fp,
		ExpiresAtUnix:      1800000000,
	}
	h, err := New(Dependencies{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{
		NetworkID: "11111111-1111-4111-8111-111111111111",
		Login:     true,
		NewCode:   true,
	}))
	if err != nil || !resp.OK {
		t.Fatalf("resp = %+v err = %v", resp, err)
	}
	if rt.loginCalls != 1 || !rt.newCode {
		t.Fatalf("loginCalls=%d newCode=%t", rt.loginCalls, rt.newCode)
	}
	got := payload(t, resp)
	if got["state"] != "pending" {
		t.Fatalf("state = %v", got["state"])
	}
	p, ok := got["pending"].(map[string]any)
	if !ok || p["reason"] != "login" || p["user_code"] != "ABCD-EFGH" || p["login_origin"] != "https://controller.example" || p["machine_fingerprint"] != fp || p["expires_at_unix"] != float64(1800000000) {
		t.Fatalf("pending = %v", got["pending"])
	}
}

func TestUpLogin_InvalidReasonDoesNotLeakCode(t *testing.T) {
	rt := &loginFakeRuntime{}
	rt.err = &agentruntime.PendingError{Reason: "bogus", UserCode: "WXYZ-2345"}
	h, err := New(Dependencies{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Login: true}))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(resp)
	if resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" || strings.Contains(string(encoded), "WXYZ-2345") {
		t.Fatalf("unexpected response: %s", encoded)
	}
}

func TestUpLogin_UnsupportedRuntimeReturnsUnimplemented(t *testing.T) {
	h, err := New(Dependencies{Runtime: &fakeRuntime{}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Login: true}))
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "UNIMPLEMENTED" {
		t.Fatalf("resp = %+v err = %v", resp, err)
	}
}
