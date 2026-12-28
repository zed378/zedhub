package lifecycle

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

type reauthFakeRuntime struct {
	fakeRuntime
	reauthCalls int
	reauthReq   localapi.ReauthRequest
}

func (r *reauthFakeRuntime) Reauth(_ context.Context, req localapi.ReauthRequest) error {
	r.reauthCalls++
	r.reauthReq = req
	return r.err
}

type reauthCodedError struct{ code, msg string }

func (e reauthCodedError) Error() string          { return e.msg }
func (e reauthCodedError) LocalErrorCode() string { return e.code }

func TestReauth_ValidationRefusesInvalidCombinations(t *testing.T) {
	const key = "SYNTHETIC_KEY_FOR_EXCLUSION"
	rt := &reauthFakeRuntime{}
	h, err := New(Dependencies{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range []localapi.UpRequest{
		{Reauth: true},
		{Reauth: true, NewCode: true},
		{Reauth: true, PreauthKey: key, NewCode: true},
		{Reauth: true, Login: true, PreauthKey: key},
		{Reauth: true, RotateKey: true},
		{Reauth: true, Login: true, ControllerURL: "https://controller.example"},
		{Reauth: true, Login: true, NetworkID: "11111111-1111-4111-8111-111111111111"},
		{Reauth: true, Login: true, AbandonPending: true},
		{Reauth: true, PreauthKey: key, NetworkID: "11111111-1111-4111-8111-111111111111"},
		{RotateKey: true, Login: true},
		{RotateKey: true, PreauthKey: key},
		{RotateKey: true, ControllerURL: "https://controller.example"},
		{RotateKey: true, NetworkID: "11111111-1111-4111-8111-111111111111"},
		{RotateKey: true, AbandonPending: true},
	} {
		req := request("up", up)
		resp, err := h.Handle(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(resp)
		if resp.OK || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" || strings.Contains(string(encoded), key) {
			t.Fatalf("req %+v = %s, want INVALID_ARGUMENT without key", up, encoded)
		}
		for _, b := range req.Payload {
			if b != 0 {
				t.Fatalf("req %+v did not clear payload bytes", up)
			}
		}
	}
	if rt.reauthCalls != 0 || rt.upCalls != 0 {
		t.Fatal("invalid reauth request reached runtime")
	}
}

func TestReauth_ForwardsAndReturnsRestarting(t *testing.T) {
	t.Run("login-no-status", func(t *testing.T) {
		rt := &reauthFakeRuntime{}
		h, err := New(Dependencies{Runtime: rt})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Reauth: true, Login: true, NewCode: true}))
		if err != nil || !resp.OK {
			t.Fatalf("resp=%+v err=%v", resp, err)
		}
		if rt.reauthCalls != 1 || rt.upCalls != 0 || !rt.reauthReq.Login || !rt.reauthReq.NewCode || rt.reauthReq.RotateOnly || rt.reauthReq.PreauthKey != "" {
			t.Fatalf("unexpected call: calls=%d up=%d req=%+v", rt.reauthCalls, rt.upCalls, rt.reauthReq)
		}
		got := payload(t, resp)
		if got["state"] != "connecting" || got["restarting"] != true {
			t.Fatalf("payload=%v", got)
		}
	})

	t.Run("preauth-key-with-status-and-wipe", func(t *testing.T) {
		const key = "SYNTHETIC_PREAUTH_KEY"
		rt := &reauthFakeRuntime{}
		h, err := New(Dependencies{
			Runtime: rt,
			Status: fakeStatus{value: Status{
				State:     "connected",
				NodeID:    "22222222-2222-4222-8222-222222222222",
				NetworkID: "11111111-1111-4111-8111-111111111111",
				Addresses: []string{"100.64.0.1/32"},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := request("up", localapi.UpRequest{Reauth: true, PreauthKey: key})
		resp, err := h.Handle(context.Background(), req)
		if err != nil || !resp.OK {
			t.Fatalf("resp=%+v err=%v", resp, err)
		}
		if rt.reauthCalls != 1 || rt.reauthReq.PreauthKey != key || rt.reauthReq.Login || rt.reauthReq.RotateOnly {
			t.Fatalf("unexpected call: calls=%d", rt.reauthCalls)
		}
		for _, b := range req.Payload {
			if b != 0 {
				t.Fatal("payload bytes were not cleared")
			}
		}
		got := payload(t, resp)
		if got["state"] != "connecting" || got["restarting"] != true {
			t.Fatalf("payload=%v", got)
		}
		if strings.Contains(string(resp.Payload), key) {
			t.Fatal("response leaked pre-auth key")
		}
	})

	t.Run("rotate-key-returns-immediately-while-connecting", func(t *testing.T) {
		rt := &reauthFakeRuntime{}
		h, err := New(Dependencies{
			Runtime: rt,
			Status:  fakeStatus{value: Status{State: "connecting"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{RotateKey: true}))
		if err != nil || !resp.OK {
			t.Fatalf("resp=%+v err=%v", resp, err)
		}
		if rt.reauthCalls != 1 || !rt.reauthReq.RotateOnly || rt.reauthReq.Login || rt.reauthReq.PreauthKey != "" {
			t.Fatalf("unexpected call: calls=%d req=%+v", rt.reauthCalls, rt.reauthReq)
		}
		got := payload(t, resp)
		if got["state"] != "connecting" || got["restarting"] != true {
			t.Fatalf("payload=%v", got)
		}
	})

	t.Run("plain-up-omits-restarting", func(t *testing.T) {
		h, err := New(Dependencies{Runtime: &reauthFakeRuntime{}})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{PreauthKey: "synthetic"}))
		if err != nil || !resp.OK {
			t.Fatalf("resp=%+v err=%v", resp, err)
		}
		if _, present := payload(t, resp)["restarting"]; present {
			t.Fatalf("plain up included restarting: %s", resp.Payload)
		}
	})
}

// The restart after an accepted key can end the request before it is answered.
func TestReauth_AcceptedKeyIsASuccessAfterTheProcessContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &cancelingReauthRuntime{cancel: cancel}
	h, err := New(Dependencies{Runtime: rt, Status: fakeStatus{value: Status{State: "connecting"}}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(ctx, request("up", localapi.UpRequest{RotateKey: true}))
	if err != nil || !resp.OK || payload(t, resp)["restarting"] != true {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
}

type cancelingReauthRuntime struct {
	fakeRuntime
	cancel context.CancelFunc
}

func (r *cancelingReauthRuntime) Reauth(context.Context, localapi.ReauthRequest) error {
	r.cancel()
	return nil
}

func TestReauth_ReturnsPendingAndOmitsRestarting(t *testing.T) {
	const fp = "0123-4567-89ab-cdef-0123-4567-89ab-cdef"
	rt := &reauthFakeRuntime{}
	rt.err = &localapi.PendingError{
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
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Reauth: true, Login: true, NewCode: true}))
	if err != nil || !resp.OK {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	got := payload(t, resp)
	if got["state"] != "pending" {
		t.Fatalf("state=%v", got["state"])
	}
	if _, present := got["restarting"]; present {
		t.Fatalf("pending response included restarting: %s", resp.Payload)
	}
	p, ok := got["pending"].(map[string]any)
	if !ok || p["reason"] != "login" || p["user_code"] != "ABCD-EFGH" || p["login_origin"] != "https://controller.example" || p["machine_fingerprint"] != fp {
		t.Fatalf("pending=%v", got["pending"])
	}
}

func TestReauth_InvalidPendingReasonDoesNotLeakCode(t *testing.T) {
	rt := &reauthFakeRuntime{}
	rt.err = &localapi.PendingError{Reason: "bogus", UserCode: "WXYZ-2345"}
	h, err := New(Dependencies{Runtime: rt})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Reauth: true, Login: true}))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(resp)
	if resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" || strings.Contains(string(encoded), "WXYZ-2345") {
		t.Fatalf("unexpected response: %s", encoded)
	}
}

func TestReauth_UnsupportedRuntimeReturnsUnimplemented(t *testing.T) {
	h, err := New(Dependencies{Runtime: &fakeRuntime{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, up := range []localapi.UpRequest{
		{Reauth: true, Login: true},
		{RotateKey: true},
	} {
		resp, err := h.Handle(context.Background(), request("up", up))
		if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "UNIMPLEMENTED" {
			t.Fatalf("up=%+v resp=%+v err=%v, want UNIMPLEMENTED", up, resp, err)
		}
	}
}

func TestReauth_CodedErrorPassesAndKeyNeverInError(t *testing.T) {
	const key = "SYNTHETIC_SECRET_KEY"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"coded", reauthCodedError{code: "ENROLLMENT_FAILED", msg: "bad " + key}, "ENROLLMENT_FAILED"},
		{"uncoded", errors.New("failed with " + key), "INTERNAL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &reauthFakeRuntime{}
			rt.err = tc.err
			h, err := New(Dependencies{Runtime: rt})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{Reauth: true, PreauthKey: key}))
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(resp)
			if resp.OK || resp.Error == nil || resp.Error.Code != tc.want || strings.Contains(string(encoded), key) {
				t.Fatalf("resp=%s, want %s without key", encoded, tc.want)
			}
		})
	}
}
