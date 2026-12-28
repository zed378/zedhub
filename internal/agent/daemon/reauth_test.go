package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	agentlifecycle "github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

type reauthCodedError struct{ code, msg string }

func (e reauthCodedError) Error() string          { return e.msg }
func (e reauthCodedError) LocalErrorCode() string { return e.code }

func TestSupervisorReauth_ForwardsValidRequests(t *testing.T) {
	var got []localapi.ReauthRequest
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{
		Runtime: &supervisedOverlay{},
		Socket:  socket,
		Reauth: func(_ context.Context, req localapi.ReauthRequest) error {
			got = append(got, req)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	wants := []localapi.ReauthRequest{
		{Login: true, NewCode: true},
		{PreauthKey: "synthetic"},
		{RotateOnly: true},
	}
	for _, req := range wants {
		if err := s.Reauth(context.Background(), req); err != nil {
			t.Fatalf("Reauth(%v) = %v", req, err)
		}
	}
	if len(got) != len(wants) {
		t.Fatalf("got %d calls, want %d", len(got), len(wants))
	}
	for i := range wants {
		if got[i] != wants[i] {
			t.Fatalf("call %d mismatch", i)
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Reauth(context.Background(), localapi.ReauthRequest{RotateOnly: true}), ErrSupervisorStopped) {
		t.Fatal("accepted reauth after stop")
	}
}

func TestSupervisorReauth_PreservesPendingAndCodedErrors(t *testing.T) {
	wantPending := &localapi.PendingError{
		Reason:             "login",
		UserCode:           "ABCD-EFGH",
		LoginOrigin:        "https://controller.example",
		MachineFingerprint: "0123-4567-89ab-cdef-0123-4567-89ab-cdef",
		ExpiresAtUnix:      1800000000,
	}
	wantCoded := reauthCodedError{code: "BUSY", msg: "busy"}
	var ret error = wantPending

	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{
		Runtime: &supervisedOverlay{},
		Socket:  socket,
		Reauth:  func(context.Context, localapi.ReauthRequest) error { return ret },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	err = s.Reauth(context.Background(), localapi.ReauthRequest{Login: true, NewCode: true})
	var gotPending *localapi.PendingError
	if !errors.As(err, &gotPending) || *gotPending != *wantPending {
		t.Fatalf("Reauth pending = %v, want %+v", err, wantPending)
	}

	ret = wantCoded
	err = s.Reauth(context.Background(), localapi.ReauthRequest{RotateOnly: true})
	var coded interface{ LocalErrorCode() string }
	if !errors.As(err, &coded) || coded.LocalErrorCode() != "BUSY" {
		t.Fatalf("Reauth coded = %v, want BUSY", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorReauth_InvalidRequestReturnsInvalidArgument(t *testing.T) {
	const key = "SYNTHETIC_KEY_FOR_INVALID"
	called := false
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{
		Runtime: &supervisedOverlay{},
		Socket:  socket,
		Reauth: func(context.Context, localapi.ReauthRequest) error {
			called = true
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	for _, req := range []localapi.ReauthRequest{
		{},
		{NewCode: true},
		{Login: true, PreauthKey: key},
		{RotateOnly: true, Login: true},
		{RotateOnly: true, PreauthKey: key},
		{PreauthKey: key + strings.Repeat("x", localapi.MaxPreauthKeyBytes)},
	} {
		err := s.Reauth(context.Background(), req)
		var coded interface{ LocalErrorCode() string }
		if !errors.As(err, &coded) || coded.LocalErrorCode() != "INVALID_ARGUMENT" {
			t.Fatalf("Reauth invalid = %v, want INVALID_ARGUMENT", err)
		}
		if strings.Contains(err.Error(), key) {
			t.Fatal("Reauth error leaked pre-auth key")
		}
	}
	if called {
		t.Fatal("invalid request reached Reauth hook")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorReauth_NilHookReturnsUnimplemented(t *testing.T) {
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{Runtime: &supervisedOverlay{}, Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	err = s.Reauth(context.Background(), localapi.ReauthRequest{RotateOnly: true})
	var coded interface{ LocalErrorCode() string }
	if !errors.As(err, &coded) || coded.LocalErrorCode() != "UNIMPLEMENTED" {
		t.Fatalf("nil hook = %v, want UNIMPLEMENTED", err)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestForwardingHandler_ForwardsReauth(t *testing.T) {
	var h ForwardingHandler
	calls := 0
	var got localapi.ReauthRequest
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{
		Runtime: &supervisedOverlay{},
		Socket:  socket,
		Handler: &h,
		Reauth: func(_ context.Context, req localapi.ReauthRequest) error {
			calls++
			got = req
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Bind(s, agentlifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	const key = "SYNTHETIC_FORWARDED_KEY"
	req := localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "up",
		Payload: []byte(`{"reauth":true,"preauth_key":"` + key + `"}`),
	}
	resp, err := h.Handle(context.Background(), req)
	if err != nil || !resp.OK {
		t.Fatalf("Handle resp=%+v err=%v", resp, err)
	}
	if calls != 1 || got.PreauthKey != key || !strings.Contains(string(resp.Payload), `"restarting":true`) {
		t.Fatalf("calls=%d payload=%s", calls, resp.Payload)
	}
	for _, b := range req.Payload {
		if b != 0 {
			t.Fatal("forwarding handler retained credential payload")
		}
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
