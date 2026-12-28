package daemon

import (
	"context"
	"errors"
	"testing"

	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type loginOverlay struct {
	supervisedOverlay
	gotNewCode bool
	loginErr   error
}

func (o *loginOverlay) UpLogin(_ context.Context, _, _ string, newCode bool) error {
	o.gotNewCode = newCode
	return o.loginErr
}

func TestSupervisorUpLogin_PreservesPendingError(t *testing.T) {
	want := &agentruntime.PendingError{
		Reason:             "login",
		UserCode:           "ABCD-EFGH",
		LoginOrigin:        "https://controller.example",
		MachineFingerprint: "0123-4567-89ab-cdef-0123-4567-89ab-cdef",
		ExpiresAtUnix:      1800000000,
	}
	overlay := &loginOverlay{loginErr: want}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{Runtime: overlay, Socket: socket})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	<-socket.started

	err = s.UpLogin(context.Background(), "https://controller.example", "11111111-1111-4111-8111-111111111111", true)
	var got *agentruntime.PendingError
	if !errors.As(err, &got) || *got != *want || !overlay.gotNewCode {
		t.Fatalf("UpLogin = (%v, %t), want %+v", err, overlay.gotNewCode, want)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorUpLogin_UnsupportedOverlay(t *testing.T) {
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

	err = s.UpLogin(context.Background(), "", "", true)
	var coded interface{ LocalErrorCode() string }
	if !errors.As(err, &coded) || coded.LocalErrorCode() != "UNIMPLEMENTED" {
		t.Fatalf("unsupported overlay = %v, want UNIMPLEMENTED", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
