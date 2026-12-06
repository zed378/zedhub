package daemon

import (
	"context"
	"errors"
	"testing"

	agentlifecycle "github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

func TestAB20_AB21_ForwardingHandlerUnboundAndSingleBinding(t *testing.T) {
	var h ForwardingHandler
	req := localapi.Request{Version: localapi.ProtocolVersion, Method: "up", Payload: []byte(`{"preauth_key":"SYNTHETIC_CREDENTIAL"}`)}
	resp, err := h.Handle(context.Background(), req)
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" {
		t.Fatal("unbound handler did not fail closed")
	}
	for _, b := range req.Payload {
		if b != 0 {
			t.Fatal("unbound handler retained credentials")
		}
	}
	if !errors.Is(h.Bind(nil, agentlifecycle.Dependencies{}), ErrHandlerBinding) {
		t.Fatal("nil supervisor accepted")
	}
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{Runtime: &supervisedOverlay{}, Socket: socket, Handler: &h})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Bind(s, agentlifecycle.Dependencies{}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(h.Bind(s, agentlifecycle.Dependencies{}), ErrHandlerBinding) {
		t.Fatal("handler rebound")
	}
}

func TestAB10_SupervisorRefusesListenBeforeHandlerBinding(t *testing.T) {
	socket := &supervisedSocket{started: make(chan struct{}), exited: make(chan struct{})}
	s, err := NewSupervisor(SupervisorConfig{Runtime: &supervisedOverlay{}, Socket: socket, Handler: &ForwardingHandler{}})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Run(context.Background()), ErrHandlerBinding) {
		t.Fatal("unbound handler allowed Listen")
	}
	socket.mu.Lock()
	defer socket.mu.Unlock()
	if socket.closes != 0 {
		t.Fatal("socket touched before binding")
	}
}
