package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

type codedRuntimeFailure string

func (e codedRuntimeFailure) Error() string          { return "SYNTHETIC_CREDENTIAL" }
func (e codedRuntimeFailure) LocalErrorCode() string { return string(e) }

func TestAB21_UpErrorsUseSafeCLIContract(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{context.Canceled, "TIMEOUT"},
		{context.DeadlineExceeded, "TIMEOUT"},
		{agentruntime.ErrNotConnected, "NOT_CONNECTED"},
		{fmt.Errorf("SYNTHETIC_CREDENTIAL: %w", agentruntime.ErrNotConnected), "NOT_CONNECTED"},
		{codedRuntimeFailure("NOT_CONNECTED"), "NOT_CONNECTED"},
		{codedRuntimeFailure("NOT_ENROLLED"), "NOT_ENROLLED"},
		{codedRuntimeFailure("ENROLLMENT_FAILED"), "ENROLLMENT_FAILED"},
		{codedRuntimeFailure("CONTROLLER_UNREACHABLE"), "CONTROLLER_UNREACHABLE"},
		{codedRuntimeFailure("SYNTHETIC_CREDENTIAL"), "INTERNAL"},
		{errors.New("SYNTHETIC_CREDENTIAL"), "INTERNAL"},
	} {
		h, err := New(Dependencies{Runtime: &fakeRuntime{err: tc.err}})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{}))
		if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != tc.code || resp.Error.Message == "SYNTHETIC_CREDENTIAL" {
			t.Fatalf("up error = %+v, want safe %s", resp.Error, tc.code)
		}
	}
}

func TestUpReturnsObservedState(t *testing.T) {
	for _, state := range []string{"connected", "offline-lease", "gate-closed", "disabled"} {
		t.Run(state, func(t *testing.T) {
			h, err := New(Dependencies{Runtime: &fakeRuntime{}, Status: fakeStatus{value: Status{State: state}}})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), request("up", localapi.UpRequest{}))
			if err != nil || !resp.OK || payload(t, resp)["state"] != state {
				t.Fatalf("up did not return observed state %q", state)
			}
		})
	}
}

// R59: a status that never leaves "connecting" must end in NOT_CONNECTED at
// the request deadline rather than an OK the CLI cannot treat as activation.
func TestUpStillConnectingAtDeadlineIsNotConnected(t *testing.T) {
	h, err := New(Dependencies{Runtime: &fakeRuntime{}, Status: fakeStatus{value: Status{State: "connecting"}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resp, err := h.Handle(ctx, request("up", localapi.UpRequest{}))
	if err != nil || resp.OK || resp.Error == nil {
		t.Fatalf("up while connecting at deadline = %+v, want failure", resp)
	}
}

func TestAB20_PingErrorsUseCLIContract(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gate  bool
		found bool
		grant bool
		code  string
	}{
		{"closed", false, true, true, "GATE_CLOSED"},
		{"unknown", true, false, false, "PEER_NOT_FOUND"},
		{"denied", true, true, false, "POLICY_DENIED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &fakePinger{}
			peer := Peer{Active: true, EchoAddresses: echoIf(tc.grant, "100.64.0.2"), Addresses: []netip.Addr{netip.MustParseAddr("100.64.0.2")}}
			h, err := New(Dependencies{Status: fakeStatus{value: Status{GateOpen: tc.gate}}, Peers: fakePeers{found: tc.found, peer: peer}, Pinger: probe})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(context.Background(), request("ping", map[string]any{"target": "peer"}))
			if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != tc.code || probe.calls != 0 {
				t.Fatalf("ping error = %+v, want %s without probe", resp.Error, tc.code)
			}
		})
	}
}
