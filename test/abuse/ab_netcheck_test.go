package abuse

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zed378/zedhub/internal/agent/lifecycle"
	"github.com/zed378/zedhub/internal/agent/localapi"
)

type netcheckFunc func(context.Context) (localapi.NetcheckResult, error)

func (f netcheckFunc) Netcheck(ctx context.Context) (localapi.NetcheckResult, error) { return f(ctx) }

func netcheckRequest(payload string) localapi.Request {
	return localapi.Request{Version: localapi.ProtocolVersion, Method: "netcheck", Payload: json.RawMessage(payload)}
}

// AB-07: netcheck is no probe tool. A caller cannot name a target, and parallel
// calls do not multiply the packets (ADR-191).
func TestAB07_Netcheck_NoTargetAndOneAtATime(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	h, err := lifecycle.New(lifecycle.Dependencies{Netchecker: netcheckFunc(func(context.Context) (localapi.NetcheckResult, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return localapi.NetcheckResult{}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{`{"target":"198.18.0.1:3478"}`, `{"relays":["198.18.0.1"]}`, `{"count":1000}`, `null`, `[]`} {
		if resp, err := h.Handle(t.Context(), netcheckRequest(payload)); err != nil || resp.OK || resp.Error.Code != "INVALID_ARGUMENT" {
			t.Fatalf("payload %s: ok=%v err=%v", payload, resp.OK, err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("a refused request started a check")
	}

	first := make(chan bool, 1)
	go func() {
		resp, err := h.Handle(context.Background(), netcheckRequest(`{}`))
		first <- err == nil && resp.OK
	}()
	<-started
	for range 100 {
		if resp, err := h.Handle(t.Context(), netcheckRequest(`{}`)); err != nil || resp.OK || resp.Error.Code != "BUSY" {
			t.Fatalf("second check: ok=%v err=%v", resp.OK, err)
		}
	}
	close(release)
	if !<-first {
		t.Fatal("the first check failed")
	}
	if calls.Load() != 1 {
		t.Fatalf("%d checks ran, want 1", calls.Load())
	}
	if resp, err := h.Handle(t.Context(), netcheckRequest(`{}`)); err != nil || !resp.OK {
		t.Fatal("no check is possible after the first one ended")
	}
}

// AB-09, AB-21: the answer names the kind of a path only, and the result with the
// own addresses cannot reach a log by accident.
func TestAB21_Netcheck_ResultsHoldNoPeerAddressAndRedact(t *testing.T) {
	const own = "198.18.0.7:41641"
	r := localapi.NetcheckResult{IPv4: localapi.NetcheckFamily{Address: own}, HomeRelay: "relay-canary", Relays: []localapi.NetcheckRelay{{RelayID: "relay-canary"}}, PortMapping: localapi.NetcheckPortMapping{Address: own}}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "result", r, "pointer", &r)
	for _, out := range []string{fmt.Sprint(r), fmt.Sprintf("%+v %#v", r, r), fmt.Sprintf("%+v", &r), log.String()} {
		if strings.Contains(out, "198.18") || strings.Contains(out, "canary") {
			t.Fatalf("result leaked: %s", out)
		}
	}
	for _, v := range []any{lifecycle.StatusPeer{}, localapi.PeerStatus{}, localapi.PingResult{}} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"endpoint", "underlay", "remote", "relay", "candidate"} {
			if strings.Contains(strings.ToLower(string(b)), field) {
				t.Errorf("%T has a field with %q: %s", v, field, b)
			}
		}
	}
}

// AB-21: a failed check tells the caller a category, never the cause.
func TestAB21_Netcheck_FailureHidesTheCause(t *testing.T) {
	h, err := lifecycle.New(lifecycle.Dependencies{Netchecker: netcheckFunc(func(context.Context) (localapi.NetcheckResult, error) {
		return localapi.NetcheckResult{}, fmt.Errorf("send to 198.18.0.1:3478: refused")
	})})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(t.Context(), netcheckRequest(`{}`))
	if err != nil || resp.OK || strings.Contains(resp.Error.Message, "198.18") {
		t.Fatalf("unsafe failure: ok=%v err=%v", resp.OK, err)
	}
}
