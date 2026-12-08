package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
	agentruntime "github.com/zed378/zedhub/internal/agent/runtime"
)

func TestAB21_UpPayloadErasedOnEveryReturn(t *testing.T) {
	for _, name := range []string{"success", "runtime-error", "runtime-canceled", "missing-runtime", "canceled", "malformed", "oversized", "nil-handler"} {
		t.Run(name, func(t *testing.T) {
			const canary = "synthetic-transient-input"
			r := &fakeRuntime{}
			h, err := New(Dependencies{Runtime: r})
			if err != nil {
				t.Fatal(err)
			}
			req := request("up", map[string]string{"preauth_key": canary})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch name {
			case "runtime-error":
				r.err = errors.New(canary)
			case "runtime-canceled":
				r.cancel = cancel
				r.err = context.Canceled
			case "missing-runtime":
				h.deps.Runtime = nil
			case "canceled":
				cancel()
			case "malformed":
				req.Payload = append(req.Payload, '{')
			case "oversized":
				req.Payload = append(req.Payload, []byte(strings.Repeat(" ", 65537))...)
			case "nil-handler":
				h = nil
			}
			response, err := h.Handle(ctx, req)
			if err != nil || response.OK != (name == "success") {
				t.Fatal("unexpected lifecycle outcome")
			}
			if !bytes.Equal(req.Payload, make([]byte, len(req.Payload))) {
				t.Fatal("up retained decoded request bytes after returning")
			}
			encoded, err := json.Marshal(response)
			if err != nil || bytes.Contains(encoded, []byte(canary)) {
				t.Fatal("response disclosed transient input")
			}
		})
	}
}

func TestAB21_NotConnectedSurvivesExpiredRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, err := range []error{codedRuntimeFailure("NOT_CONNECTED"), agentruntime.ErrNotConnected, fmt.Errorf("wrapped: %w", agentruntime.ErrNotConnected)} {
		response := operationFailure(ctx, err)
		if response.Error == nil || response.Error.Code != "NOT_CONNECTED" {
			t.Fatal("readiness failure lost its approved code at the request deadline")
		}
	}
}

func TestAB20_UpPassesNetworkBinding(t *testing.T) {
	r := &fakeRuntime{}
	h, err := New(Dependencies{Runtime: r})
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"11111111-1111-4111-8111-111111111111", ""} {
		response, err := h.Handle(context.Background(), request("up", map[string]string{"controller_url": "https://controller.example", "network": network}))
		if err != nil || !response.OK || r.network != network || r.url != "https://controller.example" {
			t.Fatal("up lost the caller's enrollment binding")
		}
	}
}

func TestAB20_UpRejectsMalformedNetworkBeforeRuntime(t *testing.T) {
	for _, network := range []string{"not-a-uuid", "11111111-1111-4111-8111-11111111111A", strings.Repeat("a", 65537)} {
		r := &fakeRuntime{}
		h, err := New(Dependencies{Runtime: r})
		if err != nil {
			t.Fatal(err)
		}
		response, err := h.Handle(context.Background(), request("up", map[string]string{"network": network}))
		if err != nil || response.OK || response.Error == nil || response.Error.Code != "INVALID_ARGUMENT" || r.upCalls != 0 {
			t.Fatal("invalid network reached the runtime")
		}
	}
}

func FuzzUpPayload(f *testing.F) {
	f.Add([]byte(`{"network":"11111111-1111-4111-8111-111111111111"}`))
	f.Add([]byte(`{"preauth_key":"synthetic-fuzz-credential"}`))
	f.Add([]byte(`{"preauth_key":"one","preauth_key":"two"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		h, err := New(Dependencies{Runtime: &fakeRuntime{}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.Handle(context.Background(), localapi.Request{Version: localapi.ProtocolVersion, Method: "up", Payload: raw})
		if err != nil || !bytes.Equal(raw, make([]byte, len(raw))) {
			t.Fatal("handler failed or retained decoded up payload")
		}
	})
}

func FuzzLocalPayloadDecoders(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"target":"peer","family":"ipv4"}`))
	f.Add([]byte(`{"target":"peer","count":1,"timeout_ms":1}`))
	f.Add([]byte(`{"unknown":true}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > localapi.MaxRequestBytes+1 {
			return
		}
		h, err := New(Dependencies{})
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{"down", "status", "ping"} {
			_, err := h.Handle(context.Background(), localapi.Request{
				Version: localapi.ProtocolVersion,
				Method:  method,
				Payload: bytes.Clone(raw),
			})
			if err != nil {
				t.Fatalf("%s decoder returned an error: %v", method, err)
			}
		}
	})
}
