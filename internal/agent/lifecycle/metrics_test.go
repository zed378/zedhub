package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

type metricsFunc func(context.Context) (string, error)

func (f metricsFunc) Metrics(ctx context.Context) (string, error) { return f(ctx) }

func TestMetricsDispatchWhileDown(t *testing.T) {
	const text = "zedhub_agent_gate_open 0\n"
	called := 0
	h, err := New(Dependencies{Metrics: metricsFunc(func(ctx context.Context) (string, error) {
		called++
		if ctx != t.Context() {
			t.Error("request context was not forwarded")
		}
		return text, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Handle(t.Context(), request("metrics", struct{}{}))
	var result localapi.MetricsResult
	if err != nil || !resp.OK || json.Unmarshal(resp.Payload, &result) != nil || result.Text != text || called != 1 {
		t.Fatal("metrics required an up runtime or changed the text")
	}
	resp, err = h.Handle(t.Context(), request("metrics", map[string]string{"target": "marked"}))
	if err != nil || resp.Error == nil || resp.Error.Code != "INVALID_ARGUMENT" || called != 1 {
		t.Fatal("unknown payload field reached the metrics source")
	}
}

func TestMetricsTextBudgetAndCancellation(t *testing.T) {
	for _, n := range []int{64 << 10, (64 << 10) + 1} {
		h, err := New(Dependencies{Metrics: metricsFunc(func(context.Context) (string, error) { return strings.Repeat("x", n), nil })})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Handle(t.Context(), request("metrics", struct{}{}))
		if err != nil {
			t.Fatal(err)
		}
		if n == 64<<10 {
			if !resp.OK {
				t.Fatal("maximum metrics text rejected")
			}
		} else if resp.OK || resp.Error == nil || resp.Error.Code != "INTERNAL" {
			t.Fatal("oversized metrics source accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	h, err := New(Dependencies{Metrics: metricsFunc(func(context.Context) (string, error) { cancel(); return "SYNTHETIC_METRICS", nil })})
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	resp, err := h.Handle(ctx, request("metrics", struct{}{}))
	if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != "TIMEOUT" || len(resp.Payload) != 0 {
		t.Fatal("canceled metrics returned source text")
	}
}

func TestMetricsOptionalAndSanitizedFailures(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		source     metricsFunc
	}{
		{"absent", "UNIMPLEMENTED", nil},
		{"failure", "INTERNAL", func(context.Context) (string, error) { return "SYNTHETIC_METRICS", errors.New("SYNTHETIC_METRICS") }},
		{"canceled", "TIMEOUT", func(context.Context) (string, error) { return "SYNTHETIC_METRICS", context.Canceled }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := Dependencies{}
			if tc.source != nil {
				deps.Metrics = tc.source
			}
			h, err := New(deps)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Handle(t.Context(), request("metrics", struct{}{}))
			if err != nil || resp.OK || resp.Error == nil || resp.Error.Code != tc.code {
				t.Fatal("wrong metrics failure code")
			}
			wire, err := localapi.EncodeResponse(resp)
			if err != nil || bytes.Contains(wire, []byte("SYNTHETIC_METRICS")) {
				t.Fatal("AB-21: dependency output escaped")
			}
		})
	}
}
