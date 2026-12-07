package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// AB-21: flag failures must not echo arbitrary operator values to lab evidence.
func TestAB21_CLIDiagnosticsExcludeCanary(t *testing.T) {
	const canary = "SYNTHETIC_SECRET_U328"
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"-" + canary}},
		{"invalid_integer", []string{"-count=" + canary}},
		{"invalid_duration", []string{"-timeout=" + canary}},
		{"invalid_endpoint", []string{"-listen=" + canary}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			err := run(context.Background(), tc.args, &out, &diagnostic)
			if err == nil {
				t.Fatal("invalid operation accepted")
			}
			if strings.Contains(out.String()+diagnostic.String()+err.Error(), canary) {
				t.Fatal("CLI diagnostic exposed canary")
			}
			if out.Len() != 0 {
				t.Fatal("failed operation emitted success evidence")
			}
		})
	}
}
