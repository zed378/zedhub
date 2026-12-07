package main

import (
	"bytes"
	"strings"
	"testing"
)

// AB-21: flag parsing must not echo a misplaced synthetic credential to stderr.
func TestAB21_RelayArgumentErrorsDoNotEchoInput(t *testing.T) {
	const canary = "synthetic-relay-credential-canary"
	for _, args := range [][]string{
		{"--" + canary},
		{"--version=" + canary},
		{"--help=" + canary},
		{"-h=" + canary},
		{canary},
	} {
		var out, diagnostic bytes.Buffer
		if code := run(args, &out, &diagnostic); code != 2 {
			t.Fatalf("invalid arguments returned code %d, want 2", code)
		}
		if strings.Contains(out.String(), canary) || strings.Contains(diagnostic.String(), canary) {
			t.Fatal("rejected argument leaked to command output")
		}
		if out.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatal("invalid arguments must produce only a failure diagnostic")
		}
	}
}
