package main

import (
	"bytes"
	"strings"
	"testing"
)

// AB-21: an always-unknown flag keeps fuzzing before privileged host access.
func FuzzControllerServeArgumentOutput(f *testing.F) {
	f.Add("synthetic-value")
	f.Add("=\nforged\x00\xff")
	f.Add("--help")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			t.Skip()
		}
		var out, diagnostic bytes.Buffer
		if code := run([]string{"serve", "--synthetic-unknown-" + input}, &out, &diagnostic); code != 2 {
			t.Fatal("unknown serve argument did not fail before host access")
		}
		if out.Len() != 0 || !strings.Contains(diagnostic.String(), "event=start outcome=failure reason=failure\n") || !strings.HasSuffix(diagnostic.String(), "invalid serve configuration\n") || diagnostic.Len() > 256 {
			t.Fatal("serve argument failure did not retain bounded sanitized diagnostics")
		}
	})
}
