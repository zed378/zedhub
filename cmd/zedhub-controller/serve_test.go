package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestAB21_ServeRejectsMissingIdentityBeforeHostAccess(t *testing.T) {
	var out, diagnostic bytes.Buffer
	code := run([]string{"serve", "--tls-cert=synthetic-cert", "--tls-key=synthetic-key", "--pepper-file=synthetic-pepper"}, &out, &diagnostic)
	if code != 2 || !strings.Contains(diagnostic.String(), "invalid serve configuration") {
		t.Fatalf("exit=%d diagnostic=%q", code, diagnostic.String())
	}
	if !strings.Contains(diagnostic.String(), "event=start outcome=failure reason=failure") {
		t.Fatalf("missing sanitized start failure event: %q", diagnostic.String())
	}
	for _, canary := range []string{"synthetic-cert", "synthetic-key", "synthetic-pepper"} {
		if strings.Contains(diagnostic.String(), canary) {
			t.Fatalf("diagnostic leaked input %q: %q", canary, diagnostic.String())
		}
	}
}
