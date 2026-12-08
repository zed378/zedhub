//go:build !linux

package admin_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

func TestRun_UnsupportedNonLinuxReturnsExplicitError(t *testing.T) {
	for _, args := range [][]string{
		{"admin", "bootstrap"},
		{"admin", "network", "list"},
		{"admin", "preauth-key", "create"},
		{"admin", "node", "remove"},
		{"admin", "grant", "create"},
		{"serve", "--pepper-file", "p", "--tls-cert", "c", "--tls-key", "k"},
	} {
		var stdout, stderr bytes.Buffer
		code := admin.Run(context.Background(), args, &stdout, &stderr, "dev")
		if code != admin.ExitDenied {
			t.Fatalf("Run(%v) exit = %d, want %d", args, code, admin.ExitDenied)
		}
		diagnostic := stderr.String()
		if args[0] == "serve" {
			// ADR-124/125: startup refusal also records the fixed failure event.
			line, remaining, ok := strings.Cut(diagnostic, "\n")
			if !ok || !strings.HasPrefix(line, "time=") || !strings.HasSuffix(line, " level=ERROR msg=\"controller event\" component=zedhub-controller event=start outcome=failure reason=failure") {
				t.Fatalf("serve refusal event = %q", line)
			}
			diagnostic = remaining
		}
		if diagnostic != "error: zedhub-controller host operations are supported only on Linux\n" {
			t.Fatalf("Run(%v) stderr = %q, want fixed unsupported error", args, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("Run(%v) emitted output on unsupported platform", args)
		}
	}
}
