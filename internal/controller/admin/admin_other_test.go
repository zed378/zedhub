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
		{"serve", "--pepper-file", "p", "--tls-cert", "c", "--tls-key", "k"},
	} {
		var stdout, stderr bytes.Buffer
		code := admin.Run(context.Background(), args, &stdout, &stderr, "dev")
		if code != admin.ExitDenied {
			t.Fatalf("Run(%v) exit = %d, want %d", args, code, admin.ExitDenied)
		}
		if !strings.Contains(stderr.String(), "Linux") {
			t.Fatalf("Run(%v) stderr = %q, want explicit Linux-only unsupported error", args, stderr.String())
		}
	}
}
