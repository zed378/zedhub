package admin_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

func TestAB10_AB21_ServeDirectCallerRejectsInvalidIdentity(t *testing.T) {
	for _, identity := range []string{"", " controller.example ", "controller\nexample", "\xff"} {
		t.Run("invalid", func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			code := admin.RunWithOptions(context.Background(), []string{
				"serve", "--controller-id=" + identity, "--tls-cert=synthetic-cert", "--tls-key=synthetic-key",
			}, &out, &diagnostic, "dev", testOpts(0))
			if code != admin.ExitUsage || !strings.Contains(diagnostic.String(), "error: invalid input") {
				t.Fatalf("exit=%d diagnostic=%q", code, diagnostic.String())
			}
			if out.Len() != 0 || strings.Contains(diagnostic.String(), "synthetic-cert") {
				t.Fatal("invalid identity reached serving or exposed input")
			}
		})
	}
}
