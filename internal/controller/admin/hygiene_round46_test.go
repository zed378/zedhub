package admin_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
)

type hygieneFailureGuard struct {
	admin.HostGuard
	err error
}

func (g hygieneFailureGuard) CheckAdminPrivilege() error { return g.err }

// AB-21: both the CLI diagnostic and serve's startup event must classify a
// dependency failure without printing its text, even through joined causes.
func TestAB21_R46AdminAndServeDependencyCanaries(t *testing.T) {
	const canary = "R46_SYNTHETIC_DEPENDENCY_CANARY"
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"unknown", errors.New(canary), admin.ExitError},
		{"wrapped denial", fmt.Errorf("%s: %w", canary, admin.ErrPermissionDenied), admin.ExitDenied},
		{"joined busy", errors.Join(errors.New(canary), store.ErrBusy), admin.ExitBusy},
	} {
		for _, command := range []string{"admin", "serve"} {
			t.Run(tc.name+"/"+command, func(t *testing.T) {
				var out, diagnostic bytes.Buffer
				code := admin.RunWithOptions(t.Context(), []string{command}, &out, &diagnostic, "test", admin.Options{
					HostGuard: hygieneFailureGuard{err: tc.err},
				})
				if code != tc.code || out.Len() != 0 || !strings.Contains(diagnostic.String(), "error:") {
					t.Fatal("dependency failure lost its diagnostic or exit category")
				}
				if strings.Contains(diagnostic.String(), canary) {
					t.Fatal("dependency canary reached diagnostic output")
				}
				if command == "serve" && !strings.Contains(diagnostic.String(), "event=start") {
					t.Fatal("startup event was not exercised")
				}
			})
		}
	}
}
