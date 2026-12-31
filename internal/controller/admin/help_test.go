package admin_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
)

// Before round 113 most commands answered --help with nothing.
func TestAdminCommandsExplainTheirOptions(t *testing.T) {
	var usage bytes.Buffer
	if code := admin.RunWithOptions(t.Context(), []string{"admin", "--help"}, &usage, &usage, "test", testOpts(0)); code != admin.ExitOK {
		t.Fatal(code)
	}
	seen := 0
	for line := range strings.Lines(usage.String()) {
		words := strings.Fields(line)
		if !strings.HasPrefix(line, "  ") || len(words) < 3 || strings.HasPrefix(words[0], "-") {
			continue
		}
		args := []string{"admin", words[0], words[1], "--help"}
		if words[0] == "bootstrap" || words[0] == "backup" || words[0] == "restore" {
			args = []string{"admin", words[0], "--help"}
		}
		seen++
		var out, errs bytes.Buffer
		code := admin.RunWithOptions(t.Context(), args, &out, &errs, "test", testOpts(0))
		if name := strings.Join(args[:len(args)-1], " "); code != admin.ExitOK || errs.Len() != 0 ||
			!strings.HasPrefix(out.String(), "Usage of zedhub-controller "+name+":\n") || !strings.Contains(out.String(), "-db") {
			t.Errorf("%s: code %d, %q, %q", name, code, out.String(), errs.String())
		}
	}
	if seen < 40 {
		t.Errorf("only %d commands found", seen)
	}
}
