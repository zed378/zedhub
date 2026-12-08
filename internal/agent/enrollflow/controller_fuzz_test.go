package enrollflow

import (
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
)

// FuzzResolveControllerURL exercises the strict URL parser through the
// enrollment binding seam. Parser input remains bounded by ParseControllerURL.
func FuzzResolveControllerURL(f *testing.F) {
	f.Add("https://controller.example")
	f.Add("HTTPS://CONTROLLER.EXAMPLE:443/")
	f.Add("")
	f.Add("http://controller.example")
	f.Add("https://controller.example?query")
	f.Fuzz(func(t *testing.T, raw string) {
		resolved, err := ResolveControllerURL("", "", raw)
		if err != nil {
			return
		}
		if len(resolved) == 0 {
			t.Fatal("successful resolution returned an empty origin")
		}
		if _, err := control.ParseControllerURL(resolved); err != nil {
			t.Fatalf("resolved origin is not parseable: %v", err)
		}
		repeated, err := ResolveControllerURL(resolved, resolved, resolved)
		if err != nil || repeated != resolved {
			t.Fatalf("binding resolution is not idempotent: got %q, err=%v", repeated, err)
		}
	})
}
