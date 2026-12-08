package enrollflow

import (
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
)

// ADR-113/AB-01: no ordering of configured, durable and requested bindings
// may override another origin or hide an invalid binding.
func FuzzControllerBindingAgreement(f *testing.F) {
	f.Add("https://controller.example", "HTTPS://CONTROLLER.EXAMPLE:443/", "")
	f.Add("", "", "https://controller.example")
	f.Add("https://controller.example", "https://other.example", "")
	f.Add("https://controller.example", "http://controller.example", "")
	f.Add("", "", "")
	f.Add(strings.Repeat("x", 2049), "", "")
	f.Fuzz(func(t *testing.T, configured, stored, requested string) {
		bindings := []string{configured, stored, requested}
		origins := make(map[string]bool)
		invalid := false
		for _, raw := range bindings {
			if raw == "" {
				continue
			}
			ep, err := control.ParseControllerURL(raw)
			if err != nil {
				invalid = true
			} else {
				origins[ep.Origin] = true
			}
		}
		for _, order := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
			got, err := ResolveControllerURL(bindings[order[0]], bindings[order[1]], bindings[order[2]])
			if !invalid && len(origins) == 1 {
				if err != nil || !origins[got] {
					t.Fatal("matching controller bindings were rejected or redirected")
				}
			} else if got != "" || (!errors.Is(err, ErrInvalidBinding) && !errors.Is(err, ErrControllerMismatch)) {
				t.Fatal("invalid, missing or conflicting bindings did not fail closed")
			}
		}
	})
}
