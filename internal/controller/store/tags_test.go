package store_test

import (
	"regexp"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

var tagName = regexp.MustCompile(`\A[a-z][a-z0-9-]{0,31}\z`)

// AB-04: the validator accepts exactly the documented names.
func FuzzValidateTagName(f *testing.F) {
	for _, s := range []string{"", "web", "a-1", "Web", "1a", "-a", "w\u0435b", "web\n", "web\x00", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := store.ValidateTagName(s) == nil, tagName.MatchString(s); got != want {
			t.Fatalf("%q accepted = %t, want %t", s, got, want)
		}
	})
}

func TestKeyUsable(t *testing.T) {
	const m = store.KeyExpiryMarginSeconds
	for _, tc := range []struct {
		end, now int64
		want     bool
	}{{1000 + m, 999, true}, {1000 + m, 1000, false}, {m, -5, false}, {-1 << 63, 0, false}, {1<<63 - 1, 0, true}} {
		if got := (store.NodePublicKey{ExpiresAt: tc.end}).Usable(tc.now); got != tc.want {
			t.Errorf("key until %d at %d usable = %t", tc.end, tc.now, got)
		}
	}
}
