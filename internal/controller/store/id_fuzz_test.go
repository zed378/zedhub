package store

import (
	"strings"
	"testing"
)

// AB-04, ADR-062: identifiers never normalize attacker-supplied wire text.
func FuzzParseID(f *testing.F) {
	f.Add("11111111-1111-4111-8111-111111111111")
	f.Add("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA")
	for _, size := range []int{CanonicalIDLength - 1, CanonicalIDLength, CanonicalIDLength + 1} {
		f.Add(strings.Repeat("a", size))
	}
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		// Keep generated inputs bounded while exercising the parser's fixed-width rejection.
		if len(raw) > 1024 {
			return
		}
		id, err := ParseID(raw)
		if err != nil {
			return
		}
		if len(raw) != CanonicalIDLength || id.String() != raw {
			t.Fatal("accepted ID changed on round trip")
		}
	})
}
