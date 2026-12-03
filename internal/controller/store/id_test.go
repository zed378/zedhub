package store_test

import (
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

func TestParseID_CanonicalRFC9562(t *testing.T) {
	id, err := store.NewID()
	if err != nil {
		t.Fatalf("NewID failed: %v", err)
	}
	if id.IsZero() {
		t.Fatal("NewID returned zero ID")
	}

	s := id.String()
	if len(s) != store.CanonicalIDLength {
		t.Fatalf("unexpected canonical length: got %d, want %d", len(s), store.CanonicalIDLength)
	}
	parsed, err := store.ParseID(s)
	if err != nil {
		t.Fatalf("ParseID rejected generated canonical ID %q: %v", s, err)
	}
	if parsed != id {
		t.Fatalf("round-trip mismatch: got %v, want %v", parsed, id)
	}

	// ADR-062: non-canonical forms (including uppercase) must be rejected, not normalized.
	invalid := []string{
		"",
		strings.ToUpper(s),
		strings.ReplaceAll(s, "-", ""),
		"{" + s + "}",
		" " + s,
		s + " ",
		"00000000-0000-0000-0000-00000000000g",
		"000000000-0000-0000-0000-00000000000",
	}
	for _, bad := range invalid {
		if _, err := store.ParseID(bad); err == nil {
			t.Fatalf("ParseID accepted non-canonical ID %q", bad)
		}
	}
}
