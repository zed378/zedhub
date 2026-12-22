package store_test

import (
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
)

// TestAB04_LimitParseIDLengthBoundary verifies ParseID rejects CanonicalIDLength-1
// and CanonicalIDLength+1; the existing short fixture in id_test.go has 36 bytes
// with misplaced hyphens (ADR-062, AB-04).
func TestAB04_LimitParseIDLengthBoundary(t *testing.T) {
	id, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	canonical := id.String()
	if len(canonical) != store.CanonicalIDLength {
		t.Fatalf("canonical length = %d, want %d", len(canonical), store.CanonicalIDLength)
	}
	if _, err := store.ParseID(canonical[:store.CanonicalIDLength-1]); err == nil {
		t.Fatalf("ParseID accepted length %d", store.CanonicalIDLength-1)
	}
	if _, err := store.ParseID(canonical + "0"); err == nil {
		t.Fatalf("ParseID accepted length %d", store.CanonicalIDLength+1)
	}
}

// TestAB04_LimitPageRequestLimitBoundary verifies NormalizeLimit preserves
// MaxPageLimit and clamps MaxPageLimit+1 back to MaxPageLimit (AB-04).
func TestAB04_LimitPageRequestLimitBoundary(t *testing.T) {
	if got := (store.PageRequest{Limit: store.MaxPageLimit}).NormalizeLimit(); got != store.MaxPageLimit {
		t.Fatalf("NormalizeLimit(MaxPageLimit) = %d, want %d", got, store.MaxPageLimit)
	}
	if got := (store.PageRequest{Limit: store.MaxPageLimit + 1}).NormalizeLimit(); got != store.MaxPageLimit {
		t.Fatalf("NormalizeLimit(MaxPageLimit+1) = %d, want %d", got, store.MaxPageLimit)
	}
}
