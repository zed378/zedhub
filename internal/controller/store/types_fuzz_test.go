package store

import (
	"errors"
	"testing"
)

func FuzzAuditInputValidateMetadata(f *testing.F) {
	f.Add("{}")
	f.Add(`{"action":"test"}`)
	f.Add(`{"incomplete":`)
	f.Add("")
	f.Fuzz(func(t *testing.T, metadata string) {
		// Keep JSON parsing work bounded for each generated corpus entry.
		if len(metadata) > 64*1024 {
			return
		}
		input := AuditInput{
			Actor:        "fuzz",
			Action:       "fuzz",
			TargetType:   "fuzz",
			Outcome:      "fuzz",
			MetadataJSON: metadata,
		}
		firstErr := input.Validate()
		secondErr := input.Validate()
		if (firstErr == nil) != (secondErr == nil) {
			t.Fatal("validation result changed between identical calls")
		}
		if firstErr != nil && !errors.Is(firstErr, ErrInvalidInput) {
			t.Fatalf("invalid metadata returned unexpected error class: %v", firstErr)
		}
	})
}

func FuzzPageRequestNormalizeLimitProperties(f *testing.F) {
	for _, tc := range [][2]int{{-2, -1}, {1, 2}, {MaxPageLimit - 1, MaxPageLimit}, {MaxPageLimit, MaxPageLimit + 1}} {
		f.Add(tc[0], tc[1])
	}
	f.Fuzz(func(t *testing.T, a, b int) {
		normalizedA := (PageRequest{Limit: a}).NormalizeLimit()
		normalizedB := (PageRequest{Limit: b}).NormalizeLimit()
		if normalizedA < 1 || normalizedA > MaxPageLimit || normalizedB < 1 || normalizedB > MaxPageLimit {
			t.Fatalf("normalization is not bounded: (%d, %d) -> (%d, %d)", a, b, normalizedA, normalizedB)
		}
		if (PageRequest{Limit: normalizedA}).NormalizeLimit() != normalizedA || (PageRequest{Limit: normalizedB}).NormalizeLimit() != normalizedB {
			t.Fatalf("normalization is not idempotent: (%d, %d)", normalizedA, normalizedB)
		}
		// Nonpositive values are a default sentinel rather than an ordered limit.
		if a > 0 && b > 0 {
			low, high := a, b
			if low > high {
				low, high = high, low
			}
			if (PageRequest{Limit: low}).NormalizeLimit() > (PageRequest{Limit: high}).NormalizeLimit() {
				t.Fatalf("normalization is not monotonic for positive limits: (%d, %d)", low, high)
			}
		}
	})
}
