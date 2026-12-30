package policy

import (
	"os"
	"strings"
	"testing"
)

// Readers copy the policy in the README, so it must stay valid.
func TestReadmeExampleParses(t *testing.T) {
	raw, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "```json\n")
	example, _, end := strings.Cut(rest, "```")
	if !ok || !end {
		t.Fatal("the README has no JSON example")
	}
	doc, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Allow) != 1 || len(doc.Tests) != 1 {
		t.Fatalf("%d rules, %d tests", len(doc.Allow), len(doc.Tests))
	}
}
