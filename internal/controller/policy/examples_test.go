package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func extractSpecPolicyBlocks(t *testing.T, md string) []string {
	t.Helper()
	var blocks []string
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inJSON := false
	var cur []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inJSON {
			if trimmed == "```json" {
				inJSON = true
				cur = cur[:0]
			}
			continue
		}
		if trimmed == "```" {
			body := strings.TrimSpace(strings.Join(cur, "\n"))
			if strings.HasPrefix(body, `{"version"`) || strings.Contains(body, `"version": 1`) {
				blocks = append(blocks, body)
			}
			inJSON = false
			continue
		}
		cur = append(cur, line)
	}
	if inJSON {
		t.Fatal("unterminated json code block in specification")
	}
	return blocks
}

func replaceOnce(t *testing.T, s, old, replacement string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("expected 1 occurrence of %q, found %d", old, n)
	}
	return strings.Replace(s, old, replacement, 1)
}

func TestPolicySpecExamples(t *testing.T) {
	specPath := filepath.Join("..", "..", "..", "MEMORY", "specs", "P3-05-acl-policy-language.md")
	rawSpec, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read specification: %v", err)
	}
	blocks := extractSpecPolicyBlocks(t, string(rawSpec))
	if len(blocks) != 3 {
		t.Fatalf("extracted %d policy JSON blocks, want 3", len(blocks))
	}

	f := facts(t)
	var bigRaw string
	for i, block := range blocks {
		doc, err := Parse([]byte(block))
		if err != nil {
			t.Fatalf("block %d: Parse: %+v", i, err)
		}
		p, err := Check(doc, f)
		if err != nil {
			t.Fatalf("block %d: Check: %+v", i, err)
		}
		if len(doc.Allow) == 3 && len(doc.Tests) == 4 {
			bigRaw = block
			want := []Result{
				{Passed: true, ActualAllow: true},
				{Passed: true, ActualAllow: false},
				{Passed: true, ActualAllow: true},
				{Passed: true, ActualAllow: false},
			}
			if !reflect.DeepEqual(p.Tests(), want) {
				t.Errorf("complete example tests = %+v, want %+v", p.Tests(), want)
			}
		}
	}
	if bigRaw == "" {
		t.Fatal("complete synthetic example not found in specification")
	}

	// Section 15.2 changed variants.
	variants := []struct {
		name    string
		raw     string
		pointer string
		want    []Result
	}{
		{
			name:    "port 443 removed",
			raw:     replaceOnce(t, bigRaw, `[443,{"from":8000,"to":8002}]`, `[{"from":8000,"to":8002}]`),
			pointer: "/tests/0/expect",
			want: []Result{
				{Passed: false, ActualAllow: false},
				{Passed: true, ActualAllow: false},
				{Passed: true, ActualAllow: true},
				{Passed: true, ActualAllow: false},
			},
		},
		{
			name:    "port 22 added",
			raw:     replaceOnce(t, bigRaw, `[443,{"from":8000,"to":8002}]`, `[22,443,{"from":8000,"to":8002}]`),
			pointer: "/tests/1/expect",
			want: []Result{
				{Passed: true, ActualAllow: true},
				{Passed: false, ActualAllow: true},
				{Passed: true, ActualAllow: true},
				{Passed: true, ActualAllow: false},
			},
		},
		{
			name: "reverse echo added",
			raw: replaceOnce(
				t,
				bigRaw,
				`"protocol":"echo","destinationPorts":[]`,
				`"protocol":"echo","destinationPorts":[]},{"sources":["node:`+idB+`"],"destinations":["node:`+idA+`"],"protocol":"echo","destinationPorts":[]`,
			),
			pointer: "/tests/3/expect",
			want: []Result{
				{Passed: true, ActualAllow: true},
				{Passed: true, ActualAllow: false},
				{Passed: true, ActualAllow: true},
				{Passed: false, ActualAllow: true},
			},
		},
	}

	for _, tc := range variants {
		doc, err := Parse([]byte(tc.raw))
		if err != nil {
			t.Fatalf("%s: Parse: %+v", tc.name, err)
		}
		p, err := Check(doc, f)
		wantIssue(t, tc.name, err, CodeAssertionFailed, tc.pointer)
		if p == nil || !reflect.DeepEqual(p.Tests(), tc.want) {
			t.Errorf("%s: tests = %+v, want %+v", tc.name, p, tc.want)
		}
	}
}
