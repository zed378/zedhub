package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAB20_BootSessionUUID(t *testing.T) {
	const canonical = "aabbccdd-1234-4567-89ab-0123456789ab"
	want, err := ParseBootID(canonical)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  string
		ok   bool
	}{
		{"lowercase", canonical, true},
		{"uppercase", "AABBCCDD-1234-4567-89AB-0123456789AB", true},
		{"whitespace", " \t" + canonical + "\n", true},
		{"empty", "", false},
		{"boottime", "{ sec = 1700000000, usec = 1234 }", false},
		{"unix-time", "1700000000", false},
		{"compact", "aabbccdd1234456789ab0123456789ab", false},
		{"braces", "{" + canonical + "}", false},
		{"urn", "urn:uuid:" + canonical, false},
		{"nul", canonical + "\x00", false},
		{"suffix", canonical + "extra", false},
		{"nonhex", "ggbbccdd-1234-4567-89ab-0123456789ab", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBootSessionUUID(tc.raw)
			if (err == nil) != tc.ok || tc.ok && got != want {
				t.Fatal("incorrect boot session UUID decision")
			}
			if !tc.ok && got != ([16]byte{}) {
				t.Fatal("invalid boot session retained identity bytes")
			}
		})
	}
}

func TestReadBootIDFileBounds(t *testing.T) {
	const canonical = "aabbccdd-1234-4567-89ab-0123456789ab"
	want, err := ParseBootID(canonical)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cases := []struct {
		name    string
		content string
		wantErr bool
	}{
		{name: "normal", content: canonical + "\n"},
		{name: "at_limit", content: canonical + strings.Repeat(" ", maxBootIDBytes-len(canonical))},
		{name: "over_limit", content: canonical + strings.Repeat(" ", maxBootIDBytes-len(canonical)+1), wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readBootIDFile(path)
			if (err != nil) != tc.wantErr {
				t.Fatalf("readBootIDFile(%q) err = %v, wantErr %v", tc.name, err, tc.wantErr)
			}
			if !tc.wantErr && got != want {
				t.Fatalf("readBootIDFile(%q) = %x, want %x", tc.name, got, want)
			}
			if tc.wantErr && got != ([16]byte{}) {
				t.Fatalf("readBootIDFile(%q) returned non-zero bytes on error", tc.name)
			}
		})
	}
}
