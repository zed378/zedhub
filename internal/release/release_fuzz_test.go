package release

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func FuzzParseChecksumsText(f *testing.F) {
	validDigest := strings.Repeat("a", sha256.Size*2)
	f.Add([]byte(validDigest + "  zedhubd\n"))
	f.Add([]byte(validDigest + " *zedhub-controller\r\n" + strings.Repeat("b", sha256.Size*2) + "  zedhub\n"))
	f.Add([]byte(validDigest + "  ../evil\n"))
	f.Add([]byte(validDigest + "  dir/file\n"))
	f.Add([]byte(validDigest + "  a\n" + validDigest + "  a\n"))
	f.Add([]byte(""))
	f.Add([]byte("not-a-checksum\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := ParseChecksumsText(data)
		if int64(len(data)) > maxMetadataSize {
			if !errors.Is(err, ErrMetadataTooLarge) {
				t.Fatalf("expected ErrMetadataTooLarge for len=%d, got %v", len(data), err)
			}
			return
		}
		if err != nil {
			return
		}
		if len(entries) == 0 {
			t.Fatal("ParseChecksumsText returned empty list without error")
		}
		seen := make(map[string]struct{}, len(entries))
		for i, e := range entries {
			if len(e.SHA256) != sha256.Size*2 || e.SHA256 != strings.ToLower(e.SHA256) {
				t.Fatalf("invalid digest %q", e.SHA256)
			}
			if _, hexErr := hex.DecodeString(e.SHA256); hexErr != nil {
				t.Fatalf("non-hex digest %q", e.SHA256)
			}
			if e.Path == "" || e.Path == "." || e.Path == ".." || filepath.Base(e.Path) != e.Path || strings.ContainsAny(e.Path, `/\`) {
				t.Fatalf("unsafe artifact path accepted: %q", e.Path)
			}
			if _, dup := seen[e.Path]; dup {
				t.Fatalf("duplicate artifact path accepted: %q", e.Path)
			}
			seen[e.Path] = struct{}{}
			if i > 0 && entries[i-1].Path >= e.Path {
				t.Fatalf("entries not strictly sorted: %q >= %q", entries[i-1].Path, e.Path)
			}
		}
		// Canonical round trip through FormatChecksumsText.
		formatted := FormatChecksumsText(entries)
		reparsed, err := ParseChecksumsText(formatted)
		if err != nil {
			t.Fatalf("reparsing formatted checksums failed: %v", err)
		}
		if !slices.Equal(entries, reparsed) {
			t.Fatalf("round-trip mismatch: %+v != %+v", entries, reparsed)
		}
	})
}

func FuzzVerifySBOM(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","component":{"type":"application","name":"zedhub","version":"0.1.0"},"components":[{"name":"example.com/a","version":"v1.0.0","license":"Apache-2.0"}]}`))
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","component":{"type":"application","name":"zedhub","version":"0.1.0"},"components":[]}`))
	f.Add([]byte(`{"bomFormat":"SPDX","specVersion":"2.3"}`))
	f.Add([]byte(`{`))
	f.Add([]byte(``))

	f.Fuzz(func(t *testing.T, data []byte) {
		report, err := VerifySBOM(data, SBOMVerifyOptions{AllowUnknownLicenses: true})
		if len(data) == 0 {
			if !errors.Is(err, ErrInvalidSBOM) {
				t.Fatalf("expected ErrInvalidSBOM for empty input, got %v", err)
			}
			return
		}
		if int64(len(data)) > maxMetadataSize {
			if !errors.Is(err, ErrMetadataTooLarge) {
				t.Fatalf("expected ErrMetadataTooLarge for len=%d, got %v", len(data), err)
			}
			return
		}
		if err != nil {
			return
		}
		if report == nil || report.ComponentCount != len(report.Dependencies) {
			t.Fatalf("inconsistent SBOM report: %+v", report)
		}
		seen := make(map[string]struct{}, len(report.Dependencies))
		for i, dep := range report.Dependencies {
			if dep.Name == "" || dep.Version == "" || dep.License == "" {
				t.Fatalf("accepted dependency with empty required field: %+v", dep)
			}
			key := dep.Name + "@" + dep.Version
			if _, dup := seen[key]; dup {
				t.Fatalf("accepted duplicate dependency %q", key)
			}
			seen[key] = struct{}{}
			if i > 0 {
				prev := report.Dependencies[i-1]
				if prev.Name > dep.Name || (prev.Name == dep.Name && prev.Version > dep.Version) {
					t.Fatalf("dependencies not sorted: %+v > %+v", prev, dep)
				}
			}
		}
	})
}
