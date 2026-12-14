package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestManifestIsCanonicalAndRoundTrips(t *testing.T) {
	m := Manifest{SourceRevision: "abc123", GoVersion: "go1.26.5", Target: "linux-amd64", Flags: []string{"-trimpath"}}
	first, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("manifest encoding is not deterministic")
	}
	var decoded Manifest
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SourceRevision != m.SourceRevision || decoded.Target != m.Target {
		t.Fatalf("round trip changed manifest: %#v", decoded)
	}
}

func TestCompareFilesAndChecksums(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	if equal, err := CompareFiles(a, b); err != nil || !equal {
		t.Fatalf("equal comparison = %v, %v", equal, err)
	}
	checksums, err := Checksums([]string{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if len(checksums) != 2 || checksums[0].Path != "a" || checksums[1].Path != "b" {
		t.Fatalf("checksums were not sorted: %#v", checksums)
	}
}

func TestEd25519VerificationRejectsUnsignedTamperedAndWrongKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("synthetic release artifact")
	signature, err := SignEd25519(artifact, private)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEd25519(artifact, signature, public); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	for name, candidate := range map[string]struct {
		artifact  []byte
		signature []byte
	}{
		"unsigned": {artifact: artifact},
		"tampered": {artifact: append([]byte(nil), artifact...), signature: signature},
	} {
		if name == "tampered" {
			candidate.artifact[0] ^= 1
		}
		if err := VerifyEd25519(candidate.artifact, candidate.signature, public); err == nil {
			t.Fatalf("%s artifact accepted", name)
		}
	}
	if err := VerifyEd25519(artifact, signature, otherPublic); err == nil {
		t.Fatal("wrong-key artifact accepted")
	}
	if !errors.Is(VerifyEd25519(artifact, signature, nil), ErrInvalidSignature) {
		t.Fatal("missing expected key did not return invalid-signature error")
	}
}

func TestEd25519VerifierRejectsOversizedArtifact(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const oversizeArtifactBytes = 64<<20 + 1
	reader := &repeatingReader{remaining: oversizeArtifactBytes}
	err = (Ed25519Verifier{PublicKey: public}).Verify(context.Background(), reader, nil)
	if !errors.Is(err, ErrArtifactTooLarge) {
		t.Fatalf("oversized artifact error = %v, want ErrArtifactTooLarge", err)
	}
}

type repeatingReader struct{ remaining int64 }

func (r *repeatingReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	clear(p[:n])
	r.remaining -= int64(n)
	return n, nil
}

func TestSBOMIsDeterministic(t *testing.T) {
	deps := []Dependency{{Name: "example.test/lib", Version: "v1.2.3", License: "Apache-2.0"}}
	one, err := GenerateSBOM("zedhub", "0.0.0-test", deps)
	if err != nil {
		t.Fatal(err)
	}
	two, err := GenerateSBOM("zedhub", "0.0.0-test", deps)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one, two) {
		t.Fatal("SBOM encoding is not deterministic")
	}
}

func TestDependenciesFromGoListJSONReadsOnlyLocalSPDXIdentifiers(t *testing.T) {
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "LICENSE"), []byte("SPDX-License-Identifier: Apache-2.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modules := []struct {
		Path    string
		Version string
		Dir     string
		Main    bool
	}{
		{Path: "example.test/known", Version: "v1.2.3", Dir: moduleDir},
		{Path: "example.test/unknown", Version: "v2.0.0", Dir: t.TempDir()},
		{Path: "zedhub", Main: true},
	}
	var input bytes.Buffer
	for _, module := range modules {
		encoded, err := json.Marshal(module)
		if err != nil {
			t.Fatal(err)
		}
		input.Write(encoded)
		input.WriteByte('\n')
	}
	dependencies, err := DependenciesFromGoListJSON(&input)
	if err != nil {
		t.Fatal(err)
	}
	if len(dependencies) != 2 {
		t.Fatalf("dependency count = %d, want 2", len(dependencies))
	}
	if dependencies[0].License != "Apache-2.0" || dependencies[1].License != "unknown" {
		t.Fatalf("licenses = %q and %q, want Apache-2.0 and unknown", dependencies[0].License, dependencies[1].License)
	}
}

func TestManifestVerifyAcceptsValidAndRejectsTampered(t *testing.T) {
	dir := t.TempDir()
	artifactPath := filepath.Join(dir, "zedhub-controller")
	if err := os.WriteFile(artifactPath, []byte("controller binary bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	checksums, err := Checksums([]string{artifactPath})
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	m := Manifest{
		SourceRevision: "abc123def456",
		GoVersion:      "go1.26.9",
		Target:         "linux-amd64",
		Flags:          []string{"-trimpath", "-buildvcs=false"},
		Artifact:       checksums[0].Path,
		SHA256:         checksums[0].SHA256,
	}
	if err := WriteManifest(manifestPath, m); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(manifestPath, artifactPath); err != nil {
		t.Fatalf("VerifyManifest valid failed: %v", err)
	}

	if err := os.WriteFile(artifactPath, []byte("tampered bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(manifestPath, artifactPath); err == nil {
		t.Fatal("VerifyManifest accepted tampered artifact")
	}
}

func TestChecksumsTextCompatibility(t *testing.T) {
	const digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, name := range []string{"zedhub windows.exe", "*literal", " leading and trailing "} {
		want := Checksum{Path: name, SHA256: digest}
		got, err := ParseChecksumsText(FormatChecksumsText([]Checksum{want}))
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("round trip %q: got %v, %v", name, got, err)
		}
	}
	for _, sep := range []string{" *", " ", "\t"} {
		got, err := ParseChecksumsText([]byte(digest + sep + "zedhub.exe\r\n"))
		if err != nil || len(got) != 1 || got[0].Path != "zedhub.exe" {
			t.Errorf("separator %q: got %v, %v", sep, got, err)
		}
	}
	for _, suffix := range []string{" *", " *..", " *zedhub\n" + digest + "  zedhub"} {
		if _, err := ParseChecksumsText([]byte(digest + suffix)); !errors.Is(err, ErrInvalidChecksum) {
			t.Errorf("suffix %q: got %v, want ErrInvalidChecksum", suffix, err)
		}
	}
}

func TestChecksumsTextWriteAndVerify(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "alpha.bin")
	b := filepath.Join(dir, "beta.bin")
	if err := os.WriteFile(a, []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("beta"), 0o600); err != nil {
		t.Fatal(err)
	}
	checksumsPath := filepath.Join(dir, "SHA256SUMS")
	if err := WriteChecksumsText(checksumsPath, []string{b, a}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksumsFile(checksumsPath, []string{a, b}); err != nil {
		t.Fatalf("VerifyChecksumsFile valid failed: %v", err)
	}

	// Missing artifact fails closed.
	if err := VerifyChecksumsFile(checksumsPath, []string{a}); err == nil {
		t.Fatal("VerifyChecksumsFile accepted missing artifact")
	}

	// Tampered artifact fails closed.
	if err := os.WriteFile(b, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksumsFile(checksumsPath, []string{a, b}); err == nil {
		t.Fatal("VerifyChecksumsFile accepted tampered artifact")
	}

	// Path traversal in checksum manifest fails closed.
	if _, err := ParseChecksumsText([]byte("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ../escape\n")); err == nil {
		t.Fatal("ParseChecksumsText accepted path traversal")
	}
}

func TestVerifySBOMEnforcesStructureDependenciesAndLicenses(t *testing.T) {
	deps := []Dependency{
		{Name: "example.test/a", Version: "v1.0.0", License: "Apache-2.0"},
		{Name: "example.test/b", Version: "v2.0.0", License: "MIT"},
	}
	raw, err := GenerateSBOM("zedhub", "0.0.0-test", deps)
	if err != nil {
		t.Fatal(err)
	}
	report, err := VerifySBOM(raw, SBOMVerifyOptions{
		ExpectedName:         "zedhub",
		ExpectedVersion:      "0.0.0-test",
		ExpectedDependencies: deps,
		CheckDependencies:    true,
	})
	if err != nil {
		t.Fatalf("VerifySBOM valid failed: %v", err)
	}
	if report.ComponentCount != 2 || report.UnknownLicenses != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Dependency mismatch fails closed.
	if _, err := VerifySBOM(raw, SBOMVerifyOptions{
		ExpectedName:         "zedhub",
		ExpectedVersion:      "0.0.0-test",
		ExpectedDependencies: deps[:1],
		CheckDependencies:    true,
	}); !errors.Is(err, ErrSBOMMismatch) {
		t.Fatalf("dependency mismatch err = %v, want ErrSBOMMismatch", err)
	}

	// Unknown license fails closed unless explicitly allowed.
	unknownRaw, err := GenerateSBOM("zedhub", "0.0.0-test", []Dependency{
		{Name: "example.test/u", Version: "v0.1.0", License: "unknown"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySBOM(unknownRaw, SBOMVerifyOptions{
		ExpectedName:    "zedhub",
		ExpectedVersion: "0.0.0-test",
	}); !errors.Is(err, ErrUnknownLicense) {
		t.Fatalf("unknown license err = %v, want ErrUnknownLicense", err)
	}
	allowedReport, err := VerifySBOM(unknownRaw, SBOMVerifyOptions{
		ExpectedName:         "zedhub",
		ExpectedVersion:      "0.0.0-test",
		AllowUnknownLicenses: true,
	})
	if err != nil || allowedReport.UnknownLicenses != 1 {
		t.Fatalf("allow unknown failed: report=%+v err=%v", allowedReport, err)
	}

	// Empty-dependency SBOM verifies cleanly with zero unknown licenses.
	emptyRaw, err := GenerateSBOM("zedhub", "0.0.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyReport, err := VerifySBOM(emptyRaw, SBOMVerifyOptions{
		ExpectedName:      "zedhub",
		ExpectedVersion:   "0.0.0-test",
		CheckDependencies: true,
	})
	if err != nil || emptyReport.ComponentCount != 0 {
		t.Fatalf("empty SBOM verify failed: report=%+v err=%v", emptyReport, err)
	}
}
