// Package release contains test-only release-integrity helpers.
//
// The package deliberately has no cosign or network dependency. The verifier
// boundary is small so a P5 implementation can provide a cosign-bundle
// verifier without changing manifest, checksum, or test-harness contracts.
package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var ErrInvalidSignature = errors.New("invalid artifact signature")
var ErrArtifactTooLarge = errors.New("artifact exceeds size limit")
var ErrMetadataTooLarge = errors.New("metadata exceeds size limit")
var ErrInvalidManifest = errors.New("invalid build manifest")
var ErrInvalidChecksum = errors.New("invalid or mismatched checksum")
var ErrInvalidSBOM = errors.New("invalid SBOM")
var ErrUnknownLicense = errors.New("SBOM contains unknown dependency license")
var ErrSBOMMismatch = errors.New("SBOM does not match artifact build information")

// maxArtifactSize is an initial P0-09 bound for the test verifier's buffered input.
const maxArtifactSize int64 = 64 << 20

// maxLicenseBytes bounds how much of a module license file is classified.
const maxLicenseBytes = 64 << 10

// maxMetadataSize bounds release metadata files (manifests, checksums, SBOMs, bundles).
const maxMetadataSize int64 = 4 << 20

// Manifest records deterministic inputs for one artifact build. It excludes
// timestamps and host-specific paths so identical inputs can be compared.
type Manifest struct {
	SourceRevision string   `json:"source_revision"`
	GoVersion      string   `json:"go_version"`
	Target         string   `json:"target"`
	Flags          []string `json:"flags,omitempty"`
	Artifact       string   `json:"artifact,omitempty"`
	SHA256         string   `json:"sha256,omitempty"`
}

func (m Manifest) Marshal() ([]byte, error) {
	if m.SourceRevision == "" || m.GoVersion == "" || m.Target == "" {
		return nil, errors.New("manifest requires source_revision, go_version, and target")
	}
	flags := append([]string(nil), m.Flags...)
	m.Flags = flags
	return json.Marshal(m)
}

func WriteManifest(path string, m Manifest) error {
	b, err := m.Marshal()
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func ReadManifest(path string) (Manifest, error) {
	data, err := readBoundedFile(path, maxMetadataSize, ErrMetadataTooLarge)
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if m.SourceRevision == "" || m.GoVersion == "" || m.Target == "" {
		return Manifest{}, fmt.Errorf("%w: missing required fields", ErrInvalidManifest)
	}
	return m, nil
}

// VerifyManifest validates the manifest fields and, when the manifest records an
// artifact name or digest, verifies them against artifactPath.
func VerifyManifest(manifestPath, artifactPath string) error {
	m, err := ReadManifest(manifestPath)
	if err != nil {
		return err
	}
	if m.Artifact == "" && m.SHA256 == "" {
		return nil
	}
	if m.Artifact != "" && m.Artifact != filepath.Base(artifactPath) {
		return fmt.Errorf("%w: artifact name %q does not match %q", ErrInvalidManifest, filepath.Base(artifactPath), m.Artifact)
	}
	if m.SHA256 != "" {
		data, err := readReleaseFile(artifactPath)
		if err != nil {
			return fmt.Errorf("read artifact %q: %w", artifactPath, err)
		}
		digest := sha256.Sum256(data)
		actual := hex.EncodeToString(digest[:])
		if actual != strings.ToLower(m.SHA256) {
			return fmt.Errorf("%w: digest mismatch", ErrInvalidManifest)
		}
	}
	return nil
}

type Checksum struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func Checksums(paths []string) ([]Checksum, error) {
	result := make([]Checksum, 0, len(paths))
	for _, path := range paths {
		data, err := readReleaseFile(path)
		if err != nil {
			return nil, fmt.Errorf("read artifact %q: %w", path, err)
		}
		digest := sha256.Sum256(data)
		result = append(result, Checksum{Path: filepath.Base(path), SHA256: hex.EncodeToString(digest[:])})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func WriteChecksums(path string, artifacts []string) error {
	checksums, err := Checksums(artifacts)
	if err != nil {
		return err
	}
	b, err := json.Marshal(checksums)
	if err != nil {
		return fmt.Errorf("marshal checksums: %w", err)
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// FormatChecksumsText encodes sorted checksums in standard sha256sum text format.
func FormatChecksumsText(checksums []Checksum) []byte {
	sorted := append([]Checksum(nil), checksums...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	var buf bytes.Buffer
	for _, entry := range sorted {
		fmt.Fprintf(&buf, "%s  %s\n", strings.ToLower(entry.SHA256), entry.Path)
	}
	return buf.Bytes()
}

// WriteChecksumsText writes sorted SHA-256 checksums in sha256sum text format.
func WriteChecksumsText(path string, artifacts []string) error {
	if len(artifacts) == 0 {
		return fmt.Errorf("%w: no artifacts provided", ErrInvalidChecksum)
	}
	checksums, err := Checksums(artifacts)
	if err != nil {
		return err
	}
	return os.WriteFile(path, FormatChecksumsText(checksums), 0o600)
}

// ParseChecksumsText parses sha256sum-formatted lines and rejects malformed lines,
// duplicates, or path traversal names.
func ParseChecksumsText(data []byte) ([]Checksum, error) {
	if int64(len(data)) > maxMetadataSize {
		return nil, ErrMetadataTooLarge
	}
	seen := make(map[string]struct{})
	var out []Checksum
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		const width = sha256.Size * 2
		var digest, name string
		if len(line) >= width+2 && line[width] == ' ' && (line[width+1] == ' ' || line[width+1] == '*') {
			digest, name = line[:width], line[width+2:]
		} else {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				return nil, fmt.Errorf("%w: malformed checksum line", ErrInvalidChecksum)
			}
			digest, name = fields[0], fields[1]
		}
		digest = strings.ToLower(digest)
		if len(digest) != sha256.Size*2 {
			return nil, fmt.Errorf("%w: invalid sha256 digest length", ErrInvalidChecksum)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("%w: invalid sha256 hex", ErrInvalidChecksum)
		}
		if strings.TrimSpace(name) == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
			return nil, fmt.Errorf("%w: unsafe artifact name %q", ErrInvalidChecksum, name)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate entry for %q", ErrInvalidChecksum, name)
		}
		seen[name] = struct{}{}
		out = append(out, Checksum{Path: name, SHA256: digest})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: checksum manifest is empty", ErrInvalidChecksum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// VerifyChecksums requires a 1:1 digest match between expected entries and artifacts.
func VerifyChecksums(expected []Checksum, artifactPaths []string) error {
	if len(expected) == 0 || len(artifactPaths) == 0 {
		return fmt.Errorf("%w: empty expected list or artifact list", ErrInvalidChecksum)
	}
	actual, err := Checksums(artifactPaths)
	if err != nil {
		return err
	}
	if len(actual) != len(expected) {
		return fmt.Errorf("%w: artifact count %d does not match manifest count %d", ErrInvalidChecksum, len(actual), len(expected))
	}
	sortedExpected := append([]Checksum(nil), expected...)
	sort.Slice(sortedExpected, func(i, j int) bool { return sortedExpected[i].Path < sortedExpected[j].Path })
	for i := range sortedExpected {
		if actual[i].Path != sortedExpected[i].Path {
			return fmt.Errorf("%w: artifact mismatch %q != %q", ErrInvalidChecksum, actual[i].Path, sortedExpected[i].Path)
		}
		if actual[i].SHA256 != strings.ToLower(sortedExpected[i].SHA256) {
			return fmt.Errorf("%w: digest mismatch for %q", ErrInvalidChecksum, actual[i].Path)
		}
	}
	return nil
}

// VerifyChecksumsFile reads a sha256sum text or JSON checksum file and verifies
// every artifact in artifactPaths against it.
func VerifyChecksumsFile(checksumPath string, artifactPaths []string) error {
	data, err := readBoundedFile(checksumPath, maxMetadataSize, ErrMetadataTooLarge)
	if err != nil {
		return fmt.Errorf("read checksums %q: %w", checksumPath, err)
	}
	trimmed := bytes.TrimSpace(data)
	var expected []Checksum
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &expected); err != nil {
			return fmt.Errorf("%w: invalid checksum JSON: %v", ErrInvalidChecksum, err)
		}
	} else {
		expected, err = ParseChecksumsText(data)
		if err != nil {
			return err
		}
	}
	return VerifyChecksums(expected, artifactPaths)
}

func CompareFiles(left, right string) (bool, error) {
	a, err := readReleaseFile(left)
	if err != nil {
		return false, fmt.Errorf("read %q: %w", left, err)
	}
	b, err := readReleaseFile(right)
	if err != nil {
		return false, fmt.Errorf("read %q: %w", right, err)
	}
	return bytes.Equal(a, b), nil
}

// SignEd25519 is intended for disposable in-test identities only.
func SignEd25519(artifact []byte, privateKey ed25519.PrivateKey) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key")
	}
	return ed25519.Sign(privateKey, artifact), nil
}

// VerifyEd25519 requires the expected public key from trusted test setup. It
// never accepts a key supplied alongside an artifact.
func VerifyEd25519(artifact, signature []byte, expected ed25519.PublicKey) error {
	if len(expected) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(expected, artifact, signature) {
		return ErrInvalidSignature
	}
	return nil
}

// Verifier is the seam for a future cosign bundle verifier. The expected
// identity must be configured by the caller, never inferred from artifact data.
type Verifier interface {
	Verify(ctx context.Context, artifact io.Reader, signature []byte) error
}

type Ed25519Verifier struct{ PublicKey ed25519.PublicKey }

func (v Ed25519Verifier) Verify(ctx context.Context, artifact io.Reader, signature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(artifact, maxArtifactSize+1))
	if err != nil {
		return fmt.Errorf("read artifact: %w", err)
	}
	if int64(len(b)) > maxArtifactSize {
		return ErrArtifactTooLarge
	}
	return VerifyEd25519(b, signature, v.PublicKey)
}

func readReleaseFile(path string) ([]byte, error) {
	return readBoundedFile(path, maxArtifactSize, ErrArtifactTooLarge)
}

func readBoundedFile(path string, limit int64, tooLargeErr error) (data []byte, err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	file, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, tooLargeErr
	}
	return data, nil
}

type Dependency struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	License string `json:"license"`
}

type sbom struct {
	BOMFormat   string        `json:"bomFormat"`
	SpecVersion string        `json:"specVersion"`
	Component   sbomComponent `json:"component"`
	Components  []Dependency  `json:"components"`
}

type sbomComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func GenerateSBOM(name, version string, dependencies []Dependency) ([]byte, error) {
	if name == "" || version == "" {
		return nil, errors.New("SBOM requires name and version")
	}
	deps := make([]Dependency, len(dependencies))
	copy(deps, dependencies)
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Name == deps[j].Name {
			return deps[i].Version < deps[j].Version
		}
		return deps[i].Name < deps[j].Name
	})
	out := sbom{BOMFormat: "CycloneDX", SpecVersion: "1.5", Component: sbomComponent{Type: "application", Name: name, Version: version}, Components: deps}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("marshal SBOM: %w", err)
	}
	return append(b, '\n'), nil
}

// SBOMVerifyOptions controls CycloneDX inventory validation.
type SBOMVerifyOptions struct {
	ExpectedName         string
	ExpectedVersion      string
	ExpectedDependencies []Dependency
	CheckDependencies    bool
	AllowUnknownLicenses bool
}

// SBOMReport summarizes validated SBOM contents.
type SBOMReport struct {
	ComponentCount  int
	UnknownLicenses int
	Dependencies    []Dependency
}

// VerifySBOM validates CycloneDX structure, dependency identity, license completeness,
// and optionally reconciles components against ExpectedDependencies.
func VerifySBOM(sbomJSON []byte, opts SBOMVerifyOptions) (*SBOMReport, error) {
	if len(sbomJSON) == 0 {
		return nil, fmt.Errorf("%w: empty SBOM", ErrInvalidSBOM)
	}
	if int64(len(sbomJSON)) > maxMetadataSize {
		return nil, ErrMetadataTooLarge
	}
	var parsed sbom
	if err := json.Unmarshal(sbomJSON, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSBOM, err)
	}
	if parsed.BOMFormat != "CycloneDX" || parsed.SpecVersion != "1.5" {
		return nil, fmt.Errorf("%w: unsupported format %q/%q", ErrInvalidSBOM, parsed.BOMFormat, parsed.SpecVersion)
	}
	if parsed.Component.Type != "application" || parsed.Component.Name == "" || parsed.Component.Version == "" {
		return nil, fmt.Errorf("%w: invalid root component", ErrInvalidSBOM)
	}
	if opts.ExpectedName != "" && parsed.Component.Name != opts.ExpectedName {
		return nil, fmt.Errorf("%w: component name %q != %q", ErrInvalidSBOM, parsed.Component.Name, opts.ExpectedName)
	}
	if opts.ExpectedVersion != "" && parsed.Component.Version != opts.ExpectedVersion {
		return nil, fmt.Errorf("%w: component version %q != %q", ErrInvalidSBOM, parsed.Component.Version, opts.ExpectedVersion)
	}

	seen := make(map[string]struct{}, len(parsed.Components))
	unknownCount := 0
	actualDeps := make([]Dependency, len(parsed.Components))
	copy(actualDeps, parsed.Components)
	for _, dep := range actualDeps {
		if dep.Name == "" || dep.Version == "" || dep.License == "" {
			return nil, fmt.Errorf("%w: component missing name, version, or license", ErrInvalidSBOM)
		}
		key := dep.Name + "@" + dep.Version
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: duplicate component %s", ErrInvalidSBOM, key)
		}
		seen[key] = struct{}{}
		if strings.EqualFold(dep.License, "unknown") {
			unknownCount++
		}
	}
	sort.Slice(actualDeps, func(i, j int) bool {
		if actualDeps[i].Name == actualDeps[j].Name {
			return actualDeps[i].Version < actualDeps[j].Version
		}
		return actualDeps[i].Name < actualDeps[j].Name
	})

	report := &SBOMReport{
		ComponentCount:  len(actualDeps),
		UnknownLicenses: unknownCount,
		Dependencies:    actualDeps,
	}

	if opts.CheckDependencies {
		expectedDeps := make([]Dependency, len(opts.ExpectedDependencies))
		copy(expectedDeps, opts.ExpectedDependencies)
		sort.Slice(expectedDeps, func(i, j int) bool {
			if expectedDeps[i].Name == expectedDeps[j].Name {
				return expectedDeps[i].Version < expectedDeps[j].Version
			}
			return expectedDeps[i].Name < expectedDeps[j].Name
		})
		if len(actualDeps) != len(expectedDeps) {
			return report, fmt.Errorf("%w: component count %d != expected %d", ErrSBOMMismatch, len(actualDeps), len(expectedDeps))
		}
		for i := range actualDeps {
			if actualDeps[i] != expectedDeps[i] {
				return report, fmt.Errorf("%w: component %+v != expected %+v", ErrSBOMMismatch, actualDeps[i], expectedDeps[i])
			}
		}
	}

	if unknownCount > 0 && !opts.AllowUnknownLicenses {
		return report, fmt.Errorf("%w: %d component(s) have unknown license", ErrUnknownLicense, unknownCount)
	}
	return report, nil
}

type artifactSBOMDocument struct {
	BOMFormat    string                   `json:"bomFormat"`
	SpecVersion  string                   `json:"specVersion"`
	Version      int                      `json:"version"`
	Metadata     artifactSBOMMetadata     `json:"metadata"`
	Components   []artifactSBOMComponent  `json:"components"`
	Dependencies []artifactSBOMDependency `json:"dependencies"`
}

type artifactSBOMMetadata struct {
	Component artifactSBOMComponent `json:"component"`
}

type artifactSBOMComponent struct {
	Type       string                 `json:"type"`
	Name       string                 `json:"name"`
	Version    string                 `json:"version,omitempty"`
	BOMRef     string                 `json:"bom-ref,omitempty"`
	PURL       string                 `json:"purl,omitempty"`
	Hashes     []artifactSBOMHash     `json:"hashes,omitempty"`
	Licenses   []artifactSBOMLicense  `json:"licenses,omitempty"`
	Properties []artifactSBOMProperty `json:"properties,omitempty"`
}

type artifactSBOMHash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type artifactSBOMLicense struct {
	License artifactSBOMLicenseDetails `json:"license"`
}

type artifactSBOMLicenseDetails struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type artifactSBOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type artifactSBOMDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type artifactModule struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Sum            string `json:"sum"`
	ReplacePath    string `json:"replace_path,omitempty"`
	ReplaceVersion string `json:"replace_version,omitempty"`
	ReplaceSum     string `json:"replace_sum,omitempty"`
	License        string `json:"license"`
}

type artifactSnapshot struct {
	Name         string
	GoVersion    string
	MainPath     string
	MainVersion  string
	MainSum      string
	SHA256       string
	HasConsole   bool
	Dependencies []artifactModule
}

// GenerateArtifactSBOM derives a deterministic CycloneDX document from the
// build information embedded in each shipped artifact. License lookup reads
// only the local module cache and leaves unavailable identifiers as unknown.
func GenerateArtifactSBOM(version string, artifactPaths []string, moduleCache string) ([]byte, error) {
	return GenerateArtifactSBOMWithConsole(version, artifactPaths, moduleCache, "")
}

// GenerateArtifactSBOMWithConsole also adds the npm packages of the web console
// to each program that embeds a built console. Such a program needs the
// lockfile; for every other program the path has no effect.
func GenerateArtifactSBOMWithConsole(version string, artifactPaths []string, moduleCache, consoleLockPath string) ([]byte, error) {
	if version == "" || len(artifactPaths) == 0 {
		return nil, errors.New("SBOM requires a version and at least one artifact")
	}
	artifacts := make([]artifactSnapshot, 0, len(artifactPaths))
	seenNames := make(map[string]struct{}, len(artifactPaths))
	hasConsole := false
	for _, path := range artifactPaths {
		snapshot, err := readArtifactSnapshot(path, moduleCache)
		if err != nil {
			return nil, fmt.Errorf("inspect artifact %q: %w", path, err)
		}
		if _, exists := seenNames[snapshot.Name]; exists {
			return nil, fmt.Errorf("duplicate artifact name %q", snapshot.Name)
		}
		seenNames[snapshot.Name] = struct{}{}
		hasConsole = hasConsole || snapshot.HasConsole
		artifacts = append(artifacts, snapshot)
	}
	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].Name < artifacts[j].Name })

	var consolePkgs []ConsoleRuntimePackage
	if hasConsole {
		if consoleLockPath == "" {
			return nil, errors.New("a program embeds the web console, but no console lockfile was given")
		}
		var err error
		consolePkgs, err = ReadConsoleRuntimePackages(consoleLockPath)
		if err != nil {
			return nil, err
		}
	}

	doc := artifactSBOMDocument{
		BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		Metadata: artifactSBOMMetadata{Component: artifactSBOMComponent{Type: "application", Name: "zedhub", Version: version}},
	}
	moduleComponents := make(map[string]artifactSBOMComponent)
	for _, artifact := range artifacts {
		artifactRef := "artifact:" + artifact.Name
		properties := make([]artifactSBOMProperty, 0, 4)
		properties = appendArtifactSBOMProperty(properties, "go.version", artifact.GoVersion)
		properties = appendArtifactSBOMProperty(properties, "go.main.path", artifact.MainPath)
		properties = appendArtifactSBOMProperty(properties, "go.main.version", artifact.MainVersion)
		properties = appendArtifactSBOMProperty(properties, "go.main.sum", artifact.MainSum)
		doc.Components = append(doc.Components, artifactSBOMComponent{
			Type: "application", Name: artifact.Name, Version: version, BOMRef: artifactRef,
			Hashes: []artifactSBOMHash{{Algorithm: "SHA-256", Content: artifact.SHA256}}, Properties: properties,
		})
		moduleRefs := make([]string, 0, len(artifact.Dependencies))
		for _, dependency := range artifact.Dependencies {
			ref := artifactModuleRef(dependency)
			moduleRefs = append(moduleRefs, ref)
			if _, exists := moduleComponents[ref]; exists {
				continue
			}
			license := artifactSBOMLicenseDetails{}
			if strings.EqualFold(dependency.License, "unknown") {
				license.Name = "unknown"
			} else {
				license.ID = dependency.License
			}
			dependencyProperties := make([]artifactSBOMProperty, 0, 4)
			dependencyProperties = appendArtifactSBOMProperty(dependencyProperties, "go.sum", dependency.Sum)
			dependencyProperties = appendArtifactSBOMProperty(dependencyProperties, "go.replace.path", dependency.ReplacePath)
			dependencyProperties = appendArtifactSBOMProperty(dependencyProperties, "go.replace.version", dependency.ReplaceVersion)
			dependencyProperties = appendArtifactSBOMProperty(dependencyProperties, "go.replace.sum", dependency.ReplaceSum)
			moduleComponents[ref] = artifactSBOMComponent{
				Type: "library", Name: dependency.Name, Version: dependency.Version, BOMRef: ref,
				Licenses:   []artifactSBOMLicense{{License: license}},
				Properties: dependencyProperties,
			}
		}
		if artifact.HasConsole {
			for _, pkg := range consolePkgs {
				purl := pkg.PURL()
				moduleRefs = append(moduleRefs, purl)
				if _, exists := moduleComponents[purl]; exists {
					continue
				}
				sha512Hex, err := pkg.sha512Hex()
				if err != nil {
					return nil, err
				}
				moduleComponents[purl] = artifactSBOMComponent{
					Type:     "library",
					Name:     pkg.Name,
					Version:  pkg.Version,
					BOMRef:   purl,
					PURL:     purl,
					Hashes:   []artifactSBOMHash{{Algorithm: "SHA-512", Content: sha512Hex}},
					Licenses: []artifactSBOMLicense{{License: artifactSBOMLicenseDetails{ID: pkg.License}}},
					Properties: []artifactSBOMProperty{
						{Name: "npm.integrity", Value: pkg.Integrity},
					},
				}
			}
		}
		sort.Strings(moduleRefs)
		doc.Dependencies = append(doc.Dependencies, artifactSBOMDependency{Ref: artifactRef, DependsOn: moduleRefs})
	}
	moduleRefs := make([]string, 0, len(moduleComponents))
	for ref := range moduleComponents {
		moduleRefs = append(moduleRefs, ref)
	}
	sort.Strings(moduleRefs)
	for _, ref := range moduleRefs {
		doc.Components = append(doc.Components, moduleComponents[ref])
	}
	sort.Slice(doc.Components, func(i, j int) bool { return doc.Components[i].BOMRef < doc.Components[j].BOMRef })
	sort.Slice(doc.Dependencies, func(i, j int) bool { return doc.Dependencies[i].Ref < doc.Dependencies[j].Ref })
	encoded, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal artifact SBOM: %w", err)
	}
	return append(encoded, '\n'), nil
}

func appendArtifactSBOMProperty(properties []artifactSBOMProperty, name, value string) []artifactSBOMProperty {
	if value == "" {
		return properties
	}
	return append(properties, artifactSBOMProperty{Name: name, Value: value})
}

// VerifyArtifactSBOM requires exact deterministic agreement between the SBOM
// and the supplied artifacts' build information and byte digests.
func VerifyArtifactSBOM(sbomJSON []byte, version string, artifactPaths []string, moduleCache string, allowUnknownLicenses bool) error {
	return VerifyArtifactSBOMWithConsole(sbomJSON, version, artifactPaths, moduleCache, "", allowUnknownLicenses)
}

// VerifyArtifactSBOMWithConsole is VerifyArtifactSBOM for programs that may
// embed the web console.
func VerifyArtifactSBOMWithConsole(sbomJSON []byte, version string, artifactPaths []string, moduleCache, consoleLockPath string, allowUnknownLicenses bool) error {
	if len(sbomJSON) == 0 || int64(len(sbomJSON)) > maxMetadataSize {
		return fmt.Errorf("%w: empty or oversized SBOM", ErrInvalidSBOM)
	}
	var supplied artifactSBOMDocument
	if err := json.Unmarshal(sbomJSON, &supplied); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSBOM, err)
	}
	if supplied.BOMFormat != "CycloneDX" || supplied.SpecVersion != "1.5" || supplied.Version != 1 {
		return fmt.Errorf("%w: unsupported CycloneDX format", ErrInvalidSBOM)
	}
	expected, err := GenerateArtifactSBOMWithConsole(version, artifactPaths, moduleCache, consoleLockPath)
	if err != nil {
		return err
	}
	if !allowUnknownLicenses {
		for _, component := range supplied.Components {
			for _, license := range component.Licenses {
				if strings.EqualFold(license.License.ID, "unknown") || strings.EqualFold(license.License.Name, "unknown") {
					return ErrUnknownLicense
				}
			}
		}
	}
	if !bytes.Equal(sbomJSON, expected) {
		return ErrSBOMMismatch
	}
	return nil
}

// artifactSBOMName qualifies the file name with its target platform, because
// one release ships the same binary name for several GOOS/GOARCH pairs.
func artifactSBOMName(path string, info *buildinfo.BuildInfo) string {
	settings := make(map[string]string, len(info.Settings))
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	name := filepath.Base(path)
	if goos, goarch := settings["GOOS"], settings["GOARCH"]; goos != "" && goarch != "" {
		name += "_" + goos + "_" + goarch
		if goarm := settings["GOARM"]; goarm != "" {
			name += "v" + goarm
		}
	}
	return name
}

func readArtifactSnapshot(path, moduleCache string) (artifactSnapshot, error) {
	data, err := readReleaseFile(path)
	if err != nil {
		return artifactSnapshot{}, err
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return artifactSnapshot{}, fmt.Errorf("read embedded Go build information: %w", err)
	}
	if info.Main.Path == "" {
		return artifactSnapshot{}, errors.New("embedded Go build information has no main module")
	}
	digest := sha256.Sum256(data)
	snapshot := artifactSnapshot{
		Name: artifactSBOMName(path, info), GoVersion: info.GoVersion,
		MainPath: info.Main.Path, MainVersion: info.Main.Version, MainSum: info.Main.Sum,
		SHA256:     hex.EncodeToString(digest[:]),
		HasConsole: embedsConsole(data),
	}
	for _, dependency := range info.Deps {
		if dependency == nil || dependency.Path == "" || dependency.Version == "" {
			return artifactSnapshot{}, errors.New("embedded Go dependency is missing path or version")
		}
		entry := artifactModule{Name: dependency.Path, Version: dependency.Version, Sum: dependency.Sum}
		moduleDir := filepath.Join(moduleCache, escapeModuleCachePart(dependency.Path)+"@"+escapeModuleCachePart(dependency.Version))
		if dependency.Replace != nil {
			entry.ReplacePath = dependency.Replace.Path
			entry.ReplaceVersion = dependency.Replace.Version
			entry.ReplaceSum = dependency.Replace.Sum
			if dependency.Replace.Version == "" {
				moduleDir = dependency.Replace.Path
				if !filepath.IsAbs(moduleDir) {
					moduleDir, err = filepath.Abs(moduleDir)
					if err != nil {
						return artifactSnapshot{}, fmt.Errorf("resolve local replacement for %s: %w", dependency.Path, err)
					}
				}
			} else {
				moduleDir = filepath.Join(moduleCache, escapeModuleCachePart(dependency.Replace.Path)+"@"+escapeModuleCachePart(dependency.Replace.Version))
			}
		}
		entry.License, err = licenseFromModuleDir(moduleDir)
		if err != nil {
			return artifactSnapshot{}, fmt.Errorf("read license metadata for %s: %w", dependency.Path, err)
		}
		snapshot.Dependencies = append(snapshot.Dependencies, entry)
	}
	sort.Slice(snapshot.Dependencies, func(i, j int) bool {
		if snapshot.Dependencies[i].Name == snapshot.Dependencies[j].Name {
			return snapshot.Dependencies[i].Version < snapshot.Dependencies[j].Version
		}
		return snapshot.Dependencies[i].Name < snapshot.Dependencies[j].Name
	})
	return snapshot, nil
}

func escapeModuleCachePart(value string) string {
	var escaped strings.Builder
	for _, character := range value {
		if character >= 'A' && character <= 'Z' {
			escaped.WriteByte('!')
			escaped.WriteRune(character + ('a' - 'A'))
		} else {
			escaped.WriteRune(character)
		}
	}
	return escaped.String()
}

func artifactModuleRef(dependency artifactModule) string {
	encoded, _ := json.Marshal(dependency)
	digest := sha256.Sum256(encoded)
	return "module:" + hex.EncodeToString(digest[:])
}

// DependenciesFromGoListJSON converts `go list -m -json all` output into the P0-09
// offline inventory. Licenses require explicit SPDX headers in cached module files;
// an unrecognized or unavailable license stays unknown rather than being guessed.
func DependenciesFromGoListJSON(input io.Reader) ([]Dependency, error) {
	type module struct {
		Path    string `json:"Path"`
		Version string `json:"Version"`
		Dir     string `json:"Dir"`
		Main    bool   `json:"Main"`
		Replace *struct {
			Dir string `json:"Dir"`
		} `json:"Replace"`
	}

	decoder := json.NewDecoder(input)
	var dependencies []Dependency
	for {
		var entry module
		if err := decoder.Decode(&entry); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode go module list: %w", err)
		}
		if entry.Main {
			continue
		}
		if entry.Path == "" || entry.Version == "" {
			return nil, errors.New("go module list entry is missing path or version")
		}
		moduleDir := entry.Dir
		if moduleDir == "" && entry.Replace != nil {
			moduleDir = entry.Replace.Dir
		}
		license, err := licenseFromModuleDir(moduleDir)
		if err != nil {
			return nil, fmt.Errorf("read license metadata for %s: %w", entry.Path, err)
		}
		dependencies = append(dependencies, Dependency{
			Name: entry.Path, Version: entry.Version, License: license,
		})
	}
	return dependencies, nil
}

func licenseFromModuleDir(moduleDir string) (license string, err error) {
	if moduleDir == "" {
		return "unknown", nil
	}
	root, err := os.OpenRoot(moduleDir)
	if err != nil {
		return "unknown", nil
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	for _, name := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt", "COPYING.md"} {
		file, err := root.Open(name)
		if err != nil {
			continue
		}
		content, readErr := io.ReadAll(io.LimitReader(file, maxLicenseBytes))
		closeErr := file.Close()
		if closeErr != nil {
			return "unknown", closeErr
		}
		if readErr != nil {
			continue
		}
		const marker = "SPDX-License-Identifier:"
		if index := strings.Index(string(content), marker); index >= 0 {
			line := strings.SplitN(string(content[index+len(marker):]), "\n", 2)[0]
			if identifier := strings.TrimSpace(line); identifier != "" {
				return identifier, nil
			}
		}
	}
	return "unknown", nil
}
