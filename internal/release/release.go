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

// maxArtifactSize is an initial P0-09 bound for the test verifier's buffered input.
const maxArtifactSize int64 = 64 << 20

// Manifest records deterministic inputs for one artifact build. It excludes
// timestamps and host-specific paths so identical inputs can be compared.
type Manifest struct {
	SourceRevision string   `json:"source_revision"`
	GoVersion      string   `json:"go_version"`
	Target         string   `json:"target"`
	Flags          []string `json:"flags,omitempty"`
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

func readReleaseFile(path string) (data []byte, err error) {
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
	return io.ReadAll(file)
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
		content, readErr := io.ReadAll(io.LimitReader(file, 64<<10))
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
