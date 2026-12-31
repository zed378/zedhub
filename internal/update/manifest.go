package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/zed378/zedhub/internal/strictjson"
)

const (
	// MaxManifestBytes bounds raw manifest.json input (initial value).
	MaxManifestBytes = 1 << 20
	// MaxFileBytes matches internal/release.maxArtifactSize (initial value).
	MaxFileBytes int64 = 64 << 20
	// MaxFiles bounds the number of entries in one manifest (initial value).
	MaxFiles = 64
	// ManifestSchemaVersion is the only accepted manifest schema version.
	ManifestSchemaVersion = 1

	maxComponentBytes = 64
	maxTargetBytes    = 64
	maxFileNameBytes  = 128
	sha256HexLen      = sha256.Size * 2
)

// Manifest lists the release version and the files for each component and target (ADR-234).
type Manifest struct {
	SchemaVersion int            `json:"schemaVersion"`
	Version       string         `json:"version"`
	Files         []ManifestFile `json:"files"`
}

// ManifestFile describes one binary file for a component and target.
type ManifestFile struct {
	Component string `json:"component"`
	Target    string `json:"target"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
}

// ParseManifest strictly parses and validates a bounded manifest.json document.
// Callers must verify the Sigstore bundle over data before calling ParseManifest
// directly; VerifyRelease enforces that order.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) == 0 {
		return Manifest{}, fmt.Errorf("%w: empty manifest", ErrInvalidManifest)
	}
	if len(data) > MaxManifestBytes {
		return Manifest{}, ErrManifestTooLarge
	}
	if err := strictjson.Check(data); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Manifest{}, fmt.Errorf("%w: expected JSON object", ErrInvalidManifest)
	}

	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}

	if m.SchemaVersion != ManifestSchemaVersion {
		return Manifest{}, fmt.Errorf("%w: unsupported schemaVersion", ErrInvalidManifest)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return Manifest{}, fmt.Errorf("%w: %v", ErrInvalidManifest, err)
	}
	if len(m.Files) == 0 || len(m.Files) > MaxFiles {
		return Manifest{}, fmt.Errorf("%w: invalid file count", ErrInvalidManifest)
	}

	seenEntry := make(map[string]struct{}, len(m.Files))
	seenName := make(map[string]struct{}, len(m.Files))
	for _, f := range m.Files {
		if err := validateManifestFile(f); err != nil {
			return Manifest{}, err
		}
		entryKey := f.Component + "\x00" + f.Target
		if _, dup := seenEntry[entryKey]; dup {
			return Manifest{}, fmt.Errorf("%w: duplicate component and target", ErrInvalidManifest)
		}
		seenEntry[entryKey] = struct{}{}

		nameKey := f.Target + "\x00" + f.Name
		if _, dup := seenName[nameKey]; dup {
			return Manifest{}, fmt.Errorf("%w: duplicate file name for target", ErrInvalidManifest)
		}
		seenName[nameKey] = struct{}{}
	}
	return m, nil
}

// Select returns a copy of all manifest entries matching target.
func (m Manifest) Select(target string) ([]ManifestFile, error) {
	if !isValidTarget(target) {
		return nil, ErrTargetNotFound
	}
	var out []ManifestFile
	for _, f := range m.Files {
		if f.Target == target {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, ErrTargetNotFound
	}
	return out, nil
}

func validateManifestFile(f ManifestFile) error {
	if !isValidComponent(f.Component) {
		return fmt.Errorf("%w: invalid component", ErrInvalidManifest)
	}
	if !isValidTarget(f.Target) {
		return fmt.Errorf("%w: invalid target", ErrInvalidManifest)
	}
	if !isValidFileName(f.Name) {
		return fmt.Errorf("%w: invalid file name", ErrInvalidManifest)
	}
	if f.Size <= 0 || f.Size > MaxFileBytes {
		return fmt.Errorf("%w: invalid file size", ErrInvalidManifest)
	}
	if !isLowerHexSHA256(f.SHA256) {
		return fmt.Errorf("%w: invalid sha256 digest", ErrInvalidManifest)
	}
	return nil
}

func isValidComponent(s string) bool {
	if len(s) == 0 || len(s) > maxComponentBytes {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return false
		}
		if !isLower && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func isValidTarget(s string) bool {
	if len(s) == 0 || len(s) > maxTargetBytes {
		return false
	}
	osName, arch, ok := strings.Cut(s, "-")
	if !ok || osName == "" || arch == "" || strings.Contains(arch, "-") {
		return false
	}
	return isLowerAlnum(osName) && isLowerAlnum(arch)
}

func isLowerAlnum(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return len(s) > 0
}

func isValidFileName(name string) bool {
	if len(name) == 0 || len(name) > maxFileNameBytes {
		return false
	}
	if name == "." || name == ".." || strings.TrimSpace(name) != name {
		return false
	}
	if strings.ContainsAny(name, `/\:`) || path.Base(name) != name {
		return false
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

func isLowerHexSHA256(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
