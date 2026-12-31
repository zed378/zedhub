package release

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// ErrConsoleDependency indicates an invalid console lockfile or a missing
// required field for a reviewed runtime npm package.
var ErrConsoleDependency = errors.New("invalid console runtime dependency")

// maxConsoleLockfileSize bounds console/package-lock.json when parsed offline.
const maxConsoleLockfileSize int64 = 4 << 20

// ConsoleRuntimePackage describes one npm package whose code ships in the
// built web console bundle.
type ConsoleRuntimePackage struct {
	Name      string
	Version   string
	License   string
	Integrity string
}

// PURL returns the Package URL (purl) for this npm package.
// Scoped package names encode '@' as '%40' per the purl specification.
func (p ConsoleRuntimePackage) PURL() string {
	if strings.HasPrefix(p.Name, "@") {
		scope, name, ok := strings.Cut(p.Name, "/")
		if ok {
			// url.PathEscape keeps '@' unescaped because RFC 3986 allows it in paths,
			// but the purl npm spec requires '%40' for the scope prefix.
			escapedScope := strings.ReplaceAll(url.PathEscape(scope), "@", "%40")
			return "pkg:npm/" + escapedScope + "/" + url.PathEscape(name) + "@" + p.Version
		}
	}
	return "pkg:npm/" + url.PathEscape(p.Name) + "@" + p.Version
}

// sha512Hex decodes an SRI "sha512-<base64>" integrity string into lowercase hex.
func (p ConsoleRuntimePackage) sha512Hex() (string, error) {
	encoded, ok := strings.CutPrefix(p.Integrity, "sha512-")
	if !ok || encoded == "" {
		return "", fmt.Errorf("%w: %s integrity must use sha512-", ErrConsoleDependency, p.Name)
	}
	sum, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("%w: %s integrity is not valid base64: %v", ErrConsoleDependency, p.Name, err)
	}
	if len(sum) != sha512.Size {
		return "", fmt.Errorf("%w: %s integrity length = %d, want %d", ErrConsoleDependency, p.Name, len(sum), sha512.Size)
	}
	return hex.EncodeToString(sum), nil
}

// consoleRuntimePackages is the reviewed list of npm packages with code in the
// browser bundle. A build on 2026-12-31 listed the modules of each chunk: Vite
// and Rolldown add small helpers, and nothing of esm-env remains. Repeat that
// when a dependency changes. Sorted.
var consoleRuntimePackages = []string{
	"@sveltejs/kit",
	"devalue",
	"rolldown",
	"svelte",
	"vite",
}

// consoleNonRuntimePackages lists npm packages from console/package.json or
// console/package-lock.json that may be imported in console/src (for example in
// tests or as types) without shipping code into the browser bundle.
var consoleNonRuntimePackages = []string{
	"@axe-core/playwright",
	"@playwright/test",
	"@sveltejs/adapter-static",
	"@sveltejs/ts-content-mapper",
	"@sveltejs/vite-plugin-svelte",
	"@types/node",
	"esm-env",
	"svelte-check",
	"typescript",
	"vitest",
}

// ConsoleRuntimePackageNames returns a copy of the reviewed runtime npm package list.
func ConsoleRuntimePackageNames() []string {
	out := make([]string, len(consoleRuntimePackages))
	copy(out, consoleRuntimePackages)
	return out
}

// ConsoleNonRuntimePackageNames returns a copy of the build/test-only npm package list.
func ConsoleNonRuntimePackageNames() []string {
	out := make([]string, len(consoleNonRuntimePackages))
	copy(out, consoleNonRuntimePackages)
	return out
}

type npmLockfile struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]npmLockPackage `json:"packages"`
}

type npmLockPackage struct {
	Version   string `json:"version"`
	License   string `json:"license"`
	Integrity string `json:"integrity"`
}

// ReadConsoleRuntimePackages reads an npm lockfile (lockfileVersion 3) with a
// strict size limit and returns name, version, license and integrity for every
// package in the reviewed runtime list. It fails closed if any listed package
// is missing or lacks version, license, or valid sha512 integrity.
func ReadConsoleRuntimePackages(lockfilePath string) ([]ConsoleRuntimePackage, error) {
	data, err := readBoundedFile(lockfilePath, maxConsoleLockfileSize, ErrMetadataTooLarge)
	if err != nil {
		return nil, fmt.Errorf("read console lockfile %q: %w", lockfilePath, err)
	}
	return ParseConsoleRuntimePackages(data, consoleRuntimePackages)
}

// ParseConsoleRuntimePackages parses npm lockfileVersion 3 JSON bytes and
// extracts the requested runtime packages in deterministic sorted order.
func ParseConsoleRuntimePackages(data []byte, requiredNames []string) ([]ConsoleRuntimePackage, error) {
	if int64(len(data)) > maxConsoleLockfileSize {
		return nil, ErrMetadataTooLarge
	}
	var lock npmLockfile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("%w: decode lockfile: %v", ErrConsoleDependency, err)
	}
	if lock.LockfileVersion != 3 {
		return nil, fmt.Errorf("%w: unsupported lockfileVersion %d (want 3)", ErrConsoleDependency, lock.LockfileVersion)
	}
	if len(lock.Packages) == 0 {
		return nil, fmt.Errorf("%w: lockfile contains no packages", ErrConsoleDependency)
	}

	names := make([]string, len(requiredNames))
	copy(names, requiredNames)
	sort.Strings(names)

	out := make([]ConsoleRuntimePackage, 0, len(names))
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			return nil, fmt.Errorf("%w: empty required package name", ErrConsoleDependency)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate required package %q", ErrConsoleDependency, name)
		}
		seen[name] = struct{}{}

		key := "node_modules/" + name
		entry, ok := lock.Packages[key]
		if !ok {
			return nil, fmt.Errorf("%w: package %q (%s) missing from lockfile", ErrConsoleDependency, name, key)
		}
		version := strings.TrimSpace(entry.Version)
		license := strings.TrimSpace(entry.License)
		integrity := strings.TrimSpace(entry.Integrity)
		if version == "" {
			return nil, fmt.Errorf("%w: package %q has no version in lockfile", ErrConsoleDependency, name)
		}
		if license == "" || strings.EqualFold(license, "unknown") {
			return nil, fmt.Errorf("%w: package %q has no license in lockfile", ErrConsoleDependency, name)
		}
		if integrity == "" {
			return nil, fmt.Errorf("%w: package %q has no integrity in lockfile", ErrConsoleDependency, name)
		}
		pkg := ConsoleRuntimePackage{
			Name:      name,
			Version:   version,
			License:   license,
			Integrity: integrity,
		}
		if _, err := pkg.sha512Hex(); err != nil {
			return nil, err
		}
		out = append(out, pkg)
	}
	return out, nil
}

// embedsConsole finds the file names that go:embed adds for a built console. A
// controller with only the placeholder page holds no npm code.
func embedsConsole(binary []byte) bool {
	return bytes.Contains(binary, []byte("dist/_app/immutable/"))
}

// EmbedsConsole reports whether the program at path holds a built web console.
func EmbedsConsole(path string) (bool, error) {
	data, err := readReleaseFile(path)
	if err != nil {
		return false, err
	}
	return embedsConsole(data), nil
}
