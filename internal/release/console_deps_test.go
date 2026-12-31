package release

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestReadConsoleRuntimePackagesFromRepoLockfile(t *testing.T) {
	lockPath := filepath.Join("..", "..", "console", "package-lock.json")
	pkgs, err := ReadConsoleRuntimePackages(lockPath)
	if err != nil {
		t.Fatalf("ReadConsoleRuntimePackages: %v", err)
	}
	want := []string{"@sveltejs/kit", "devalue", "rolldown", "svelte", "vite"}
	if len(pkgs) != len(want) {
		t.Fatalf("got %d runtime packages, want %d: %+v", len(pkgs), len(want), pkgs)
	}
	for i, name := range want {
		if pkgs[i].Name != name {
			t.Fatalf("pkgs[%d].Name = %q, want %q", i, pkgs[i].Name, name)
		}
		if pkgs[i].Version == "" || pkgs[i].License == "" || pkgs[i].Integrity == "" {
			t.Fatalf("pkgs[%d] incomplete: %+v", i, pkgs[i])
		}
	}
	if got := pkgs[0].PURL(); !strings.HasPrefix(got, "pkg:npm/%40sveltejs/kit@") {
		t.Fatalf("scoped PURL = %q", got)
	}
	if got := pkgs[3].PURL(); !strings.HasPrefix(got, "pkg:npm/svelte@") {
		t.Fatalf("unscoped PURL = %q", got)
	}
}

func TestParseConsoleRuntimePackagesRejectsInvalidInputs(t *testing.T) {
	// Construct a valid 64-byte base64 integrity string.
	validIntegrity := "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	validEntry := npmLockPackage{
		Version:   "1.0.0",
		License:   "MIT",
		Integrity: validIntegrity,
	}

	encode := func(lock npmLockfile) []byte {
		b, err := json.Marshal(lock)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	tests := []struct {
		name     string
		data     []byte
		required []string
		wantErr  error
	}{
		{
			name:    "invalid json",
			data:    []byte("{not json"),
			wantErr: ErrConsoleDependency,
		},
		{
			name: "wrong lockfile version",
			data: encode(npmLockfile{
				LockfileVersion: 2,
				Packages:        map[string]npmLockPackage{"node_modules/svelte": validEntry},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "missing listed package",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages:        map[string]npmLockPackage{"node_modules/other": validEntry},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "missing license",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": {Version: "5.0.0", Integrity: validIntegrity},
				},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "unknown license",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": {Version: "5.0.0", License: "unknown", Integrity: validIntegrity},
				},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "missing integrity",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": {Version: "5.0.0", License: "MIT"},
				},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "bad integrity prefix",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": {Version: "5.0.0", License: "MIT", Integrity: "sha256-abc"},
				},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "missing version",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": {License: "MIT", Integrity: validIntegrity},
				},
			}),
			required: []string{"svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name: "duplicate required package",
			data: encode(npmLockfile{
				LockfileVersion: 3,
				Packages: map[string]npmLockPackage{
					"node_modules/svelte": validEntry,
				},
			}),
			required: []string{"svelte", "svelte"},
			wantErr:  ErrConsoleDependency,
		},
		{
			name:    "oversized lockfile",
			data:    make([]byte, maxConsoleLockfileSize+1),
			wantErr: ErrMetadataTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConsoleRuntimePackages(tc.data, tc.required)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestConsoleSourceImportsAreClassified(t *testing.T) {
	srcDir := filepath.Join("..", "..", "console", "src")
	allowed := make(map[string]bool)
	for _, name := range ConsoleRuntimePackageNames() {
		allowed[name] = true
	}
	for _, name := range ConsoleNonRuntimePackageNames() {
		allowed[name] = true
	}

	// Match ES module imports/exports and dynamic import() specifiers.
	importPattern := regexp.MustCompile(`(?m)(?:^\s*(?:import|export)\s+(?:type\s+)?(?:[^'"\n]*?\s+from\s+)?|import\s*\(\s*)['"]([^'"]+)['"]`)

	seenImports := make(map[string]string)
	var unknown []string
	err := filepath.WalkDir(srcDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		ext := filepath.Ext(path)
		if ext != ".ts" && ext != ".js" && ext != ".svelte" && ext != ".css" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, match := range importPattern.FindAllSubmatch(data, -1) {
			spec := string(match[1])
			pkg := npmPackageFromSpecifier(spec)
			if pkg == "" {
				continue
			}
			seenImports[pkg] = spec
			if !allowed[pkg] {
				rel, _ := filepath.Rel(srcDir, path)
				unknown = append(unknown, rel+": "+spec+" (package "+pkg+")")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk console/src: %v", err)
	}
	sort.Strings(unknown)
	if len(unknown) > 0 {
		t.Fatalf("unclassified package imports in console/src:\n%s", strings.Join(unknown, "\n"))
	}
	var sortedSeen []string
	for pkg := range seenImports {
		sortedSeen = append(sortedSeen, pkg)
	}
	sort.Strings(sortedSeen)
	t.Logf("classified package imports found in console/src: %v", sortedSeen)

	staticDir := filepath.Join("..", "..", "console", "static")
	var staticFiles []string
	if err := filepath.WalkDir(staticDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(staticDir, path)
		staticFiles = append(staticFiles, rel)
		return nil
	}); err != nil {
		t.Fatalf("walk console/static: %v", err)
	}
	sort.Strings(staticFiles)
	t.Logf("static files in console/static: %v", staticFiles)
}

func npmPackageFromSpecifier(spec string) string {
	// Skip relative imports, project path aliases, SvelteKit virtual modules,
	// Node builtins, and CSS/URL references.
	if spec == "" ||
		strings.HasPrefix(spec, ".") ||
		strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "#") ||
		strings.HasPrefix(spec, "$app/") ||
		strings.HasPrefix(spec, "$env/") ||
		strings.HasPrefix(spec, "$lib/") ||
		strings.HasPrefix(spec, "$service-worker") ||
		strings.HasPrefix(spec, "node:") {
		return ""
	}
	if strings.HasPrefix(spec, "@") {
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return spec
	}
	pkg, _, _ := strings.Cut(spec, "/")
	return pkg
}
