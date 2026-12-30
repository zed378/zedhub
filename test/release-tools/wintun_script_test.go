package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWintunScriptRejectsWrongArchive(t *testing.T) {
	bashPath := requireWintunTestTools(t)
	scriptBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "wintun.sh"))
	if err != nil {
		t.Fatal(err)
	}
	adapterBytes, err := os.ReadFile(filepath.Join("..", "..", "internal", "agent", "wg", "adapter_windows.go"))
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	scriptPath, distDir, archivePath, binDir, marker := setupWintunFixture(t, root, scriptBytes, adapterBytes, true)

	out, runErr := runWintunScript(t, bashPath, scriptPath, archivePath, distDir, binDir)
	if runErr == nil {
		t.Fatalf("wintun.sh accepted wrong archive:\n%s", out)
	}
	if !strings.Contains(out, "SHA-256 mismatch") {
		t.Fatalf("unexpected error output:\n%s", out)
	}
	assertAbsent(t, marker, "unzip ran before archive SHA-256 check")
	assertAbsent(t, distDir, "output directory was created on failure")
}

func TestWintunScriptRejectsMissingOrMalformedSum(t *testing.T) {
	bashPath := requireWintunTestTools(t)
	scriptBytes, err := os.ReadFile(filepath.Join("..", "..", "scripts", "wintun.sh"))
	if err != nil {
		t.Fatal(err)
	}

	const (
		validAMD64 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
		validARM64 = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
	)

	cases := []struct {
		name      string
		hasFile   bool
		adapterGo string
		wantText  string
	}{
		{
			name:     "missing_adapter_file",
			hasFile:  false,
			wantText: "adapter_windows.go",
		},
		{
			name:      "missing_amd64",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"arm64\": \"" + validARM64 + "\",\n}\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "missing_arm64",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"" + validAMD64 + "\",\n}\n",
			wantText:  "wintunSums[arm64]",
		},
		{
			name:      "malformed_short",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"abcd\",\n\t\"arm64\": \"" + validARM64 + "\",\n}\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "malformed_uppercase",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"" + strings.ToUpper(validAMD64) + "\",\n\t\"arm64\": \"" + validARM64 + "\",\n}\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "malformed_nonhex",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"g" + validAMD64[1:] + "\",\n\t\"arm64\": \"" + validARM64 + "\",\n}\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "duplicate_amd64",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"" + validAMD64 + "\",\n\t\"amd64\": \"" + validAMD64 + "\",\n\t\"arm64\": \"" + validARM64 + "\",\n}\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "missing_map",
			hasFile:   true,
			adapterGo: "package wg\n",
			wantText:  "wintunSums[amd64]",
		},
		{
			name:      "unclosed_map",
			hasFile:   true,
			adapterGo: "package wg\nvar wintunSums = map[string]string{\n\t\"amd64\": \"" + validAMD64 + "\",\n\t\"arm64\": \"" + validARM64 + "\",\n",
			wantText:  "wintunSums[amd64]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			scriptPath, distDir, archivePath, binDir, marker := setupWintunFixture(t, root, scriptBytes, []byte(tc.adapterGo), tc.hasFile)

			out, runErr := runWintunScript(t, bashPath, scriptPath, archivePath, distDir, binDir)
			if runErr == nil {
				t.Fatalf("wintun.sh accepted %s:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.wantText) {
				t.Fatalf("output %q missing %q", out, tc.wantText)
			}
			assertAbsent(t, marker, "unzip ran despite invalid expected sum")
			assertAbsent(t, distDir, "output directory was created on failure")
		})
	}
}

func requireWintunTestTools(t *testing.T) string {
	t.Helper()
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is required for scripts/wintun.sh tests")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk is required for scripts/wintun.sh tests")
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		if _, err := exec.LookPath("shasum"); err != nil {
			t.Skip("sha256sum or shasum is required for scripts/wintun.sh tests")
		}
	}
	return bashPath
}

func setupWintunFixture(t *testing.T, root string, scriptBytes, adapterBytes []byte, writeAdapter bool) (scriptPath, distDir, archivePath, binDir, marker string) {
	t.Helper()
	scriptDir := filepath.Join(root, "scripts")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scriptPath = filepath.Join(scriptDir, "wintun.sh")
	if err := os.WriteFile(scriptPath, scriptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if writeAdapter {
		wgDir := filepath.Join(root, "internal", "agent", "wg")
		if err := os.MkdirAll(wgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wgDir, "adapter_windows.go"), adapterBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	distDir = filepath.Join(root, "dist")
	archivePath = filepath.Join(root, "synthetic-wintun.zip")
	writeSyntheticZip(t, archivePath)

	binDir = filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(root, "unzip-called")
	// Fail immediately if the script tries to open the archive before verifying it.
	escapedMarker := strings.ReplaceAll(filepath.ToSlash(marker), "'", "'\\''")
	sentinel := "#!/usr/bin/env bash\n: > '" + escapedMarker + "'\nexit 99\n"
	if err := os.WriteFile(filepath.Join(binDir, "unzip"), []byte(sentinel), 0o700); err != nil { // #nosec G306 -- executable test stub in temp dir
		t.Fatal(err)
	}
	return scriptPath, distDir, archivePath, binDir, marker
}

func writeSyntheticZip(t *testing.T, path string) {
	t.Helper()
	entries := []struct {
		name string
		body string
	}{
		{name: "wintun/bin/amd64/wintun.dll", body: "synthetic amd64 library"},
		{name: "wintun/bin/arm64/wintun.dll", body: "synthetic arm64 library"},
		{name: "wintun/LICENSE.txt", body: "synthetic license text\n"},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		w, err := zw.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runWintunScript(t *testing.T, bashPath, scriptPath, archivePath, distDir, binDir string) (string, error) {
	t.Helper()
	// #nosec G204 -- fixed test script and temp paths.
	cmd := exec.Command(bashPath, scriptPath, archivePath)
	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "PATH") || strings.EqualFold(key, "BUILD_DIR") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	env = append(env, "BUILD_DIR="+distDir)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func assertAbsent(t *testing.T, path, message string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s (%s: %v)", message, path, err)
	}
}
