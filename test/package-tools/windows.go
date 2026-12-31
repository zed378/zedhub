package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	windowsTargetDir = "windows-amd64"
	windowsAdapterGo = "internal/agent/wg/adapter_windows.go"
	// Matches wintunMax in internal/agent/wg/adapter_windows.go.
	wintunMaxBytes = 4 << 20
)

type zipEntry struct {
	name string
	dir  bool
	mode os.FileMode
	data []byte
}

// toCRLF normalizes existing CRLF before converting so no \r\r\n is produced.
func toCRLF(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// readWintunSum parses wintunSums[arch] from adapter_windows.go so the packager
// and the Windows agent share one compiled-in digest.
func readWintunSum(adapterFile, arch string) (string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, adapterFile, nil, 0)
	if err != nil {
		return "", err
	}
	maps := 0
	count := 0
	value := ""
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if name.Name != "wintunSums" {
					continue
				}
				maps++
				if i >= len(vs.Values) {
					return "", errors.New("wintunSums has no value")
				}
				lit, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					return "", errors.New("wintunSums is not a map literal")
				}
				for _, elt := range lit.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						return "", errors.New("unexpected entry in wintunSums")
					}
					kLit, ok := kv.Key.(*ast.BasicLit)
					if !ok || kLit.Kind != token.STRING {
						return "", errors.New("non-string key in wintunSums")
					}
					vLit, ok := kv.Value.(*ast.BasicLit)
					if !ok || vLit.Kind != token.STRING {
						return "", errors.New("non-string value in wintunSums")
					}
					k, err := strconv.Unquote(kLit.Value)
					if err != nil {
						return "", err
					}
					v, err := strconv.Unquote(vLit.Value)
					if err != nil {
						return "", err
					}
					if k == arch {
						count++
						value = v
					}
				}
			}
		}
	}
	if maps != 1 || count != 1 || !isLowerHex64(value) {
		return "", fmt.Errorf("missing or invalid wintunSums[%q] in %s", arch, adapterFile)
	}
	return value, nil
}

func verifyWintunDLL(file, expectedHex string) ([]byte, error) {
	if !isLowerHex64(expectedHex) {
		return nil, errors.New("invalid expected wintun.dll SHA-256")
	}
	st, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > wintunMaxBytes {
		return nil, errors.New("wintun.dll is not a bounded regular file")
	}
	f, err := os.Open(file) // #nosec G304 -- build tool: reads wintun.dll from the caller's build output.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, wintunMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > wintunMaxBytes {
		return nil, errors.New("wintun.dll exceeds size limit")
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != expectedHex {
		return nil, fmt.Errorf("wintun.dll SHA-256 mismatch: got %s, want %s", got, expectedHex)
	}
	return data, nil
}

func checkWindowsBinary(file, version string) ([]byte, error) {
	info, err := binaryInfo(file)
	if err != nil {
		return nil, err
	}
	settings := make(map[string]string)
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	if info.GoVersion != pinnedGo || settings["GOOS"] != "windows" || settings["GOARCH"] != "amd64" || settings["CGO_ENABLED"] != "0" {
		return nil, fmt.Errorf("binary target mismatch for %s", filepath.Base(file))
	}
	b, err := readFile(file)
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(b, []byte(version)) {
		return nil, fmt.Errorf("%s does not hold the package version (PG-64)", filepath.Base(file))
	}
	return b, nil
}

func writeZipEntries(entries []zipEntry, epoch time.Time) ([]byte, error) {
	sorted := make([]zipEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestCompression)
	})
	for _, e := range sorted {
		if strings.HasPrefix(e.name, "/") || strings.Contains(e.name, "\\") {
			return nil, fmt.Errorf("unsafe zip entry name %q", e.name)
		}
		for _, part := range strings.Split(strings.TrimSuffix(e.name, "/"), "/") {
			if part == ".." || part == "." || part == "" {
				return nil, fmt.Errorf("unsafe zip entry name %q", e.name)
			}
		}
		fh := &zip.FileHeader{
			Name:     e.name,
			Method:   zip.Deflate,
			Modified: epoch.UTC(),
		}
		if e.dir {
			fh.Method = zip.Store
			fh.SetMode(os.ModeDir | 0o755)
		} else {
			fh.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return nil, err
		}
		if !e.dir {
			if _, err := w.Write(e.data); err != nil {
				return nil, err
			}
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func assembleWindowsZip(version string, epoch time.Time, zedhubd, zedhub, dll, wintunLicense, projectLicense, installText []byte) ([]byte, error) {
	folder := "zedhub_" + version + "_windows_amd64"
	entries := []zipEntry{
		{name: folder + "/", dir: true, mode: 0o755},
		{name: folder + "/zedhubd.exe", mode: 0o755, data: zedhubd},
		{name: folder + "/zedhub.exe", mode: 0o755, data: zedhub},
		{name: folder + "/wintun.dll", mode: 0o755, data: dll},
		{name: folder + "/LICENSE", mode: 0o644, data: toCRLF(projectLicense)},
		{name: folder + "/wintun-LICENSE.txt", mode: 0o644, data: toCRLF(wintunLicense)},
		{name: folder + "/INSTALL.txt", mode: 0o644, data: toCRLF(installText)},
	}
	return writeZipEntries(entries, epoch)
}

// packageWindowsZip builds zedhub_<version>_windows_amd64.zip when wintun.dll is
// present in input/windows-amd64. Without the DLL, it logs a skip message to
// stderr and returns built=false, err=nil.
func packageWindowsZip(input, output, version string, epoch time.Time, files map[string]string, expectedDLLSum string, stderr io.Writer) (string, []byte, bool, error) {
	zipName := "zedhub_" + version + "_windows_amd64.zip"
	dllPath := filepath.Join(input, windowsTargetDir, "wintun.dll")
	if _, err := os.Lstat(dllPath); errors.Is(err, os.ErrNotExist) {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "package: skipping %s (%s not found)\n", zipName, dllPath)
		}
		return "", nil, false, nil
	} else if err != nil {
		return "", nil, false, err
	}
	if expectedDLLSum == "" {
		var err error
		expectedDLLSum, err = readWintunSum(filepath.FromSlash(windowsAdapterGo), "amd64")
		if err != nil {
			return "", nil, false, err
		}
	}
	dll, err := verifyWintunDLL(dllPath, expectedDLLSum)
	if err != nil {
		return "", nil, false, err
	}
	wintunLicensePath := filepath.Join(input, windowsTargetDir, "wintun-LICENSE.txt")
	wintunLicense, err := readFile(wintunLicensePath)
	if err != nil {
		return "", nil, false, fmt.Errorf("missing or unreadable %s: %w", wintunLicensePath, err)
	}
	if len(bytes.TrimSpace(wintunLicense)) == 0 {
		return "", nil, false, errors.New("wintun-LICENSE.txt is empty")
	}
	zedhubdPath, ok := files[windowsTargetDir+"/zedhubd.exe"]
	if !ok {
		return "", nil, false, fmt.Errorf("build manifest lacks %s/zedhubd.exe", windowsTargetDir)
	}
	zedhubPath, ok := files[windowsTargetDir+"/zedhub.exe"]
	if !ok {
		return "", nil, false, fmt.Errorf("build manifest lacks %s/zedhub.exe", windowsTargetDir)
	}
	zedhubd, err := checkWindowsBinary(zedhubdPath, version)
	if err != nil {
		return "", nil, false, err
	}
	zedhub, err := checkWindowsBinary(zedhubPath, version)
	if err != nil {
		return "", nil, false, err
	}
	projectLicense, err := readFile("LICENSE")
	if err != nil {
		return "", nil, false, err
	}
	installText, err := readFile(filepath.FromSlash("deploy/package/INSTALL.txt"))
	if err != nil {
		return "", nil, false, err
	}
	data, err := assembleWindowsZip(version, epoch, zedhubd, zedhub, dll, wintunLicense, projectLicense, installText)
	if err != nil {
		return "", nil, false, err
	}
	if err := os.WriteFile(filepath.Join(output, zipName), data, 0o600); err != nil {
		return "", nil, false, err
	}
	return zipName, data, true, nil
}
