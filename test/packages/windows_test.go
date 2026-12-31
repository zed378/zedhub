package packages

import (
	"archive/zip"
	"bytes"
	"debug/buildinfo"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func readZip(data []byte) (map[string]member, error) {
	if len(data) > maxArchive {
		return nil, errors.New("zip archive size limit")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxEntries {
		return nil, errors.New("too many zip entries")
	}
	files := make(map[string]member, len(zr.File))
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "\\") {
			return nil, fmt.Errorf("unsafe zip path %q", f.Name)
		}
		name, err := cleanName(f.Name)
		if err != nil || name == "" {
			return nil, fmt.Errorf("unsafe zip path %q", f.Name)
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink not allowed in zip: %q", f.Name)
		}
		isDir := strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir()
		if f.UncompressedSize64 > maxMember {
			return nil, fmt.Errorf("zip member %q exceeds size limit", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		body, err := bounded(rc, maxMember)
		closeErr := rc.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if isDir && len(body) != 0 {
			return nil, fmt.Errorf("zip directory %q has body", f.Name)
		}
		m := member{
			name:  name,
			mode:  uint32(mode.Perm()),
			mtime: f.Modified.UTC().Unix(),
			dir:   isDir,
			data:  body,
		}
		if err := insert(files, m); err != nil {
			return nil, err
		}
	}
	return files, nil
}

func toCRLF(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}

func hasOnlyCRLF(data []byte) bool {
	if bytes.Contains(data, []byte("\r\r\n")) {
		return false
	}
	return !bytes.ContainsAny(bytes.ReplaceAll(data, []byte("\r\n"), nil), "\r\n")
}

func TestAB20_WindowsZipContentsAndMetadata(t *testing.T) {
	dir := packageDir(t)
	matches, err := filepath.Glob(filepath.Join(dir, "zedhub_*_windows_amd64.zip"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Skip("no windows_amd64 zip in ZEDHUB_PACKAGE_DIR (wintun.dll was absent)")
	}
	if len(matches) != 1 {
		t.Fatalf("expected at most one windows_amd64 zip, found %v", matches)
	}
	zipFile := matches[0]
	version := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(zipFile), "zedhub_"), "_windows_amd64.zip")
	if version == "" || strings.ContainsAny(version, "/\\ \n\r") {
		t.Fatal("invalid windows zip version")
	}
	epoch, err := strconv.ParseInt(gitOutput(t, "show", "-s", "--format=%ct", "HEAD"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(zipFile)
	if err != nil {
		t.Fatal(err)
	}
	files, err := readZip(raw)
	if err != nil {
		t.Fatalf("%s: %v", filepath.Base(zipFile), err)
	}
	folder := "zedhub_" + version + "_windows_amd64"
	want := []string{
		folder,
		folder + "/INSTALL.txt",
		folder + "/LICENSE",
		folder + "/wintun-LICENSE.txt",
		folder + "/wintun.dll",
		folder + "/zedhub.exe",
		folder + "/zedhubd.exe",
	}
	var got []string
	for name, m := range files {
		got = append(got, name)
		if m.mtime != epoch {
			t.Errorf("%s timestamp = %d, want %d", name, m.mtime, epoch)
		}
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("zip entries = %v, want %v", got, want)
	}
	checkNoSecrets(t, files)
	for _, textName := range []string{"INSTALL.txt", "LICENSE", "wintun-LICENSE.txt"} {
		data := files[folder+"/"+textName].data
		if !hasOnlyCRLF(data) {
			t.Errorf("%s does not use CRLF line endings", textName)
		}
	}
	if !bytes.Equal(files[folder+"/LICENSE"].data, toCRLF(source(t, "LICENSE"))) {
		t.Error("LICENSE differs from repository LICENSE")
	}
	if !bytes.Equal(files[folder+"/INSTALL.txt"].data, toCRLF(source(t, "deploy/package/INSTALL.txt"))) {
		t.Error("INSTALL.txt differs from deploy/package/INSTALL.txt")
	}
	tmp := t.TempDir()
	for _, binName := range []string{"zedhubd.exe", "zedhub.exe"} {
		data := files[folder+"/"+binName].data
		if !bytes.Contains(data, []byte(version)) {
			t.Errorf("%s does not hold package version %q", binName, version)
		}
		p := filepath.Join(tmp, binName)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := buildinfo.ReadFile(p)
		if err != nil {
			t.Fatalf("%s buildinfo: %v", binName, err)
		}
		settings := map[string]string{}
		for _, s := range info.Settings {
			settings[s.Key] = s.Value
		}
		if info.GoVersion != "go1.27.5" || settings["GOOS"] != "windows" || settings["GOARCH"] != "amd64" || settings["CGO_ENABLED"] != "0" {
			t.Errorf("%s target mismatch: go=%s goos=%s goarch=%s cgo=%s", binName, info.GoVersion, settings["GOOS"], settings["GOARCH"], settings["CGO_ENABLED"])
		}
	}
}

func makeSyntheticZip(t *testing.T, name string, mode os.FileMode, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := &zip.FileHeader{Name: name, Method: zip.Store, Modified: time.Unix(1700000000, 0).UTC()}
	fh.SetMode(mode)
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(w, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAB20_WindowsZipRejectsUnsafePaths(t *testing.T) {
	clean := makeSyntheticZip(t, "zedhub_1.0.0_windows_amd64/INSTALL.txt", 0o644, []byte("ok"))
	if _, err := readZip(clean); err != nil {
		t.Fatalf("clean zip rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		path string
		mode os.FileMode
	}{
		{"absolute", "/etc/passwd", 0o644},
		{"parent", "../evil.exe", 0o644},
		{"nested_parent", "folder/../evil.exe", 0o644},
		{"backslash", "folder\\evil.exe", 0o644},
		{"symlink", "folder/link", os.ModeSymlink | 0o777},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := makeSyntheticZip(t, tc.path, tc.mode, []byte("x"))
			if _, err := readZip(data); err == nil {
				t.Fatalf("unsafe zip entry %q accepted", tc.path)
			}
		})
	}
}

func collectFlagsFromAST(t *testing.T, path string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	flags := make(map[string]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "StringVar", "BoolVar", "IntVar", "DurationVar":
			if len(call.Args) >= 2 {
				if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if name, err := strconv.Unquote(lit.Value); err == nil {
						flags[name] = true
					}
				}
			}
		}
		return true
	})
	return flags
}

func collectCLICommands(t *testing.T, path string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmds := make(map[string]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		sel, ok := sw.Tag.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "method" {
			return true
		}
		for _, stmt := range sw.Body.List {
			cc, ok := stmt.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, expr := range cc.List {
				if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if name, err := strconv.Unquote(lit.Value); err == nil {
						cmds[name] = true
					}
				}
			}
		}
		return false
	})
	return cmds
}

func TestWindowsInstallCommandsExist(t *testing.T) {
	install := string(source(t, "deploy/package/INSTALL.txt"))
	if !strings.Contains(strings.ToLower(install), "not signed") {
		t.Error("INSTALL.txt must state that the programs are not signed")
	}
	if strings.Contains(install, "\u2014") {
		t.Error("INSTALL.txt must not contain an em dash")
	}

	daemonFlags := collectFlagsFromAST(t, filepath.Join("..", "..", "cmd", "zedhubd", "command.go"))
	cliFlags := collectFlagsFromAST(t, filepath.Join("..", "..", "internal", "cli", "run.go"))
	cliCmds := collectCLICommands(t, filepath.Join("..", "..", "internal", "cli", "run.go"))

	// Include standalone --flags mentioned in prose as well as full command lines.
	checkedDaemon := 0
	checkedCLI := 0
	for _, line := range strings.Split(install, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(trimmed, `zedhubd.exe"`):
			_, rest, ok := strings.Cut(trimmed, `zedhubd.exe"`)
			if !ok {
				continue
			}
			for _, tok := range strings.Fields(rest) {
				if strings.HasPrefix(tok, "--") {
					flagName := strings.TrimRight(strings.TrimPrefix(tok, "--"), ".,;:)")
					checkedDaemon++
					if !daemonFlags[flagName] {
						t.Errorf("zedhubd flag --%s in INSTALL.txt does not exist in cmd/zedhubd/command.go", flagName)
					}
				}
			}
		case strings.Contains(trimmed, `zedhub.exe"`):
			_, rest, ok := strings.Cut(trimmed, `zedhub.exe"`)
			if !ok {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				continue
			}
			subcmd := fields[0]
			checkedCLI++
			if !cliCmds[subcmd] {
				t.Errorf("zedhub subcommand %q in INSTALL.txt does not exist in internal/cli/run.go", subcmd)
			}
			for _, tok := range fields[1:] {
				if strings.HasPrefix(tok, "--") {
					flagName := strings.TrimRight(strings.TrimPrefix(tok, "--"), ".,;:)")
					if !cliFlags[flagName] {
						t.Errorf("zedhub flag --%s in INSTALL.txt does not exist in internal/cli/run.go", flagName)
					}
				}
			}
		case strings.Contains(trimmed, "--config <path>"):
			checkedDaemon++
			if !daemonFlags["config"] {
				t.Error("zedhubd flag --config in INSTALL.txt does not exist")
			}
		case strings.Contains(trimmed, "--controller <domain|https-url>"):
			checkedCLI++
			if !cliFlags["controller"] {
				t.Error("zedhub flag --controller in INSTALL.txt does not exist")
			}
		case strings.Contains(trimmed, "--login"):
			checkedCLI++
			if !cliFlags["login"] {
				t.Error("zedhub flag --login in INSTALL.txt does not exist")
			}
		}
	}
	if checkedDaemon < 3 || checkedCLI < 4 {
		t.Fatalf("expected to check daemon and cli commands in INSTALL.txt, got daemon=%d cli=%d", checkedDaemon, checkedCLI)
	}
}
