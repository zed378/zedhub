package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReadWintunSumFromAdapterSource(t *testing.T) {
	adapter := filepath.Join("..", "..", "internal", "agent", "wg", "adapter_windows.go")
	got, err := readWintunSum(adapter, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	const want = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
	if got != want {
		t.Fatalf("amd64 wintun sum = %q, want %q", got, want)
	}
	if _, err := readWintunSum(adapter, "386"); err == nil {
		t.Fatal("accepted missing arch")
	}

	dir := t.TempDir()
	for name, src := range map[string]string{
		"duplicate": "package p\nvar wintunSums = map[string]string{\"amd64\": \"" + want + "\", \"amd64\": \"" + want + "\"}\n",
		"badhex":    "package p\nvar wintunSums = map[string]string{\"amd64\": \"nothex\"}\n",
		"missing":   "package p\nvar other = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := filepath.Join(dir, name+".go")
			if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readWintunSum(f, "amd64"); err == nil {
				t.Fatalf("accepted invalid adapter source %s", name)
			}
		})
	}
}

func TestVerifyWintunDLLRefusesWrongOrUnsafeFile(t *testing.T) {
	dir := t.TempDir()
	dll := filepath.Join(dir, "wintun.dll")
	data := []byte("synthetic wintun dll bytes")
	sum := sha256.Sum256(data)
	expected := hex.EncodeToString(sum[:])

	if err := os.WriteFile(dll, data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := verifyWintunDLL(dll, expected)
	if err != nil {
		t.Fatalf("matching DLL rejected: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("returned DLL bytes differ from file")
	}
	if _, err := verifyWintunDLL(dll, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong expected digest accepted")
	}
	if _, err := verifyWintunDLL(dll, "BAD"); err == nil {
		t.Fatal("malformed expected digest accepted")
	}
	if _, err := verifyWintunDLL(filepath.Join(dir, "missing.dll"), expected); err == nil {
		t.Fatal("missing DLL accepted")
	}

	oversize := filepath.Join(dir, "big.dll")
	if err := os.WriteFile(oversize, make([]byte, wintunMaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyWintunDLL(oversize, expected); err == nil {
		t.Fatal("oversize DLL accepted")
	}
}

func TestPackageWindowsZipSkipsWithoutDLL(t *testing.T) {
	input := t.TempDir()
	output := t.TempDir()
	var stderr bytes.Buffer
	epoch := time.Unix(1700000000, 0).UTC()

	name, data, built, err := packageWindowsZip(input, output, "1.2.3", epoch, nil, strings.Repeat("a", 64), &stderr)
	if err != nil {
		t.Fatalf("unexpected error when DLL is missing: %v", err)
	}
	if built || name != "" || data != nil {
		t.Fatalf("expected skip, got built=%t name=%q len=%d", built, name, len(data))
	}
	if !strings.Contains(stderr.String(), "skipping") || !strings.Contains(stderr.String(), "zedhub_1.2.3_windows_amd64.zip") {
		t.Fatalf("stderr = %q, want clear skip message", stderr.String())
	}
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 0 {
		t.Fatalf("output dir not empty: %v %v", entries, err)
	}
}

func TestPackageWindowsZipRefusesWrongDLL(t *testing.T) {
	input := t.TempDir()
	output := t.TempDir()
	winDir := filepath.Join(input, windowsTargetDir)
	if err := os.Mkdir(winDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(winDir, "wintun.dll"), []byte("wrong dll"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	epoch := time.Unix(1700000000, 0).UTC()

	_, _, built, err := packageWindowsZip(input, output, "1.2.3", epoch, nil, strings.Repeat("a", 64), &stderr)
	if err == nil || built {
		t.Fatalf("wrong DLL accepted: built=%t err=%v", built, err)
	}
	entries, err := os.ReadDir(output)
	if err != nil || len(entries) != 0 {
		t.Fatalf("output dir should remain empty on failure: %v %v", entries, err)
	}
}

func assertCRLFOnly(t *testing.T, name string, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte("\r\r\n")) {
		t.Errorf("%s contains double CR", name)
	}
	stripped := bytes.ReplaceAll(data, []byte("\r\n"), nil)
	if bytes.ContainsAny(stripped, "\r\n") {
		t.Errorf("%s contains non-CRLF line endings", name)
	}
}

func TestAssembleWindowsZipContentOrderCRLFAndReproducibility(t *testing.T) {
	epoch := time.Unix(1700000000, 0).UTC()
	zedhubd := []byte("synthetic\nzedhubd.exe")
	zedhub := []byte("synthetic\nzedhub.exe")
	dll := []byte("synthetic\nwintun.dll")
	wintunLic := []byte("Wintun line 1\nWintun line 2\r\n")
	projLic := []byte("Apache line 1\nApache line 2\n")
	install := []byte("Install line 1\nInstall line 2\r\n")

	first, err := assembleWindowsZip("1.2.3", epoch, zedhubd, zedhub, dll, wintunLic, projLic, install)
	if err != nil {
		t.Fatal(err)
	}
	second, err := assembleWindowsZip("1.2.3", epoch, zedhubd, zedhub, dll, wintunLic, projLic, install)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("two zip builds produced different bytes")
	}

	zr, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
	if err != nil {
		t.Fatal(err)
	}
	const folder = "zedhub_1.2.3_windows_amd64"
	wantOrder := []string{
		folder + "/",
		folder + "/INSTALL.txt",
		folder + "/LICENSE",
		folder + "/wintun-LICENSE.txt",
		folder + "/wintun.dll",
		folder + "/zedhub.exe",
		folder + "/zedhubd.exe",
	}
	var gotOrder []string
	contents := make(map[string][]byte)
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "/") || strings.Contains(f.Name, "..") || strings.Contains(f.Name, "\\") {
			t.Errorf("unsafe entry name %q", f.Name)
		}
		if !f.Modified.UTC().Equal(epoch) {
			t.Errorf("%s modified = %v, want %v", f.Name, f.Modified.UTC(), epoch)
		}
		gotOrder = append(gotOrder, f.Name)
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		contents[f.Name] = b
	}
	if !reflect.DeepEqual(gotOrder, wantOrder) {
		t.Fatalf("zip entries = %v, want %v", gotOrder, wantOrder)
	}
	for _, name := range []string{"INSTALL.txt", "LICENSE", "wintun-LICENSE.txt"} {
		assertCRLFOnly(t, name, contents[folder+"/"+name])
	}
	if !bytes.Equal(contents[folder+"/zedhubd.exe"], zedhubd) {
		t.Error("zedhubd.exe bytes were altered")
	}
	if !bytes.Equal(contents[folder+"/zedhub.exe"], zedhub) {
		t.Error("zedhub.exe bytes were altered")
	}
	if !bytes.Equal(contents[folder+"/wintun.dll"], dll) {
		t.Error("wintun.dll bytes were altered")
	}
}

func TestWriteZipEntriesRejectsUnsafeNames(t *testing.T) {
	epoch := time.Unix(1700000000, 0).UTC()
	for _, bad := range []string{"/etc/passwd", "../evil", "dir/../evil", "dir\\file", "./file"} {
		if _, err := writeZipEntries([]zipEntry{{name: bad, mode: 0o644}}, epoch); err == nil {
			t.Errorf("accepted unsafe zip entry name %q", bad)
		}
	}
}

func TestCheckWindowsBinaryRejectsWrongVersionOrTarget(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Construct at runtime so the string itself is not embedded in the test binary.
	absent := strings.Join([]string{"99", "99", "99-never-present"}, ".")
	if _, err := checkWindowsBinary(exe, absent); err == nil {
		t.Fatal("accepted test binary with mismatched version or target")
	}
}
