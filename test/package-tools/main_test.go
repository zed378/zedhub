package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAB23_BuildManifestRejectsChangedBinary(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "linux-amd64"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "linux-amd64", "zedhub")
	data := []byte("synthetic build output")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Sprintf("status=incomplete\nartifact=dist/linux-amd64/zedhub GOOS=linux GOARCH=amd64 GOARM=unset CGO_ENABLED=0 flags=-trimpath,-buildvcs=false,-ldflags=-X=main.version=0.0.0~dev.1 sha256=%x\nstatus=complete\n", sha256.Sum256(data))
	if err := os.WriteFile(filepath.Join(dir, "build-manifest.txt"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyManifest(dir, "0.0.0~dev.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyManifest(dir, "1.0.0"); err == nil {
		t.Fatal("programs of another version accepted")
	}
	data[0] ^= 1
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyManifest(dir, "0.0.0~dev.1"); err == nil {
		t.Fatal("changed binary accepted")
	}
}

func TestPackagingProvenance(t *testing.T) {
	revision := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, manifest string
		clean, invalid bool
	}{
		{"legacy", "status=complete\n", false, false},
		{"clean", "source_commit=" + revision + "\nsource_dirty=no\n", true, false},
		{"dirty", "source_commit=" + revision + "\nsource_dirty=yes\n", false, false},
		{"other_commit", "source_commit=" + strings.Repeat("b", 40) + "\nsource_dirty=no\n", false, true},
		{"duplicate", "source_commit=" + revision + "\nsource_commit=" + revision + "\nsource_dirty=no\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "build-manifest.txt"), []byte(tc.manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			clean, err := cleanBuildSource(dir, revision)
			if clean != tc.clean || (err != nil) != tc.invalid {
				t.Fatalf("clean source = %t, %v; want %t, invalid=%t", clean, err, tc.clean, tc.invalid)
			}
		})
	}
}

func TestManifestRejectsIncompleteDuplicateAndTraversal(t *testing.T) {
	for _, text := range []string{
		"status=incomplete\n", "status=complete\nstatus=failed\n",
		"artifact=dist/../linux-amd64/zedhub GOOS=linux GOARCH=amd64 sha256=bad\nstatus=complete\n",
		"status=complete\nartifact=x GOOS=linux GOARCH=amd64 sha256=bad\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "build-manifest.txt"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyManifest(dir, "0.0.0~dev.1"); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestVersionFromExactReleaseTagOnly(t *testing.T) {
	for _, tc := range []struct{ tag, want string }{
		{"v1.2.3", "1.2.3"}, {"v0.0.1", "0.0.1"}, {"", "0.0.0~dev.0123456789abcdef"},
		{"v1.2.3-rc1", "0.0.0~dev.0123456789abcdef"}, {"v01.2.3", "0.0.0~dev.0123456789abcdef"},
	} {
		if got := packageVersion(tc.tag, "0123456789abcdef"); got != tc.want {
			t.Errorf("version(%q) = %q, want %q", tc.tag, got, tc.want)
		}
	}
}

func TestBinaryInfoRetainsCompilerVersion(t *testing.T) {
	file, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	info, err := binaryInfo(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.GoVersion != runtime.Version() {
		t.Fatalf("binary compiler = %q, want %q", info.GoVersion, runtime.Version())
	}
}

func TestTarMetadataDoesNotUseHostModesOrTimes(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "program")
	if err := os.WriteFile(file, []byte("synthetic program"), 0o600); err != nil {
		t.Fatal(err)
	}
	items := []content{{Src: file, Dst: "/usr/bin/zedhub", Info: fileInfo{Mode: 0o755, Owner: "root", Group: "root"}}}
	epoch := time.Unix(1234567890, 0).UTC()
	a, b := filepath.Join(dir, "a.tar.gz"), filepath.Join(dir, "b.tar.gz")
	if err := writeTar(a, items, epoch); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, epoch.Add(time.Hour), epoch.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := writeTar(b, items, epoch); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("host metadata changed archive bytes")
	}
	gz, err := gzip.NewReader(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != "usr/bin/zedhub" || h.Mode != 0o755 || h.Uid != 0 || h.Gid != 0 || h.Uname != "root" || h.Gname != "root" || !h.ModTime.Equal(epoch) {
		t.Fatalf("unexpected tar metadata: %+v", h)
	}
	if _, err := io.ReadAll(tr); err != nil {
		t.Fatal(err)
	}
}

func TestLicenseFilesFailClosed(t *testing.T) {
	dir := t.TempDir()
	if _, err := licenseFiles(dir); err == nil {
		t.Fatal("module without license accepted")
	}
	for _, name := range []string{"LICENSE", "NOTICE.txt", "COPYING.LESSER"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("synthetic license"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := licenseFiles(dir)
	if err != nil || len(files) != 3 {
		t.Fatalf("license files = %v, %v", files, err)
	}
}
