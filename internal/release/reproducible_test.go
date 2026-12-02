package release

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCommandBuildIsRepeatable(t *testing.T) {
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Skip("skipping repeat-build check: go is not on PATH")
	}
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate release package source")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
	outputRoot := t.TempDir()
	firstDir := filepath.Join(outputRoot, "first")
	secondDir := filepath.Join(outputRoot, "second")
	for _, dir := range []string{firstDir, secondDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	build := func(outputDir, pkg string) []byte {
		t.Helper()
		output := filepath.Join(outputDir, filepath.Base(pkg))
		cmd := exec.Command(goPath, "build", "-trimpath", "-buildvcs=false", "-o", output, pkg)
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if combined, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("repeat build %s failed: %v\n%s", pkg, err, combined)
		}
		binary, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		return binary
	}
	for _, pkg := range []string{
		"./cmd/zedhub-controller",
		"./cmd/zedhub-relay",
		"./cmd/zedhubd",
		"./cmd/zedhub",
	} {
		t.Run(filepath.Base(pkg), func(t *testing.T) {
			first := build(firstDir, pkg)
			second := build(secondDir, pkg)
			if !bytes.Equal(first, second) {
				t.Fatalf("%s: two builds with identical source and flags produced different bytes", pkg)
			}
		})
	}
}

func TestCompareFilesDetectsDifference(t *testing.T) {
	dir := t.TempDir()
	left := filepath.Join(dir, "left.bin")
	right := filepath.Join(dir, "right.bin")
	if err := os.WriteFile(left, []byte("identical-build-A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(right, []byte("different-build-B"), 0o600); err != nil {
		t.Fatal(err)
	}
	equal, err := CompareFiles(left, right)
	if err != nil {
		t.Fatal(err)
	}
	if equal {
		t.Fatal("CompareFiles reported differing files as equal")
	}
}
