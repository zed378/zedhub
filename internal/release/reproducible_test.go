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
	build := func(outputDir string) []byte {
		t.Helper()
		output := filepath.Join(outputDir, "zerohub-controller")
		cmd := exec.Command(goPath, "build", "-trimpath", "-o", output, "./cmd/zerohub-controller")
		cmd.Dir = repoRoot
		if combined, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("repeat build failed: %v\n%s", err, combined)
		}
		binary, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		return binary
	}
	first := build(firstDir)
	second := build(secondDir)
	if !bytes.Equal(first, second) {
		t.Fatal("two builds with identical source and flags produced different bytes")
	}
}
