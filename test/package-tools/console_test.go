package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/release"
)

func TestConsoleLicenses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	lock := filepath.Join("..", "..", filepath.FromSlash(consoleLock))
	packages, err := release.ReadConsoleRuntimePackages(lock)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range packages {
		write("node_modules/"+p.Name+"/package.json", `{"version":"`+p.Version+`"}`)
		write("node_modules/"+p.Name+"/LICENSE", "license of "+p.Name)
	}
	modules := filepath.Join(dir, "node_modules")
	program := write("program", "x dist/_app/immutable/a.js x")

	got, err := consoleLicenses([]string{program}, lock, modules)
	if err != nil || len(got) != len(packages) {
		t.Fatalf("got %d license files, want %d (%v)", len(got), len(packages), err)
	}
	for _, p := range packages {
		if string(got["npm/"+p.Name+"@"+p.Version+"/LICENSE"]) != "license of "+p.Name {
			t.Errorf("no license text of %s", p.Name)
		}
	}
	if got, err := consoleLicenses([]string{write("plain", "dist/placeholder.html")}, lock, filepath.Join(dir, "none")); err != nil || len(got) != 0 {
		t.Fatalf("placeholder: %d files, %v", len(got), err)
	}
	if err := os.Remove(filepath.Join(modules, "svelte", "LICENSE")); err != nil {
		t.Fatal(err)
	}
	if _, err := consoleLicenses([]string{program}, lock, modules); err == nil {
		t.Error("a missing license text was accepted")
	}
	write("node_modules/svelte/LICENSE", "x")
	write("node_modules/svelte/package.json", `{"version":"0.0.1"}`)
	if _, err := consoleLicenses([]string{program}, lock, modules); err == nil || !strings.Contains(err.Error(), "locked version") {
		t.Errorf("another installed version: %v", err)
	}
}
