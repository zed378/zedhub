//go:build linux || darwin

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAB21_CLI_ProtectedKeyFileAndSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	key := []byte("zhpa_" + strings.Repeat("A", 43) + "\n")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readSecretFile(path)
	if err != nil || !bytes.Equal(b, key[:48]) {
		t.Fatal("protected key file rejected")
	}
	clear(b)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(path); err == nil {
		t.Fatal("permissive key accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := readSecretFile(dir); err == nil {
		t.Fatal("directory accepted")
	}
}
