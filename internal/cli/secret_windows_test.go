//go:build windows

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAB21_CLI_WindowsKeyFile(t *testing.T) {
	cache, err := os.UserCacheDir() // The temporary folder can be open to more accounts.
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(cache, "zedhub-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "key")
	key := []byte("zhpa_" + strings.Repeat("A", 43) + "\r\n")
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := readSecretFile(path)
	if err != nil || !bytes.Equal(b, key[:48]) {
		t.Fatalf("own key file refused: %v", err)
	}
	// #nosec G204 -- fixed tool and test path.
	if out, err := exec.Command("icacls", path, "/grant", "*S-1-5-32-545:(R)").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v: %s", err, out)
	}
	for name, file := range map[string]string{"readable by users": path, "folder": dir, "missing": path + "2", "relative": "key"} {
		if _, err := readSecretFile(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
