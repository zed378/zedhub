//go:build linux || windows || darwin

package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAB21_BootstrapExistingStateCannotGenerateReplacementKeys(t *testing.T) {
	for _, name := range []string{"identity.json", "enrollment-pending.json", "install.state"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := checkExistingKeyCustody(dir); !errors.Is(err, ErrStartup) {
				t.Fatal("existing enrollment state permitted replacement keys")
			}
		})
	}
	if err := checkExistingKeyCustody(t.TempDir()); err != nil {
		t.Fatal("fresh state refused")
	}
}
