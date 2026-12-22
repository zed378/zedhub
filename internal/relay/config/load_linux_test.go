//go:build linux

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRefusesUnsafeFileModesAndSymlinks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for configuration ownership")
	}
	dir := t.TempDir()
	valid := []byte(`{"stunListen":["127.0.0.1:3478"]}`)

	path := filepath.Join(dir, "relay.json")
	if err := os.WriteFile(path, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path); err != nil || cfg == nil || len(cfg.STUNListen) != 1 {
		t.Fatalf("Load(valid) = cfg=%v err=%v", cfg, err)
	}

	// Relative path refused.
	if cfg, err := Load("relay.json"); cfg != nil || err != ErrInvalidConfig {
		t.Fatalf("Load(relative) = cfg=%v err=%v", cfg, err)
	}

	// Symlink refused.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(link); cfg != nil || err != ErrInvalidConfig {
		t.Fatalf("Load(symlink) = cfg=%v err=%v", cfg, err)
	}

	// Group/world-accessible modes refused.
	for _, mode := range []os.FileMode{0o640, 0o604, 0o660} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if cfg, err := Load(path); cfg != nil || err != ErrInvalidConfig {
			t.Fatalf("Load(mode %o) = cfg=%v err=%v", mode, cfg, err)
		}
	}

	// Hardlink refused (Nlink != 1).
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hard.json")
	if err := os.Link(path, hard); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path); cfg != nil || err != ErrInvalidConfig {
		t.Fatalf("Load(hardlinked) = cfg=%v err=%v", cfg, err)
	}
}
