//go:build linux

package cafile

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAB10_ProtectedCAFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for ADR-102 ownership tests")
	}
	ca := certificate(t, true, 1)
	for _, name := range []string{"valid", "readonly", "group-write", "other-write", "symlink", "parent-symlink", "hardlink", "non-root", "directory", "fifo", "oversized", "empty", "malformed", "missing"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "ca.pem")
			data := ca
			if name == "oversized" {
				data = bytes.Repeat([]byte("x"), MaxBytes+1)
			}
			if name == "empty" {
				data = nil
			}
			if name == "malformed" {
				data = []byte("synthetic-canary")
			}
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "readonly":
				if err := os.Chmod(path, 0o400); err != nil {
					t.Fatal(err)
				}
			case "group-write":
				if err := os.Chmod(path, 0o664); err != nil {
					t.Fatal(err)
				}
			case "other-write":
				if err := os.Chmod(path, 0o646); err != nil {
					t.Fatal(err)
				}
			case "non-root":
				if err := os.Chown(path, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(path, filepath.Join(dir, "other")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				path = filepath.Join(dir, "link")
				if err := os.Symlink("ca.pem", path); err != nil {
					t.Fatal(err)
				}
			case "parent-symlink":
				alias := filepath.Join(dir, "alias")
				if err := os.Symlink(dir, alias); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(alias, "ca.pem")
			case "directory":
				path = dir
			case "fifo":
				path = filepath.Join(dir, "pipe")
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "missing":
				path = filepath.Join(dir, "missing")
			}
			pool, err := Load(path)
			if name == "valid" || name == "readonly" {
				if err != nil || pool == nil {
					t.Fatalf("protected CA file rejected: %v", err)
				}
			} else if err == nil || pool != nil {
				t.Fatal("unsafe CA file accepted")
			}
		})
	}
}

func TestAB10_CAFilePathRequired(t *testing.T) {
	for _, path := range []string{"", "relative.pem", "/missing\x00file"} {
		if pool, err := Load(path); err == nil || pool != nil {
			t.Fatal("invalid path accepted")
		}
	}
}
