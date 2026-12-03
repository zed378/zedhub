//go:build linux

package keys

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateReusesExistingIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	want := first.PublicKeys()
	second, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("loading existing keys failed")
	}
	got := second.PublicKeys()
	if !bytes.Equal(want.Machine[:], got.Machine[:]) || !bytes.Equal(want.Node[:], got.Node[:]) || !bytes.Equal(want.Disco[:], got.Disco[:]) {
		t.Fatal("restart generated a different identity")
	}
	if !first.NodeKeyCreatedAt().Equal(second.NodeKeyCreatedAt()) || !first.NodeKeyExpiresAt().Equal(second.NodeKeyExpiresAt()) {
		t.Fatal("restart did not preserve node-key validity metadata")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 3 {
		t.Fatal("startup left uncommitted temporary files")
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("state directory has wrong creation mode")
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal("record has wrong creation mode")
		}
	}
}

func TestLoadOrCreateRefusesWrongPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal("create test state directory")
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("permissive directory was accepted")
	}
}

func TestLoadOrCreateRefusesSymlinkedPath(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal("create target directory")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal("create symlink for mandatory Linux boundary test")
	}
	if _, err := LoadOrCreate(link); err == nil {
		t.Fatal("symlinked state directory was accepted")
	}
}

func TestLoadOrCreateRefusesExistingIdentityReplacement(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal("initial key creation failed")
	}
	path := filepath.Join(dir, machineFile)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal("tamper test file permissions")
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("permissive existing identity was repaired or replaced")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("existing identity file was replaced or removed")
	}
	_ = first
}

func TestLoadOrCreateRejectsTruncatedAndOversizedFiles(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{{name: "truncated", data: []byte("ZH")}, {name: "oversized", data: bytes.Repeat([]byte{'x'}, maxKeyFileBytes+1)}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal("create test state directory")
			}
			path := filepath.Join(dir, machineFile)
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal("write malformed test file")
			}
			if _, err := LoadOrCreate(dir); err == nil {
				t.Fatal("malformed key file was accepted")
			}
		})
	}
}
