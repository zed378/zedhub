//go:build linux

package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLoadProxyConfigForUIDRejectsUnsafeModesAndSymlinks(t *testing.T) {
	uid := uint32(os.Geteuid())
	dir := filepath.Join(t.TempDir(), "proxy")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "proxy.conf")
	credPath := filepath.Join(dir, "proxy.cred")

	data, err := json.Marshal(map[string]string{"url": "http://127.0.0.1:8080", "credentialsFile": credPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, []byte("agent:synthetic-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadProxyConfigForUID(cfgPath, credPath, uid)
	if err != nil {
		t.Fatalf("loadProxyConfigForUID valid failed: %v", err)
	}
	if cfg.AuthScheme != ProxyAuthBasic || cfg.Credentials == nil {
		t.Fatalf("unexpected proxy config: %+v", cfg)
	}
	if _, err := loadProxyConfigForUID(cfgPath, "", uid); err != nil {
		t.Fatal("JSON credential reference not loaded")
	}
	if _, err := loadProxyConfigForUID(cfgPath, filepath.Join(dir, "other"), uid); err == nil {
		t.Fatal("credential override accepted")
	}
	if _, err := loadProxyConfigForUID(cfgPath, "", uid+1); err == nil {
		t.Fatal("wrong owner accepted")
	}
	link := filepath.Join(dir, "credential-link")
	if err := os.Symlink(credPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(link, uid, maxProxyCredsBytes, true); err == nil {
		t.Fatal("credential symlink accepted")
	}
	if _, err := readVerifiedFile(dir, uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("directory accepted")
	}

	// Production LoadProxyConfig requires uid 0 when running unprivileged.
	if os.Geteuid() != 0 {
		if _, err := LoadProxyConfig(cfgPath, credPath); err == nil {
			t.Fatal("LoadProxyConfig accepted non-root file")
		}
	}

	// Permissive credentials file (0644 instead of 0600) must fail closed (ADR-081).
	if err := os.Chmod(credPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProxyConfigForUID(cfgPath, credPath, uid); err == nil {
		t.Fatal("accepted 0644 credentials file")
	}
	_ = os.Chmod(credPath, 0o600)

	// Symlinked config must fail closed.
	symPath := filepath.Join(dir, "proxy-link.conf")
	if err := os.Symlink(cfgPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProxyConfigForUID(symPath, credPath, uid); err == nil {
		t.Fatal("accepted symlinked proxy config")
	}

	// FIFO credentials file must fail closed without blocking.
	fifoPath := filepath.Join(dir, "proxy.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProxyConfigForUID(cfgPath, fifoPath, uid); err == nil {
		t.Fatal("accepted FIFO credentials file")
	}
	if _, err := readVerifiedFile(fifoPath, uid, maxProxyCredsBytes, true); err == nil {
		t.Fatal("accepted FIFO file")
	}
}

func TestAB04_ProxyFileBoundsAndCustody(t *testing.T) {
	uid := uint32(os.Geteuid())
	dir := filepath.Join(t.TempDir(), "proxy")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, make([]byte, maxProxyConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(path, uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("oversized file accepted")
	}
	if err := os.WriteFile(path, []byte(`{"url":"http://proxy.example"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(path, uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("writable configuration accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "hardlink")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(path, uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("hardlinked configuration accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	parentLink := filepath.Join(t.TempDir(), "parent-link")
	if err := os.Symlink(dir, parentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(filepath.Join(parentLink, "config"), uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("symlinked ancestor accepted")
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := readVerifiedFile(path, uid, maxProxyConfigBytes, false); err == nil {
		t.Fatal("writable parent accepted")
	}
}
