//go:build linux

package control

import (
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

	if err := os.WriteFile(cfgPath, []byte("proxy_url=http://127.0.0.1:8080\nauth_scheme=basic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, []byte("username=agent\npassword=testpass\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := loadProxyConfigForUID(cfgPath, credPath, uid)
	if err != nil {
		t.Fatalf("loadProxyConfigForUID valid failed: %v", err)
	}
	if cfg.AuthScheme != ProxyAuthBasic || cfg.Credentials == nil {
		t.Fatalf("unexpected proxy config: %+v", cfg)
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
}
