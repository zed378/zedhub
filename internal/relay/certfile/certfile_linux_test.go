//go:build linux

package certfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenFileForUID_LinuxCustody(t *testing.T) {
	uid := uint32(os.Geteuid())
	now := time.Now().UTC()
	dir := t.TempDir()

	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pair := issueLeaf(t, now, ec256, nil, "pkcs8", nil, nil)

	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pair.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pair.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid cert and key modes.
	for _, mode := range []os.FileMode{0o644, 0o640, 0o600, 0o444, 0o400} {
		if err := os.Chmod(certPath, mode); err != nil {
			t.Fatal(err)
		}
		f, err := openFileForUID(certPath, RoleCert, uid)
		if err != nil {
			t.Fatalf("cert mode %o rejected: %v", mode, err)
		}
		_ = f.Close()
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatal(err)
		}
		f, err := openFileForUID(keyPath, RoleKey, uid)
		if err != nil {
			t.Fatalf("key mode %o rejected: %v", mode, err)
		}
		_ = f.Close()
	}

	// Unsafe key modes refused (group/other accessible, executable).
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o620, 0o602, 0o700} {
		if err := os.Chmod(keyPath, mode); err != nil {
			t.Fatal(err)
		}
		if f, err := openFileForUID(keyPath, RoleKey, uid); !errors.Is(err, ErrInvalidCustody) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("key mode %o err = %v, want ErrInvalidCustody", mode, err)
		}
	}
	// Unsafe cert modes refused (group/other writable, executable).
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666, 0o755} {
		if err := os.Chmod(certPath, mode); err != nil {
			t.Fatal(err)
		}
		if f, err := openFileForUID(certPath, RoleCert, uid); !errors.Is(err, ErrInvalidCustody) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("cert mode %o err = %v, want ErrInvalidCustody", mode, err)
		}
	}

	// Restore safe modes for remaining checks.
	_ = os.Chmod(certPath, 0o644)
	_ = os.Chmod(keyPath, 0o600)

	// Invalid paths refused.
	for _, p := range []string{"", "tls.key", "/etc/../tmp/tls.key", "/", "/etc/tls\x00.key"} {
		if f, err := openFileForUID(p, RoleKey, uid); !errors.Is(err, ErrInvalidPath) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("path %q err = %v, want ErrInvalidPath", p, err)
		}
	}

	// Symlink refused.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if f, err := openFileForUID(linkPath, RoleKey, uid); !errors.Is(err, ErrInvalidCustody) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("symlink err = %v, want ErrInvalidCustody", err)
	}

	// Hardlink refused.
	hardTarget := filepath.Join(dir, "hard.key")
	if err := os.WriteFile(hardTarget, pair.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hardTarget, filepath.Join(dir, "hard2.key")); err != nil {
		t.Fatal(err)
	}
	if f, err := openFileForUID(hardTarget, RoleKey, uid); !errors.Is(err, ErrInvalidCustody) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("hardlink err = %v, want ErrInvalidCustody", err)
	}

	// FIFO refused without blocking.
	fifoPath := filepath.Join(dir, "fifo.key")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := openFileForUID(fifoPath, RoleKey, uid); !errors.Is(err, ErrInvalidCustody) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("fifo err = %v, want ErrInvalidCustody", err)
	}

	// Wrong owner refused when not root.
	if uid != 0 {
		if f, err := openFileForUID(keyPath, RoleKey, uid+1); !errors.Is(err, ErrInvalidCustody) {
			if f != nil {
				_ = f.Close()
			}
			t.Fatalf("wrong owner err = %v, want ErrInvalidCustody", err)
		}
	}

	// Full Load works on Linux for self-owned files.
	cert, err := LoadAt(certPath, keyPath, now)
	if err != nil || cert.Leaf == nil {
		t.Fatalf("LoadAt(valid) = cert=%v err=%v", cert.Leaf, err)
	}
}
