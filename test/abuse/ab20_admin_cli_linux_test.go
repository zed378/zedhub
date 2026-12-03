//go:build linux

package abuse

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// TestAB20_ControllerAdminCLI_UnprivilegedUserDenied exercises real Linux OS credentials
// (UID 65534) and real 0700/0600 root-only DB/WAL/SHM permissions against production admin.Run.
func TestAB20_ControllerAdminCLI_UnprivilegedUserDenied(t *testing.T) {
	if dbPath := os.Getenv("ZEDHUB_AB20_ADMIN_CHILD_DB"); dbPath != "" {
		if os.Geteuid() != 65534 {
			t.Fatal("child did not drop privileges to UID 65534")
		}
		for _, args := range [][]string{
			{"admin", "bootstrap", "--db", dbPath},
			{"admin", "network", "create", "--db", dbPath, "--name", "evil", "--ipv4-prefix", "100.64.1.0/24"},
			{"admin", "network", "list", "--db", dbPath},
			{"admin", "network", "get", "evil", "--db", dbPath},
			{"admin", "network", "update", "evil", "--db", dbPath, "--name", "evil2"},
			{"admin", "network", "delete", "evil", "--db", dbPath},
		} {
			var out, errBuf bytes.Buffer
			if code := admin.Run(context.Background(), args, &out, &errBuf, "dev"); code != admin.ExitDenied {
				t.Fatalf("child Run(%v) exit = %d, want %d", args, code, admin.ExitDenied)
			}
		}
		// Filesystem permissions must also independently deny direct reads of DB dir, DB, WAL, SHM.
		dir := filepath.Dir(dbPath)
		if _, err := os.ReadDir(dir); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("unprivileged ReadDir(%s) err = %v, want ErrPermission", dir, err)
		}
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			if _, err := os.Stat(p); err != nil && !errors.Is(err, os.ErrPermission) {
				t.Fatalf("unexpected stat err for %s: %v", p, err)
			}
			if _, err := os.ReadFile(p); !errors.Is(err, os.ErrPermission) {
				t.Fatalf("unprivileged ReadFile(%s) err = %v, want ErrPermission", p, err)
			}
		}
		return
	}

	if os.Geteuid() != 0 {
		t.Skip("requires root to launch UID 65534 child and enforce root-only DB permissions; coordinator runs make test-abuse as root")
	}

	root, err := os.MkdirTemp("", "zedhub-ab20-admin-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("Chmod parent: %v", err)
	}

	dbDir := filepath.Join(root, "db")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatalf("Mkdir dbDir: %v", err)
	}
	dbPath := filepath.Join(dbDir, "controller.db")
	s, err := sqlite.Open(context.Background(), sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	// Trigger WAL/SHM creation and enforce root-only 0600 permissions.
	if _, err := s.ListNetworks(context.Background(), store.PageRequest{Limit: 1}); err != nil {
		_ = s.Close()
		t.Fatalf("ListNetworks: %v", err)
	}
	_ = s.Close()
	for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if _, statErr := os.Stat(p); statErr == nil {
			if err := os.Chmod(p, 0o600); err != nil {
				t.Fatalf("Chmod %s: %v", p, err)
			}
		}
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	runner, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("ReadFile executable: %v", err)
	}
	childPath := filepath.Join(root, "ab20-admin-runner")
	if err := os.WriteFile(childPath, runner, 0o755); err != nil {
		t.Fatalf("WriteFile child runner: %v", err)
	}

	cmd := exec.Command(childPath, "-test.run=^TestAB20_ControllerAdminCLI_UnprivilegedUserDenied$", "-test.timeout=30s")
	cmd.Env = []string{"ZEDHUB_AB20_ADMIN_CHILD_DB=" + dbPath}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged admin child failed: %v\n%s", err, string(out))
	}

	// Verify permissive DB mode (0644) or symlink is refused even when invoked as root.
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatalf("Chmod permissive db: %v", err)
	}
	var out, errBuf bytes.Buffer
	if code := admin.Run(context.Background(), []string{"admin", "bootstrap", "--db", dbPath}, &out, &errBuf, "dev"); code != admin.ExitDenied {
		t.Fatalf("permissive DB mode exit = %d, want %d (stderr=%q)", code, admin.ExitDenied, errBuf.String())
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatalf("restore 0600 db: %v", err)
	}
	linkDB := filepath.Join(dbDir, "link.db")
	if err := os.Symlink(dbPath, linkDB); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := admin.Run(context.Background(), []string{"admin", "bootstrap", "--db", linkDB}, &out, &errBuf, "dev"); code != admin.ExitDenied {
		t.Fatalf("symlink DB exit = %d, want %d (stderr=%q)", code, admin.ExitDenied, errBuf.String())
	}
}
