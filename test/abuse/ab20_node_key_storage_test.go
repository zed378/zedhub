//go:build linux

package abuse

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/agent/keys"
)

// AB-20: use a separate OS identity, not a simulated permission decision.
func TestAB20_KeyStorage_UnprivilegedUserDenied(t *testing.T) {
	if dir := os.Getenv("ZEDHUB_AB20_CHILD"); dir != "" {
		if os.Geteuid() != 65534 {
			t.Fatal("child did not drop privileges")
		}
		if _, err := os.ReadDir(dir); !errors.Is(err, os.ErrPermission) {
			t.Fatal("unprivileged directory listing was not denied")
		}
		for _, name := range []string{"machine.key", "node.key", "disco.key"} {
			if _, err := os.ReadFile(filepath.Join(dir, name)); !errors.Is(err, os.ErrPermission) {
				t.Fatal("unprivileged key read was not denied")
			}
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to launch a distinct unprivileged UID; coordinator must run this gate as root")
	}
	root, err := os.MkdirTemp("", "zedhub-ab20-")
	if err != nil {
		t.Fatal("create isolated test directory")
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error("remove isolated test directory")
		}
	})
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal("allow child to traverse test parent")
	}
	dir := filepath.Join(root, "state")
	if _, err := keys.LoadOrCreate(dir); err != nil {
		t.Fatal("create protected test identity")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal("locate test executable")
	}
	runner, err := os.ReadFile(self)
	if err != nil {
		t.Fatal("read test executable")
	}
	childPath := filepath.Join(root, "ab20-runner")
	if err := os.WriteFile(childPath, runner, 0o755); err != nil {
		t.Fatal("copy executable into traversable test parent")
	}
	// AB-20 uses a fixed executable and arguments; the child reports no key bytes.
	cmd := exec.Command(childPath, "-test.run=^TestAB20_KeyStorage_UnprivilegedUserDenied$", "-test.timeout=30s")
	cmd.Env = []string{"ZEDHUB_AB20_CHILD=" + dir}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}}
	if err := cmd.Run(); err != nil {
		t.Fatal("unprivileged read-denial child failed")
	}
}

func TestAB20_KeyStorage_PermissiveOrWrongOwnerFailsClosed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal("create permissive state directory")
	}
	if _, err := keys.LoadOrCreate(dir); err == nil {
		t.Fatal("permissive state directory was accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal("secure state directory for file test")
	}
	if _, err := keys.LoadOrCreate(dir); err != nil {
		t.Fatal("create identity in owner-only directory")
	}
	path := filepath.Join(dir, "machine.key")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal("make key file permissive")
	}
	if _, err := keys.LoadOrCreate(dir); err == nil {
		t.Fatal("permissive key file was accepted")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatal("loader repaired or replaced the untrusted key file")
	}
	if os.Geteuid() != 0 {
		t.Log("foreign-owner mutation requires root; ownership enforcement is covered by fstat validation")
		return
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal("restore restrictive file mode")
	}
	if err := os.Chown(path, 65534, 65534); err != nil {
		t.Fatal("make test key file foreign-owned")
	}
	if _, err := keys.LoadOrCreate(dir); err == nil {
		t.Fatal("foreign-owned key file was accepted")
	}
	if err := os.Chown(path, 0, 0); err != nil {
		t.Fatal("restore key file owner")
	}
	if err := os.Chown(dir, 65534, 65534); err != nil {
		t.Fatal("make state directory foreign-owned")
	}
	if _, err := keys.LoadOrCreate(dir); err == nil {
		t.Fatal("foreign-owned directory was accepted")
	}
}

func TestAB20_KeyStorage_SymlinkAndHardlinkRejected(t *testing.T) {
	t.Run("directory symlink", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal("create benign target directory")
		}
		link := filepath.Join(root, "linked-state")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal("create symlink for mandatory Linux boundary test")
		}
		if _, err := keys.LoadOrCreate(link); err == nil {
			t.Fatal("symlinked state directory was accepted")
		}
	})

	t.Run("key symlink and hardlink", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if _, err := keys.LoadOrCreate(dir); err != nil {
			t.Fatal("create test identity")
		}
		path := filepath.Join(dir, "machine.key")
		original := filepath.Join(dir, "original")
		if err := os.Rename(path, original); err != nil {
			t.Fatal("move test key file")
		}
		if err := os.Symlink(original, path); err != nil {
			t.Fatal("create symlink for mandatory Linux boundary test")
		}
		if _, err := keys.LoadOrCreate(dir); err == nil {
			t.Fatal("symlinked key file was accepted")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal("remove test symlink")
		}
		if err := os.Rename(original, path); err != nil {
			t.Fatal("restore test key file")
		}
		if err := os.Link(path, filepath.Join(dir, "linked-copy")); err != nil {
			t.Fatal("create hardlink test")
		}
		if _, err := keys.LoadOrCreate(dir); err == nil {
			t.Fatal("hard-linked key file was accepted")
		}
	})
}
