package abuse

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/agent/identity"
)

// The root abuse gate forbids skips, so as root this test repeats itself in a
// child process with the nobody identity (AB-20, ADR-105).
func TestAB20_PendingUnprivilegedRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		if _, err := identity.OpenFileStore(filepath.Join(t.TempDir(), "state")); !errors.Is(err, identity.ErrStorage) {
			t.Fatal("unprivileged state store accepted")
		}
		return
	}
	dir := traversableTempDir(t)
	binary, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "identity.test")
	if err := os.WriteFile(child, binary, 0o755); err != nil { // #nosec G306 -- the peer must execute it
		t.Fatal(err)
	}
	command := exec.Command(child, "-test.run=^TestAB20_PendingUnprivilegedRefused$", "-test.v") // #nosec G204 -- copy of this test binary
	command.Dir = dir
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestAB20_PendingUnprivilegedRefused") {
		t.Fatalf("unprivileged child did not pass: %v: %s", err, output)
	}
}
