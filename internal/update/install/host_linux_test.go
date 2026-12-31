//go:build linux

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
)

// The host test replaces the programs in /usr/local/bin and restarts
// zedhubd.service, so it runs only in the containers of
// test/packages/install/update.sh, which sets these variables.
const (
	hostTestEnv  = "ZEDHUB_UPDATE_HOST_TEST"
	hostChildEnv = "ZEDHUB_UPDATE_HOST_CHILD"
	hostBinDir   = "/usr/local/bin"
	hostOld      = "1.0.0"
	hostNew      = "1.2.0"
)

func hostPrograms(t *testing.T, version string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	for _, name := range []string{"zedhubd", "zedhub"} {
		data, err := os.ReadFile(filepath.Join(os.Getenv(hostTestEnv), version, name)) // #nosec G304,G703 -- path of the test container
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	return files
}

func hostUpdate(ctx context.Context, t *testing.T, version string, files map[string][]byte, tamper bool, health time.Duration) error {
	t.Helper()
	auth := newSyntheticAuthority(t)
	dir, _, _ := writeReleaseDir(t, auth, version, hostTarget(), files)
	if tamper {
		p := filepath.Join(dir, "zedhubd")
		data := bytes.Clone(files["zedhubd"])
		data[len(data)/2] ^= 1
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := linuxDeps()
	// This program is the test, not the installed agent.
	d.executable = func() (string, error) { return filepath.Join(hostBinDir, "zedhubd"), nil }
	return runWithDeps(ctx, Options{
		Source: dir, TargetDir: hostBinDir, SocketPath: localapi.DefaultPath,
		LockPath: filepath.Join(hostBinDir, lockFileName), CurrentVersion: hostOld,
		Target: hostTarget(), HealthTimeout: health,
	}, auth.policy, d)
}

func hostWaitVersion(t *testing.T, want string) {
	t.Helper()
	var got string
	var err error
	for range 100 {
		if got, err = (linuxVersionProbe{}).Version(context.Background(), localapi.DefaultPath); err == nil && got == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	state, _ := exec.Command(systemctlPath, "status", "--no-pager", serviceUnitName).CombinedOutput()
	t.Fatalf("version = %q (%v), want %q\n%s", got, err, want, state)
}

func hostMainPID(t *testing.T) string {
	t.Helper()
	out, err := exec.Command(systemctlPath, "show", "-p", "MainPID", "--value", serviceUnitName).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// hostUnchanged checks that the old version is on disk and running, and that
// nothing of the failed update is left behind.
func hostUnchanged(t *testing.T) {
	t.Helper()
	hostWaitVersion(t, hostOld)
	for name, want := range hostPrograms(t, hostOld) {
		assertFileContent(t, filepath.Join(hostBinDir, name), want)
	}
	for _, name := range []string{journalFileName, "zedhubd" + newSuffix, "zedhub" + newSuffix, "zedhubd" + tempSuffix, "zedhub" + tempSuffix} {
		if _, err := os.Lstat(filepath.Join(hostBinDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is left behind (%v)", name, err)
		}
	}
}

func TestHostUpdate(t *testing.T) {
	if os.Getenv(hostTestEnv) == "" {
		t.Skip("needs the container of test/packages/install/update.sh")
	}
	broken := map[string][]byte{"zedhubd": []byte("#!/bin/sh\nexit 1\n"), "zedhub": hostPrograms(t, hostNew)["zedhub"]}
	if os.Getenv(hostChildEnv) != "" {
		_ = hostUpdate(context.Background(), t, hostNew, broken, false, time.Minute)
		return
	}
	hostUnchanged(t)

	t.Run("program of a package is refused", func(t *testing.T) {
		owner, err := (linuxPackageManager{}).Owner(context.Background(), systemctlPath)
		if err != nil || owner != "deb" && owner != "rpm" {
			t.Errorf("owner of systemctl = %q, %v", owner, err)
		}
		if owner, err := (linuxPackageManager{}).Owner(context.Background(), filepath.Join(hostBinDir, "zedhubd")); err != nil || owner != "" {
			t.Errorf("owner of the tarball program = %q, %v", owner, err)
		}
	})
	t.Run("changed file never runs", func(t *testing.T) {
		pid := hostMainPID(t)
		if err := hostUpdate(context.Background(), t, hostNew, hostPrograms(t, hostNew), true, time.Minute); err == nil {
			t.Fatal("changed file was accepted")
		}
		hostUnchanged(t)
		if got := hostMainPID(t); got != pid {
			t.Errorf("service restarted: pid %s, then %s", pid, got)
		}
	})
	// The crash loop of the new version uses up the start limit of systemd (5 in
	// 10 s), which must not stop the way back. The limit counts in fixed windows,
	// so a quiet service comes first.
	for _, wait := range []time.Duration{9300 * time.Millisecond, 9600 * time.Millisecond, 9900 * time.Millisecond} {
		t.Run("version that does not start, "+wait.String(), func(t *testing.T) {
			time.Sleep(11 * time.Second)
			if err := hostUpdate(context.Background(), t, hostNew, broken, false, wait); !errors.Is(err, ErrHealthCheck) || errors.Is(err, ErrRollbackFailed) {
				t.Errorf("err = %v, want only ErrHealthCheck", err)
			}
			hostUnchanged(t)
		})
	}
	t.Run("program of another version", func(t *testing.T) {
		if err := hostUpdate(context.Background(), t, "1.1.0", hostPrograms(t, hostNew), false, 5*time.Second); !errors.Is(err, ErrHealthCheck) || errors.Is(err, ErrRollbackFailed) {
			t.Errorf("err = %v, want only ErrHealthCheck", err)
		}
		hostUnchanged(t)
	})
	t.Run("operator stops the command", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if err := hostUpdate(ctx, t, hostNew, broken, false, time.Minute); err == nil || errors.Is(err, ErrRollbackFailed) {
			t.Errorf("err = %v", err)
		}
		hostUnchanged(t)
	})
	t.Run("updater killed after the exchange", func(t *testing.T) {
		child := exec.Command(os.Args[0], "-test.run=^TestHostUpdate$") // #nosec G204,G702 -- this test program
		child.Env = append(os.Environ(), hostChildEnv+"=1")
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		journal := filepath.Join(hostBinDir, journalFileName)
		for i := 0; ; i++ {
			data, _ := os.ReadFile(journal) // #nosec G304 -- path of the test container
			if bytes.Contains(data, []byte(phaseRestart)) {
				break
			}
			if i > 300 {
				t.Fatal("the update never reached the restart")
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = child.Process.Kill()
		_ = child.Wait()
		if err := hostUpdate(context.Background(), t, hostNew, hostPrograms(t, hostNew), false, time.Minute); !errors.Is(err, ErrInterrupted) {
			t.Fatalf("err = %v, want ErrInterrupted", err)
		}
		hostUnchanged(t)
	})
	t.Run("good version", func(t *testing.T) {
		pid := hostMainPID(t)
		if err := hostUpdate(context.Background(), t, hostNew, hostPrograms(t, hostNew), false, time.Minute); err != nil {
			t.Fatal(err)
		}
		hostWaitVersion(t, hostNew)
		if hostMainPID(t) == pid {
			t.Error("service did not restart")
		}
		old := hostPrograms(t, hostOld)
		for name, want := range hostPrograms(t, hostNew) {
			p := filepath.Join(hostBinDir, name)
			assertFileContent(t, p, want)
			assertFileContent(t, p+previousSuffix, old[name])
			if info, err := os.Stat(p); err != nil || info.Mode().Perm() != fileMode {
				t.Errorf("%s: %v, %v", name, info, err)
			}
		}
		if _, err := os.Lstat(filepath.Join(hostBinDir, journalFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("journal is left behind (%v)", err)
		}
	})
}
