//go:build linux || darwin

package launchd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testService(t *testing.T) (*service, string) {
	t.Helper()
	root := t.TempDir()
	// Under umask 002 the folder would be group writable, which the service refuses.
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"bin", "jobs", "logs"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "bin/zedhubd"), []byte("test program"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &service{
		jobDir: "/jobs", logPath: "/logs/zedhubd.log", ownerUID: uint32(os.Geteuid()), euid: 0,
		stopWait: time.Second, stopPoll: time.Millisecond,
		openRoot: func() (int, error) {
			return unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		},
		run: func(context.Context, ...string) (int, error) {
			t.Fatal("unexpected launchctl call")
			return 0, nil
		},
	}
	return s, root
}

func servicePlist(root string) string { return filepath.Join(root, "jobs", Label+".plist") }

func writeServicePlist(t *testing.T, root string) {
	t.Helper()
	if err := os.WriteFile(servicePlist(root), []byte("existing plist"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func requireAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file remains: %v", err)
	}
}

func TestInstallOrderAndFiles(t *testing.T) {
	s, root := testService(t)
	var calls []string
	s.run = func(ctx context.Context, args ...string) (int, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("launchctl has no deadline")
		}
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "print" {
			requireAbsent(t, servicePlist(root))
			requireAbsent(t, filepath.Join(root, "logs/zedhubd.log"))
			return 113, nil
		}
		data, err := os.ReadFile(servicePlist(root))
		if err != nil {
			t.Fatal(err)
		}
		assertValidPlist(t, data, "/bin/zedhubd", "/config.json")
		for path, want := range map[string]os.FileMode{servicePlist(root): 0o644, filepath.Join(root, "logs/zedhubd.log"): 0o600} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != want {
				t.Fatalf("mode: %v, %v; want %o", info, err, want)
			}
		}
		return 0, nil
	}
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != nil {
		t.Fatal(err)
	}
	want := []string{"print system/" + Label, "bootstrap system /jobs/" + Label + ".plist"}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	entries, err := os.ReadDir(filepath.Join(root, "jobs"))
	if err != nil || len(entries) != 1 || entries[0].Name() != Label+".plist" {
		t.Fatalf("temporary plist remains: %v, %v", entries, err)
	}
}

func TestInstallModesIndependentOfUmask(t *testing.T) {
	s, root := testService(t)
	s.run = func(_ context.Context, args ...string) (int, error) {
		if args[0] == "print" {
			return 1, nil
		}
		return 0, nil
	}
	// AB-20: never loosen a process-wide umask, even for a public plist.
	old := unix.Umask(0o777)
	defer unix.Umask(old)
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{servicePlist(root): 0o644, filepath.Join(root, "logs/zedhubd.log"): 0o600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("mode: %v, %v; want %o", info, err, want)
		}
	}
}

func TestInstallBootstrapFailureRemovesPlist(t *testing.T) {
	for _, runErr := range []error{nil, errors.New("SYNTHETIC_ERROR_MARKER")} {
		t.Run(map[bool]string{true: "cannot_start", false: "exit_code"}[runErr != nil], func(t *testing.T) {
			s, root := testService(t)
			s.run = func(_ context.Context, args ...string) (int, error) {
				if args[0] == "print" {
					return 1, nil
				}
				return 5, runErr
			}
			if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); !errors.Is(err, ErrFailed) {
				t.Fatalf("error = %v", err)
			}
			entries, err := os.ReadDir(filepath.Join(root, "jobs"))
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed installation left files: %v, %v", entries, err)
			}
		})
	}
}

func TestInstallAlreadyExistsOrLoaded(t *testing.T) {
	for _, loaded := range []bool{false, true} {
		s, root := testService(t)
		if !loaded {
			writeServicePlist(t, root)
		}
		s.run = func(_ context.Context, args ...string) (int, error) {
			if !loaded || !slices.Equal(args, []string{"print", "system/" + Label}) {
				t.Fatalf("unexpected call: %v", args)
			}
			return 0, nil
		}
		if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); !errors.Is(err, ErrExists) {
			t.Fatalf("loaded %v: %v", loaded, err)
		}
		requireAbsent(t, filepath.Join(root, "logs/zedhubd.log"))
	}
}

func TestAB20_InstallConcurrentPlistNeverReplaced(t *testing.T) {
	s, root := testService(t)
	s.run = func(_ context.Context, args ...string) (int, error) {
		if args[0] != "print" {
			t.Fatalf("concurrent installation called %v", args)
		}
		writeServicePlist(t, root)
		return 1, nil
	}
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != ErrExists {
		t.Fatalf("install = %v", err)
	}
	if data, err := os.ReadFile(servicePlist(root)); err != nil || string(data) != "existing plist" {
		t.Fatalf("existing plist changed: %q, %v", data, err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "jobs"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary plist remains: %v, %v", entries, err)
	}
}

func TestInstallRetainsExistingLog(t *testing.T) {
	s, root := testService(t)
	log := filepath.Join(root, "logs/zedhubd.log")
	if err := os.WriteFile(log, []byte("keep log"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.run = func(_ context.Context, args ...string) (int, error) {
		if args[0] == "print" {
			return 1, nil
		}
		return 0, nil
	}
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(log); err != nil || string(data) != "keep log" {
		t.Fatalf("log changed: %q, %v", data, err)
	}
}

func TestUninstallOrderRepeatedAndPreservesLog(t *testing.T) {
	s, root := testService(t)
	writeServicePlist(t, root)
	log := filepath.Join(root, "logs/zedhubd.log")
	if err := os.WriteFile(log, []byte("keep log"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, stopping := true, false
	var calls []string
	s.run = func(_ context.Context, args ...string) (int, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "bootout" {
			stopping = true
			return 0, nil
		}
		if loaded {
			if stopping {
				loaded = false
			}
			return 0, nil
		}
		return 3, nil
	}
	if err := s.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"print system/" + Label, "bootout system/" + Label, "print system/" + Label, "print system/" + Label}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	requireAbsent(t, servicePlist(root))
	if err := s.Uninstall(t.Context()); !errors.Is(err, ErrMissing) {
		t.Fatalf("repeat = %v", err)
	}
	if data, err := os.ReadFile(log); err != nil || string(data) != "keep log" {
		t.Fatalf("log changed: %q, %v", data, err)
	}
}

func TestUninstallTimeoutKeepsPlist(t *testing.T) {
	s, root := testService(t)
	writeServicePlist(t, root)
	s.stopWait = 10 * time.Millisecond
	s.run = func(context.Context, ...string) (int, error) { return 0, nil }
	if err := s.Uninstall(t.Context()); !errors.Is(err, ErrBusy) {
		t.Fatalf("error = %v", err)
	}
	if data, err := os.ReadFile(servicePlist(root)); err != nil || string(data) != "existing plist" {
		t.Fatalf("busy uninstall changed plist: %q, %v", data, err)
	}
}

func TestUninstallMissingJobRemovesPlist(t *testing.T) {
	s, root := testService(t)
	writeServicePlist(t, root)
	s.run = func(context.Context, ...string) (int, error) { return 99, nil }
	if err := s.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, servicePlist(root))
}

func TestUninstallLoadedJobWithoutPlist(t *testing.T) {
	s, root := testService(t)
	loaded := true
	s.run = func(_ context.Context, args ...string) (int, error) {
		if args[0] == "bootout" {
			loaded = false
		}
		if loaded {
			return 0, nil
		}
		return 1, nil
	}
	if err := s.Uninstall(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, servicePlist(root))
}

func TestAB21_UninstallLaunchctlFailureKeepsPlist(t *testing.T) {
	for _, stage := range []string{"bootout", "poll"} {
		t.Run(stage, func(t *testing.T) {
			s, root := testService(t)
			writeServicePlist(t, root)
			stopping := false
			s.run = func(_ context.Context, args ...string) (int, error) {
				if args[0] == "bootout" {
					stopping = true
					if stage == "bootout" {
						return -1, errors.New("SYNTHETIC_ERROR_MARKER")
					}
					return 0, nil
				}
				if stopping {
					return -1, errors.New("SYNTHETIC_ERROR_MARKER")
				}
				return 0, nil
			}
			if err := s.Uninstall(t.Context()); err != ErrFailed {
				t.Fatalf("error = %v", err)
			}
			if data, err := os.ReadFile(servicePlist(root)); err != nil || string(data) != "existing plist" {
				t.Fatalf("plist changed: %q, %v", data, err)
			}
		})
	}
}

func TestAB20_ServiceRequiresRoot(t *testing.T) {
	s, _ := testService(t)
	s.euid = 501
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); !errors.Is(err, ErrDenied) {
		t.Fatalf("install = %v", err)
	}
	if err := s.Uninstall(t.Context()); !errors.Is(err, ErrDenied) {
		t.Fatalf("uninstall = %v", err)
	}
}

func TestAB20_CheckProgram(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		edit func(*testing.T, string)
	}{
		{"relative", "bin/zedhubd", nil},
		{"unclean", "/bin/../bin/zedhubd", nil},
		{"trailing_slash", "/bin/zedhubd/", nil},
		{"missing", "/bin/missing", nil},
		{"directory", "/bin", nil},
		{"no_execute", "/bin/zedhubd", func(t *testing.T, root string) { chmodTest(t, filepath.Join(root, "bin/zedhubd"), 0o644) }},
		{"group_writable_program", "/bin/zedhubd", func(t *testing.T, root string) { chmodTest(t, filepath.Join(root, "bin/zedhubd"), 0o775) }},
		{"group_writable_parent", "/bin/zedhubd", func(t *testing.T, root string) { chmodTest(t, filepath.Join(root, "bin"), 0o775) }},
		{"world_writable_parent", "/bin/zedhubd", func(t *testing.T, root string) { chmodTest(t, root, 0o707) }},
		{"sticky_parent", "/bin/zedhubd", func(t *testing.T, root string) { chmodTest(t, filepath.Join(root, "bin"), os.ModeSticky|0o755) }},
		{"program_link", "/bin/link", func(t *testing.T, root string) { symlinkTest(t, "zedhubd", filepath.Join(root, "bin/link")) }},
		{"parent_link", "/alias/zedhubd", func(t *testing.T, root string) { symlinkTest(t, "bin", filepath.Join(root, "alias")) }},
		{"fifo", "/bin/fifo", func(t *testing.T, root string) {
			if err := unix.Mkfifo(filepath.Join(root, "bin/fifo"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root := testService(t)
			if err := s.CheckProgram("/bin/zedhubd"); err != nil {
				t.Fatalf("safe program refused: %v", err)
			}
			if tc.edit != nil {
				tc.edit(t, root)
			}
			if err := s.CheckProgram(tc.path); !errors.Is(err, ErrProgram) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func chmodTest(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func symlinkTest(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestAB20_PlistLinkNeverRemovedOrReplaced(t *testing.T) {
	s, root := testService(t)
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("keep target"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkTest(t, target, servicePlist(root))
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); !errors.Is(err, ErrExists) {
		t.Fatalf("install = %v", err)
	}
	s.run = func(context.Context, ...string) (int, error) { return 1, nil }
	if err := s.Uninstall(t.Context()); !errors.Is(err, ErrFailed) {
		t.Fatalf("uninstall = %v", err)
	}
	if _, err := os.Readlink(servicePlist(root)); err != nil {
		t.Fatalf("link removed: %v", err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "keep target" {
		t.Fatalf("target changed: %q, %v", data, err)
	}
}

func TestAB20_InstallUnsafeLogOrParent(t *testing.T) {
	for _, kind := range []string{"log_link", "log_directory", "log_fifo", "log_hardlink", "log_public", "log_parent_link", "job_parent_link", "group_writable_parent"} {
		t.Run(kind, func(t *testing.T) {
			s, root := testService(t)
			log := filepath.Join(root, "logs/zedhubd.log")
			switch kind {
			case "log_link":
				symlinkTest(t, "../bin/zedhubd", log)
			case "log_directory":
				if err := os.Mkdir(log, 0o700); err != nil {
					t.Fatal(err)
				}
			case "log_fifo":
				if err := unix.Mkfifo(log, 0o600); err != nil {
					t.Fatal(err)
				}
			case "log_hardlink":
				if err := os.Link(filepath.Join(root, "bin/zedhubd"), log); err != nil {
					t.Fatal(err)
				}
			case "log_public":
				if err := os.WriteFile(log, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			case "log_parent_link":
				symlinkTest(t, "logs", filepath.Join(root, "alias"))
				s.logPath = "/alias/zedhubd.log"
			case "job_parent_link":
				symlinkTest(t, "jobs", filepath.Join(root, "alias"))
				s.jobDir = "/alias"
			case "group_writable_parent":
				chmodTest(t, filepath.Join(root, "logs"), 0o775)
			}
			s.run = func(_ context.Context, args ...string) (int, error) {
				if args[0] != "print" {
					t.Fatalf("unsafe install called %v", args)
				}
				return 1, nil
			}
			if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); !errors.Is(err, ErrFailed) {
				t.Fatalf("error = %v", err)
			}
			requireAbsent(t, servicePlist(root))
		})
	}
}

func TestAB21_LaunchctlErrorsNeverMeanMissing(t *testing.T) {
	for _, cause := range []error{errors.New("SYNTHETIC_ERROR_MARKER"), context.DeadlineExceeded, context.Canceled} {
		s, root := testService(t)
		s.run = func(context.Context, ...string) (int, error) { return 1, cause }
		if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != ErrFailed || strings.Contains(err.Error(), "MARKER") {
			t.Fatalf("install = %v", err)
		}
		writeServicePlist(t, root)
		if err := s.Uninstall(t.Context()); err != ErrFailed || strings.Contains(err.Error(), "MARKER") {
			t.Fatalf("uninstall = %v", err)
		}
		if _, err := os.Stat(servicePlist(root)); err != nil {
			t.Fatalf("plist removed after launchctl error: %v", err)
		}
	}
}

func TestAB21_ServiceErrorsHidePaths(t *testing.T) {
	s, _ := testService(t)
	for _, path := range []string{"SYNTHETIC_ERROR_MARKER", "/SYNTHETIC_ERROR_MARKER", "/bin/../SYNTHETIC_ERROR_MARKER"} {
		if err := s.CheckProgram(path); err != ErrProgram || strings.Contains(err.Error(), "MARKER") {
			t.Fatalf("program = %v", err)
		}
	}
	s.openRoot = func() (int, error) { return -1, errors.New("SYNTHETIC_ERROR_MARKER") }
	if err := s.Install(t.Context(), "/bin/zedhubd", "/config.json"); err != ErrProgram {
		t.Fatalf("install = %v", err)
	}
}

func TestAB20_ForeignProgramAndPlistOwners(t *testing.T) {
	s, root := testService(t)
	s.ownerUID++
	if err := s.CheckProgram("/bin/zedhubd"); err != ErrProgram {
		t.Fatalf("foreign owner = %v", err)
	}
	writeServicePlist(t, root)
	dir, err := unix.Open(filepath.Join(root, "jobs"), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dir) }()
	if err := s.removePlist(dir, nil); err != ErrFailed {
		t.Fatalf("foreign plist owner = %v", err)
	}
	if _, err := os.Lstat(servicePlist(root)); err != nil {
		t.Fatalf("foreign plist removed: %v", err)
	}
}

func TestAB21_LaunchctlCommandAndBoundedDiscard(t *testing.T) {
	cmd, output := launchctlCommand(t.Context(), "print", jobTarget)
	if cmd.Path != "/bin/launchctl" || !slices.Equal(cmd.Args, []string{"/bin/launchctl", "print", jobTarget}) {
		t.Fatalf("command = %q, %v", cmd.Path, cmd.Args)
	}
	if cmd.Env == nil || len(cmd.Env) != 0 || cmd.Stdout != output || cmd.Stderr != output || cmd.WaitDelay <= 0 {
		t.Fatal("launchctl inherits environment, output, or unbounded pipe waits")
	}
	if n, err := output.Write([]byte(strings.Repeat("x", maxOutputBytes))); err != nil || n != maxOutputBytes {
		t.Fatalf("bounded write = %d, %v", n, err)
	}
	if n, err := output.Write([]byte("SYNTHETIC_ERROR_MARKER")); err != ErrFailed || n != 0 || !output.exceeded {
		t.Fatalf("overflow = %d, %v", n, err)
	}
}

func TestLaunchctlCanceledCallNeverRuns(t *testing.T) {
	s, _ := testService(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.call(ctx, "print", jobTarget); err != ErrFailed {
		t.Fatalf("canceled call = %v", err)
	}
}

// launchctl can wait until the agent has stopped, for which the plist allows 25 s.
func TestUninstallGivesTheAgentTimeToStop(t *testing.T) {
	s, _ := testService(t)
	s.stopWait = stopWait
	s.run = func(ctx context.Context, args ...string) (int, error) {
		deadline, _ := ctx.Deadline()
		if left := time.Until(deadline); args[0] == "bootout" && left < 25*time.Second {
			t.Errorf("bootout may take only %s", left)
		}
		return 113, nil
	}
	if err := s.Uninstall(t.Context()); err != ErrMissing {
		t.Fatal(err)
	}
}
