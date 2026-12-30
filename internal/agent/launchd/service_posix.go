//go:build linux || darwin

package launchd

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zed378/zedhub/internal/agent/posixfs"
)

// AB-21: neither filesystem errors nor launchctl output may reach the terminal.
var (
	ErrDenied  = errors.New("launchd: root rights required")
	ErrExists  = errors.New("launchd: service already exists")
	ErrMissing = errors.New("launchd: service is not installed")
	ErrBusy    = errors.New("launchd: service did not stop")
	ErrProgram = errors.New("launchd: unsafe program or parent folder")
	ErrFailed  = errors.New("launchd: service manager operation failed")
)

const (
	plistName = Label + ".plist"
	jobTarget = "system/" + Label
	// ADR-223: initial limits; the stop budget exceeds the plist's 25 s exit budget.
	stopWait       = 30 * time.Second
	stopPoll       = 200 * time.Millisecond
	commandTimeout = 10 * time.Second
	maxOutputBytes = 16 << 10
)

type service struct {
	jobDir   string
	logPath  string
	ownerUID uint32
	euid     int
	openRoot func() (int, error)
	run      func(context.Context, ...string) (int, error)
	stopWait time.Duration
	stopPoll time.Duration
}

func systemService() *service {
	return &service{
		jobDir: "/Library/LaunchDaemons", logPath: "/private/var/log/zedhubd.log",
		ownerUID: 0, euid: os.Geteuid(),
		openRoot: func() (int, error) {
			return unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		},
		run: runLaunchctl, stopWait: stopWait, stopPoll: stopPoll,
	}
}

// CheckProgram rejects binaries that another local user could replace (AB-20).
func CheckProgram(path string) error { return systemService().CheckProgram(path) }

func (s *service) CheckProgram(path string) error {
	if !cleanAbsolute(path) || path == "/" {
		return ErrProgram
	}
	dir, err := s.openDirectory(filepath.Dir(path))
	if err != nil {
		return ErrProgram
	}
	defer func() { _ = unix.Close(dir) }()
	fd, err := unix.Openat(dir, filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrProgram
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !s.regular(&st) || st.Mode&0o111 == 0 || st.Mode&0o022 != 0 {
		return ErrProgram
	}
	return nil
}

// Install starts the job immediately through the plist's RunAtLoad (ADR-223).
func Install(ctx context.Context, program, config string) error {
	return systemService().Install(ctx, program, config)
}

func (s *service) Install(ctx context.Context, program, config string) error {
	if s.euid != 0 {
		return ErrDenied
	}
	if ctx.Err() != nil {
		return ErrFailed
	}
	if err := s.CheckProgram(program); err != nil {
		return err
	}
	if !cleanAbsolute(config) {
		return ErrFailed
	}
	data, err := Plist(program, config)
	if err != nil {
		return ErrFailed
	}
	dir, err := s.openDirectory(s.jobDir)
	if err != nil {
		return ErrFailed
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if err := unix.Fstatat(dir, plistName, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return ErrExists
	} else if !errors.Is(err, unix.ENOENT) {
		return ErrFailed
	}
	loaded, err := s.loaded(ctx)
	if err != nil {
		return err
	}
	if loaded {
		return ErrExists
	}
	if err := s.prepareLog(); err != nil {
		return err
	}
	installed, err := s.writePlist(dir, data)
	if err != nil {
		return err
	}
	code, err := s.call(ctx, "bootstrap", "system", filepath.Join(s.jobDir, plistName))
	if err != nil || code != 0 {
		_ = s.removePlist(dir, &installed)
		return ErrFailed
	}
	return nil
}

// Uninstall retains the log, configuration and node identity (ADR-223).
func Uninstall(ctx context.Context) error { return systemService().Uninstall(ctx) }

func (s *service) Uninstall(ctx context.Context) error {
	if s.euid != 0 {
		return ErrDenied
	}
	hadJob, err := s.loaded(ctx)
	if err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, s.stopWait)
	defer cancel()
	// bootout can wait until the agent has stopped, which takes longer than another call.
	if _, err := s.callFor(waitCtx, s.stopWait, "bootout", jobTarget); err != nil {
		if waitCtx.Err() != nil {
			return stopError(ctx)
		}
		return err
	}
	tick := time.NewTicker(s.stopPoll)
	defer tick.Stop()
	for {
		if waitCtx.Err() != nil {
			return stopError(ctx)
		}
		loaded, err := s.loaded(waitCtx)
		if err != nil {
			if waitCtx.Err() != nil {
				return stopError(ctx)
			}
			return err
		}
		if !loaded {
			break
		}
		hadJob = true
		select {
		case <-waitCtx.Done():
			return stopError(ctx)
		case <-tick.C:
		}
	}
	if ctx.Err() != nil {
		return ErrFailed
	}
	dir, err := s.openDirectory(s.jobDir)
	if errors.Is(err, unix.ENOENT) {
		if hadJob {
			return nil
		}
		return ErrMissing
	}
	if err != nil {
		return ErrFailed
	}
	defer func() { _ = unix.Close(dir) }()
	err = s.removePlist(dir, nil)
	if errors.Is(err, ErrMissing) && hadJob {
		return nil
	}
	return err
}

func stopError(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrFailed
	}
	return ErrBusy
}

func cleanAbsolute(path string) bool {
	return validPath(path) && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func (s *service) regular(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == s.ownerUID
}

func (s *service) safeDirectory(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR &&
		st.Uid == s.ownerUID && st.Mode&(0o022|unix.S_ISVTX) == 0
}

func (s *service) openDirectory(path string) (int, error) {
	if !cleanAbsolute(path) {
		return -1, unix.EINVAL
	}
	fd, err := s.openRoot()
	if err != nil {
		return -1, err
	}
	if !s.safeDirectory(fd) {
		_ = unix.Close(fd)
		return -1, unix.EPERM
	}
	if path == "/" {
		return fd, nil
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		// AB-20: each lookup stays anchored to an already checked directory.
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		closeErr := unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		if closeErr != nil || !s.safeDirectory(next) {
			_ = unix.Close(next)
			return -1, unix.EPERM
		}
		fd = next
	}
	return fd, nil
}

func (s *service) prepareLog() error {
	if !cleanAbsolute(s.logPath) || s.logPath == "/" {
		return ErrFailed
	}
	dir, err := s.openDirectory(filepath.Dir(s.logPath))
	if err != nil {
		return ErrFailed
	}
	defer func() { _ = unix.Close(dir) }()
	flags := unix.O_WRONLY | unix.O_APPEND | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Openat(dir, filepath.Base(s.logPath), flags|unix.O_CREAT|unix.O_EXCL, 0o600)
	created := err == nil
	if errors.Is(err, unix.EEXIST) {
		fd, err = unix.Openat(dir, filepath.Base(s.logPath), flags, 0)
	}
	if err != nil {
		return ErrFailed
	}
	f := os.NewFile(uintptr(fd), "launchd-log")
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !s.regular(&st) || st.Nlink != 1 {
		return ErrFailed
	}
	if !created {
		if st.Mode&0o7777 != 0o600 {
			return ErrFailed
		}
		return nil
	}
	if f.Chmod(0o600) != nil || posixfs.SyncFile(f) != nil || posixfs.Sync(dir) != nil {
		return ErrFailed
	}
	return nil
}

func (s *service) writePlist(dir int, data []byte) (unix.Stat_t, error) {
	var st unix.Stat_t
	temp := "." + Label + "." + rand.Text() + ".tmp"
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return st, ErrFailed
	}
	defer func() { _ = unix.Unlinkat(dir, temp, 0) }()
	f := os.NewFile(uintptr(fd), "launchd-plist")
	defer func() { _ = f.Close() }()
	if unix.Fstat(fd, &st) != nil || !s.regular(&st) || st.Nlink != 1 {
		return st, ErrFailed
	}
	if n, err := f.Write(data); err != nil || n != len(data) {
		return st, ErrFailed
	}
	if f.Chmod(0o644) != nil || posixfs.SyncFile(f) != nil {
		return st, ErrFailed
	}
	if err := f.Close(); err != nil {
		return st, ErrFailed
	}
	if err := posixfs.RenameNoReplace(dir, temp, plistName); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return st, ErrExists
		}
		return st, ErrFailed
	}
	if posixfs.Sync(dir) != nil {
		_ = s.removePlist(dir, &st)
		return st, ErrFailed
	}
	return st, nil
}

func (s *service) removePlist(dir int, expected *unix.Stat_t) error {
	var st unix.Stat_t
	err := unix.Fstatat(dir, plistName, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return ErrMissing
	}
	if err != nil || !s.regular(&st) || expected != nil && (st.Dev != expected.Dev || st.Ino != expected.Ino) {
		return ErrFailed
	}
	if unix.Unlinkat(dir, plistName, 0) != nil || posixfs.Sync(dir) != nil {
		return ErrFailed
	}
	return nil
}

func (s *service) loaded(ctx context.Context) (bool, error) {
	code, err := s.call(ctx, "print", jobTarget)
	return code == 0, err
}

func (s *service) call(ctx context.Context, args ...string) (int, error) {
	return s.callFor(ctx, commandTimeout, args...)
}

func (s *service) callFor(ctx context.Context, limit time.Duration, args ...string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if ctx.Err() != nil {
		return -1, ErrFailed
	}
	code, err := s.run(ctx, args...)
	if err != nil || ctx.Err() != nil || code < 0 {
		return -1, ErrFailed
	}
	return code, nil
}

func launchctlCommand(ctx context.Context, args ...string) (*exec.Cmd, *discardOutput) {
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...) // #nosec G204 -- fixed program without a shell; the arguments are fixed names
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	output := &discardOutput{remaining: maxOutputBytes}
	cmd.Stdout, cmd.Stderr = output, output
	return cmd, output
}

func runLaunchctl(ctx context.Context, args ...string) (int, error) {
	cmd, output := launchctlCommand(ctx, args...)
	err := cmd.Run()
	if ctx.Err() != nil || output.exceeded {
		return -1, ErrFailed
	}
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() >= 0 {
		return exit.ExitCode(), nil
	}
	return -1, ErrFailed
}

type discardOutput struct {
	remaining int
	exceeded  bool
}

func (w *discardOutput) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		w.exceeded = true
		return 0, ErrFailed
	}
	w.remaining -= len(p)
	return len(p), nil
}
