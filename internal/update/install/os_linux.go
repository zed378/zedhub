//go:build linux

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/update"
	"golang.org/x/sys/unix"
)

const (
	dpkgQueryPath      = "/usr/bin/dpkg-query"
	rpmPath            = "/usr/bin/rpm"
	systemctlPath      = "/usr/bin/systemctl"
	serviceUnitName    = "zedhubd.service"
	commandTimeout     = 10 * time.Second
	restartTimeout     = 30 * time.Second
	socketDialTimeout  = 5 * time.Second
	maxCommandOutBytes = 64 << 10
)

func platformRun(ctx context.Context, opts Options) error {
	if opts.TargetDir == "" {
		exe, err := os.Executable()
		if err != nil {
			return ErrInvalidSource
		}
		opts.TargetDir = filepath.Dir(exe)
	}
	if opts.SocketPath == "" {
		opts.SocketPath = localapi.DefaultPath
	}
	if opts.LockPath == "" {
		// Not in /run/zedhub: systemd removes that folder when the agent stops.
		opts.LockPath = filepath.Join(opts.TargetDir, lockFileName)
	}
	if opts.Target == "" {
		opts.Target = hostTarget()
	}

	// Always use the compiled-in policy; no flag, env var, or build tag overrides it (ADR-234, SG-09).
	return runWithDeps(ctx, opts, update.DefaultPolicy(), linuxDeps())
}

func linuxDeps() deps {
	return deps{
		isRoot:      func() bool { return unix.Geteuid() == 0 },
		acquireLock: acquireLinuxLock,
		pkgMgr:      linuxPackageManager{},
		service:     linuxServiceManager{},
		probe:       linuxVersionProbe{},
		fs:          linuxFS{},
		checkTarget: checkTargetDir,
		openSource: func(ctx context.Context, source string) (releaseSource, error) {
			return openSource(ctx, source, linuxFS{}, nil)
		},
		executable: os.Executable,
	}
}

func hostTarget() string {
	if runtime.GOARCH == "arm" {
		return "linux-armv7"
	}
	return runtime.GOOS + "-" + runtime.GOARCH
}

// checkTargetDir refuses a folder that others than root can change, because they
// could replace a file between its check and its use.
func checkTargetDir(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return ErrUnsafeTarget
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0o022 != 0 {
		return ErrUnsafeTarget
	}
	return nil
}

type linuxLock struct {
	fd int
}

func (l *linuxLock) Release() error {
	_ = unix.Flock(l.fd, unix.LOCK_UN)
	return unix.Close(l.fd)
}

func acquireLinuxLock(path string) (lockHandle, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o7777 != 0o600 {
		_ = unix.Close(fd)
		return nil, ErrUnsafeTarget
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, ErrBusy
	}
	return &linuxLock{fd: fd}, nil
}

type linuxFS struct{}

func (linuxFS) Lstat(p string) (os.FileInfo, error) { return os.Lstat(p) }

func (linuxFS) OpenRead(p string) (io.ReadCloser, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}

func (linuxFS) CreateExclusive(p string, mode os.FileMode) (syncWriteCloser, error) {
	fd, err := unix.Open(p, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, err
	}
	// The umask of the operator must not decide who can run the program.
	if err := unix.Fchmod(fd, uint32(mode.Perm())); err != nil {
		_ = unix.Close(fd)
		_ = os.Remove(p)
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}

func (linuxFS) ReadFileBounded(p string, limit int64) ([]byte, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrFetch
	}
	return data, nil
}

func (linuxFS) Rename(oldPath, newPath string) error { return os.Rename(oldPath, newPath) }
func (linuxFS) Link(oldPath, newPath string) error   { return os.Link(oldPath, newPath) }
func (linuxFS) Remove(p string) error                { return os.Remove(p) }

func (linuxFS) SyncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Fsync(fd)
}

type linuxPackageManager struct{}

func (linuxPackageManager) Owner(ctx context.Context, programPath string) (string, error) {
	if owned, err := queryPackageOwner(ctx, dpkgQueryPath, "-S", programPath); err != nil {
		return "", err
	} else if owned {
		return "deb", nil
	}
	if owned, err := queryPackageOwner(ctx, rpmPath, "-qf", programPath); err != nil {
		return "", err
	} else if owned {
		return "rpm", nil
	}
	return "", nil
}

func queryPackageOwner(ctx context.Context, toolPath, flagArg, programPath string) (bool, error) {
	if _, err := os.Lstat(toolPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	qCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	// #nosec G204 -- fixed tools; the path is this program, passed as one argument.
	cmd := exec.CommandContext(qCtx, toolPath, flagArg, programPath)
	out := &boundedBuffer{limit: maxCommandOutBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

type linuxServiceManager struct{}

func (linuxServiceManager) Restart(ctx context.Context) error {
	rCtx, cancel := context.WithTimeout(ctx, restartTimeout)
	defer cancel()
	// A new version that crashes in a loop uses up the start limit of systemd,
	// which would then refuse to start the previous version. A failure here shows
	// up in the restart.
	_ = exec.CommandContext(rCtx, systemctlPath, "reset-failed", serviceUnitName).Run()
	cmd := exec.CommandContext(rCtx, systemctlPath, "restart", serviceUnitName)
	out := &boundedBuffer{limit: maxCommandOutBytes}
	cmd.Stdout = out
	cmd.Stderr = out
	return cmd.Run()
}

type linuxVersionProbe struct{}

func (linuxVersionProbe) Version(ctx context.Context, socketPath string) (string, error) {
	dialer := net.Dialer{Timeout: socketDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(socketDialTimeout))

	reqBytes, err := json.Marshal(localapi.Request{
		Version: localapi.ProtocolVersion,
		Method:  "status",
		Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		return "", err
	}
	if err := localapi.WriteFrame(conn, reqBytes, localapi.MaxRequestBytes); err != nil {
		return "", err
	}
	respBytes, err := localapi.ReadFrame(conn, localapi.MaxResponseBytes)
	if err != nil {
		return "", err
	}
	var resp localapi.Response
	if err := json.Unmarshal(respBytes, &resp); err != nil || !resp.OK {
		return "", ErrHealthCheck
	}
	var status struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(resp.Payload, &status); err != nil {
		return "", ErrHealthCheck
	}
	return status.Version, nil
}

type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len() >= b.limit {
		return len(p), nil
	}
	remain := b.limit - b.buf.Len()
	if len(p) > remain {
		p = p[:remain]
	}
	return b.buf.Write(p)
}
