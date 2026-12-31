//go:build linux

package hostdns

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultResolvConfPath = "/etc/resolv.conf"
	defaultResolvedResolv = "/run/systemd/resolve/resolv.conf"
	defaultResolvectlPath = "/usr/bin/resolvectl"
	defaultSelfNetFile    = "/proc/self/net/dev"
	defaultPID1NetFile    = "/proc/1/net/dev"
	defaultPID1Root       = "/proc/1/root"
	defaultBootIDPath     = "/proc/sys/kernel/random/boot_id"

	stateFileName     = "dns-backup.state"
	maxCmdOutputBytes = 4096
	cmdTimeout        = 5 * time.Second
	maxBootIDBytes    = 128
)

var (
	errInvalidConfig = errors.New("host dns configuration invalid")
	errResolvedCmd   = errors.New("host dns resolved command failed")
	errRestoreFailed = errors.New("host dns restore failed")
	errReadFailed    = errors.New("host dns read failed")
	errWriteFailed   = errors.New("host dns write failed")
)

var allowedResolvedTargets = []string{
	"/run/systemd/resolve/stub-resolv.conf",
	"/run/systemd/resolve/resolv.conf",
	"/usr/lib/systemd/resolv.conf",
}

type runnerFunc func(ctx context.Context, bin string, args []string) error

type fsOps struct {
	createTemp func(dirFD int, name string, perm uint32) (int, error)
	writeFile  func(f *os.File, p []byte) (int, error)
	syncFile   func(f *os.File) error
	closeFile  func(f *os.File) error
	renameAt   func(dirFD int, from, to string) error
	syncDir    func(dirFD int) error
}

func defaultFSOps() fsOps {
	return fsOps{
		createTemp: func(dirFD int, name string, perm uint32) (int, error) {
			return unix.Openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		},
		writeFile: (*os.File).Write,
		syncFile:  (*os.File).Sync,
		closeFile: (*os.File).Close,
		renameAt: func(dirFD int, from, to string) error {
			return unix.Renameat(dirFD, from, dirFD, to)
		},
		syncDir: unix.Fsync,
	}
}

// Manager integrates the agent's local DNS listener with Linux host DNS.
type Manager struct {
	mu   sync.Mutex
	opts Options

	resolvConfPath  string
	resolvedResolv  string
	resolvectlPath  string
	resolvedTargets []string
	selfNetFile     string
	pid1NetFile     string
	pid1Root        string
	bootIDPath      string
	ownerUID        uint32
	readlink        func(string) (string, error)
	runCmd          runnerFunc
	stateOps        fsOps
	etcOps          fsOps
	ifaceExists     func(string) bool

	active   bool
	method   Mode
	cfg      Config
	previous []netip.AddrPort
}

// New constructs a Linux host DNS manager without touching the host.
func New(opts Options) *Manager {
	if opts.Mode == "" {
		opts.Mode = ModeAuto
	}
	return &Manager{
		opts:            opts,
		resolvConfPath:  defaultResolvConfPath,
		resolvedResolv:  defaultResolvedResolv,
		resolvectlPath:  defaultResolvectlPath,
		resolvedTargets: slices.Clone(allowedResolvedTargets),
		selfNetFile:     defaultSelfNetFile,
		pid1NetFile:     defaultPID1NetFile,
		pid1Root:        defaultPID1Root,
		bootIDPath:      defaultBootIDPath,
		ownerUID:        0,
		readlink:        os.Readlink,
		runCmd:          defaultRunCmd,
		stateOps:        defaultFSOps(),
		etcOps:          defaultFSOps(),
		ifaceExists:     defaultIfaceExists,
	}
}

// Apply installs or updates host DNS integration idempotently.
func (m *Manager) Apply(ctx context.Context, cfg Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.opts.Mode == ModeNone {
		return ErrUnavailable
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if m.opts.StateDir == "" || !filepath.IsAbs(m.opts.StateDir) {
		return ErrUnavailable
	}

	normalized := Config{
		Interface: cfg.Interface,
		Listen:    netip.AddrPortFrom(cfg.Listen.Addr().Unmap(), cfg.Listen.Port()),
		Domains:   normalizeDomains(cfg.Domains),
	}

	switch m.opts.Mode {
	case ModeAuto:
		if m.isResolvedSymlink() && m.verifyResolvectl() == nil && m.checkResolvedAllowed() == nil {
			return m.applyResolvedLocked(ctx, normalized)
		}
		return m.applyFileLocked(normalized)
	case ModeResolved:
		if !m.isResolvedSymlink() || m.verifyResolvectl() != nil || m.checkResolvedAllowed() != nil {
			return ErrUnavailable
		}
		return m.applyResolvedLocked(ctx, normalized)
	case ModeFile:
		return m.applyFileLocked(normalized)
	default:
		return ErrUnavailable
	}
}

// Restore undoes active or crash-leftover host DNS changes idempotently.
func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.opts.StateDir == "" || !filepath.IsAbs(m.opts.StateDir) {
		if !m.active {
			return nil
		}
		return errBackupState
	}

	stateDirFD, exists, err := m.openStateDir(false)
	if err != nil {
		return err
	}
	if !exists {
		m.clearActive()
		return nil
	}
	defer func() { _ = unix.Close(stateDirFD) }()

	raw, found, err := m.readProtectedFileAt(stateDirFD, stateFileName, maxStateBytes, 0o600, true)
	if err != nil {
		return errBackupState
	}
	if !found {
		m.clearActive()
		return nil
	}
	rec, err := decodeState(raw)
	if err != nil {
		return errBackupState
	}

	switch rec.method {
	case ModeResolved:
		if err := m.checkResolvedAllowed(); err != nil {
			return err
		}
		return m.restoreResolvedLocked(ctx, stateDirFD, rec)
	case ModeFile:
		if err := m.checkFileAllowed(); err != nil {
			return err
		}
		return m.restoreFileLocked(stateDirFD, rec)
	default:
		return errBackupState
	}
}

// Previous returns a copy of the host's previous resolvers (at most 8, port 53),
// excluding the agent's own listen address.
func (m *Manager) Previous() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.previous) == 0 {
		return nil
	}
	return slices.Clone(m.previous)
}

// Upstreams returns the resolvers of the host itself, also before Apply. It
// changes nothing.
func (m *Manager) Upstreams() []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	path := m.resolvConfPath
	if m.isResolvedSymlink() {
		path = m.resolvedResolv
	}
	data, err := readRegularBounded(path, maxOriginalBytes, false, 0)
	if err != nil || hasManagedMarker(data) {
		return slices.Clone(m.previous)
	}
	return parsePreviousResolvers(data, m.cfg.Listen)
}

// Refresh re-reads the host's previous resolvers after a network change. It
// returns ErrModified if another program replaced the managed resolv.conf.
func (m *Manager) Refresh() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	useResolved := m.method == ModeResolved || (m.method == "" && m.isResolvedSymlink())
	if useResolved {
		data, err := readRegularBounded(m.resolvedResolv, maxOriginalBytes, false, 0)
		if err != nil {
			return errReadFailed
		}
		m.previous = parsePreviousResolvers(data, m.cfg.Listen)
		return nil
	}

	data, err := readRegularBounded(m.resolvConfPath, maxOriginalBytes, false, 0)
	if err != nil {
		return errReadFailed
	}
	// If our managed file is still in place, DHCP has not replaced it yet.
	if m.active && m.method == ModeFile && hasManagedMarker(data) {
		return nil
	}
	m.previous = parsePreviousResolvers(data, m.cfg.Listen)
	if m.active && m.method == ModeFile {
		return ErrModified
	}
	return nil
}

func (m *Manager) clearActive() {
	m.active = false
	m.method = ""
	m.cfg = Config{}
}

// inHostNetwork compares the network namespace with that of process 1. The
// inode of /proc/<pid>/net/dev belongs to the namespace. Unlike /proc/1/ns/net
// it can be read without CAP_SYS_PTRACE, which the service unit does not give.
func (m *Manager) inHostNetwork() (bool, error) {
	var self, first unix.Stat_t
	if unix.Stat(m.selfNetFile, &self) != nil || unix.Stat(m.pid1NetFile, &first) != nil {
		return false, ErrUnavailable
	}
	return self.Dev == first.Dev && self.Ino == first.Ino, nil
}

// checkResolvedAllowed protects links of the host: resolvectl would turn the
// interface name into a number of another network namespace (ADR-209).
func (m *Manager) checkResolvedAllowed() error {
	if same, err := m.inHostNetwork(); err != nil || !same {
		return ErrUnavailable
	}
	return nil
}

// checkFileAllowed refuses the resolv.conf of the host while the agent runs in
// another network namespace. "ip netns exec" gives a new mount namespace that
// still shows the file of the host, so only the file itself can tell (ADR-209).
func (m *Manager) checkFileAllowed() error {
	same, err := m.inHostNetwork()
	if err != nil {
		return ErrUnavailable
	}
	if same {
		return nil
	}
	var own, host unix.Stat_t
	if unix.Stat(m.resolvConfPath, &own) != nil {
		return ErrUnavailable
	}
	if err := unix.Stat(filepath.Join(m.pid1Root, m.resolvConfPath), &host); err != nil && !errors.Is(err, unix.ENOENT) {
		return ErrUnavailable
	}
	if own.Dev == host.Dev && own.Ino == host.Ino {
		return ErrUnavailable
	}
	return nil
}

func (m *Manager) isResolvedSymlink() bool {
	path := m.resolvConfPath
	for range 4 {
		target, err := m.readlink(path)
		if err != nil {
			return false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		target = filepath.Clean(target)
		if slices.Contains(m.resolvedTargets, target) {
			return true
		}
		path = target
	}
	return false
}

func (m *Manager) verifyResolvectl() error {
	fd, err := unix.Open(m.resolvectlPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return ErrUnavailable
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != m.ownerUID || st.Mode&0o022 != 0 || st.Mode&0o111 == 0 {
		return ErrUnavailable
	}
	return nil
}

func (m *Manager) applyResolvedLocked(ctx context.Context, cfg Config) error {
	if m.active && m.method == ModeResolved &&
		m.cfg.Interface == cfg.Interface &&
		m.cfg.Listen == cfg.Listen {
		if slices.Equal(m.cfg.Domains, cfg.Domains) {
			return nil
		}
		// Only domains changed: update routing-only domains in place.
		if err := m.runCmd(ctx, m.resolvectlPath, resolvedDomainArgs(cfg.Interface, cfg.Domains)); err != nil {
			if m.revertAfterFailure(ctx, cfg.Interface) {
				if stateDirFD, exists, sErr := m.openStateDir(false); sErr == nil && exists {
					_ = unix.Unlinkat(stateDirFD, stateFileName, 0)
					_ = m.stateOps.syncDir(stateDirFD)
					_ = unix.Close(stateDirFD)
				}
			}
			return errResolvedCmd
		}
		m.cfg.Domains = slices.Clone(cfg.Domains)
		m.readResolvedPreviousLocked(cfg.Listen)
		return nil
	}

	if m.active && m.method == ModeFile {
		return ErrUnavailable
	}
	if m.active && m.method == ModeResolved && m.cfg.Interface != cfg.Interface {
		revertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmdTimeout)
		err := m.runCmd(revertCtx, m.resolvectlPath, []string{"revert", m.cfg.Interface})
		cancel()
		if err != nil {
			return errResolvedCmd
		}
		m.clearActive()
	}

	bootID, err := readBootID(m.bootIDPath)
	if err != nil {
		return ErrUnavailable
	}
	stateData, err := encodeResolvedState(cfg.Interface, bootID)
	if err != nil {
		return err
	}
	stateDirFD, _, err := m.openStateDir(true)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = unix.Close(stateDirFD) }()

	if err := writeAtomicAt(stateDirFD, stateFileName, stateData, 0o600, m.ownerUID, 0, 0, false, m.stateOps); err != nil {
		return errWriteFailed
	}

	steps := [][]string{
		{"dns", cfg.Interface, dnsAddrArg(cfg.Listen)},
		resolvedDomainArgs(cfg.Interface, cfg.Domains),
		{"default-route", cfg.Interface, "false"},
	}
	for _, argv := range steps {
		if err := m.runCmd(ctx, m.resolvectlPath, argv); err != nil {
			if m.revertAfterFailure(ctx, cfg.Interface) {
				_ = unix.Unlinkat(stateDirFD, stateFileName, 0)
				_ = m.stateOps.syncDir(stateDirFD)
			}
			return errResolvedCmd
		}
	}

	m.active = true
	m.method = ModeResolved
	m.cfg = Config{
		Interface: cfg.Interface,
		Listen:    cfg.Listen,
		Domains:   slices.Clone(cfg.Domains),
	}
	m.readResolvedPreviousLocked(cfg.Listen)
	return nil
}

func (m *Manager) revertAfterFailure(ctx context.Context, ifname string) bool {
	revertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmdTimeout)
	defer cancel()
	err := m.runCmd(revertCtx, m.resolvectlPath, []string{"revert", ifname})
	m.clearActive()
	return err == nil
}

func (m *Manager) readResolvedPreviousLocked(own netip.AddrPort) {
	data, err := readRegularBounded(m.resolvedResolv, maxOriginalBytes, false, 0)
	if err != nil {
		m.previous = nil
		return
	}
	m.previous = parsePreviousResolvers(data, own)
}

func resolvedDomainArgs(ifname string, domains []string) []string {
	args := make([]string, 0, 2+len(domains))
	args = append(args, "domain", ifname)
	for _, d := range domains {
		args = append(args, "~"+d)
	}
	return args
}

func (m *Manager) restoreResolvedLocked(ctx context.Context, stateDirFD int, rec *stateRecord) error {
	if !m.active {
		if curBoot, err := readBootID(m.bootIDPath); err == nil && curBoot != rec.bootID {
			return m.removeStateFile(stateDirFD)
		}
		if !m.ifaceExists(rec.ifname) {
			return m.removeStateFile(stateDirFD)
		}
	}
	if err := m.verifyResolvectl(); err != nil {
		return ErrUnavailable
	}
	revertCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	if err := m.runCmd(revertCtx, m.resolvectlPath, []string{"revert", rec.ifname}); err != nil {
		return errResolvedCmd
	}
	return m.removeStateFile(stateDirFD)
}

func (m *Manager) applyFileLocked(cfg Config) error {
	if cfg.Listen.Port() != 53 {
		return ErrUnavailable
	}
	if m.active && m.method == ModeFile &&
		m.cfg.Interface == cfg.Interface &&
		m.cfg.Listen == cfg.Listen {
		m.cfg.Domains = slices.Clone(cfg.Domains)
		return nil
	}
	if m.active {
		return ErrUnavailable
	}
	if err := m.checkFileAllowed(); err != nil {
		return err
	}

	etcDir, baseName := filepath.Split(filepath.Clean(m.resolvConfPath))
	if etcDir == "" || baseName == "" || baseName == "." || baseName == ".." {
		return ErrUnavailable
	}
	etcDirFD, err := openDirNoFollow(etcDir, false, 0, 0, false)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = unix.Close(etcDirFD) }()

	origBytes, origStat, err := m.readOwnedRegularAt(etcDirFD, baseName, maxOriginalBytes)
	if err != nil {
		return ErrUnavailable
	}
	prev := parsePreviousResolvers(origBytes, cfg.Listen)
	if len(prev) == 0 {
		return ErrUnavailable
	}

	bootID, err := readBootID(m.bootIDPath)
	if err != nil {
		return ErrUnavailable
	}
	installedBytes := renderResolvConf(origBytes, cfg.Listen.Addr())
	origSHA := sha256Hex(origBytes)
	instSHA := sha256Hex(installedBytes)

	// Stage the new resolv.conf first so a read-only /etc fails before any
	// state file is created.
	tempName, fd, err := createTempAt(etcDirFD, ".zedhub-resolv-", 0o644, m.etcOps)
	if err != nil {
		return ErrUnavailable
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(etcDirFD, tempName, 0)
		}
	}()
	if err := writeSyncCloseTemp(fd, installedBytes, 0o644, m.ownerUID, 0, false, m.etcOps); err != nil {
		return ErrUnavailable
	}

	stateData, err := encodeFileState(stateRecord{
		version:         stateVersion,
		method:          ModeFile,
		ifname:          cfg.Interface,
		listen:          cfg.Listen.String(),
		bootID:          bootID,
		originalMode:    origStat.Mode & 0o7777,
		originalUID:     origStat.Uid,
		originalGID:     origStat.Gid,
		originalSHA256:  origSHA,
		installedSHA256: instSHA,
		originalContent: origBytes,
	})
	if err != nil {
		return err
	}
	stateDirFD, _, err := m.openStateDir(true)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = unix.Close(stateDirFD) }()

	// Persist backup state durably BEFORE renaming the new resolv.conf.
	if err := writeAtomicAt(stateDirFD, stateFileName, stateData, 0o600, m.ownerUID, 0, 0, false, m.stateOps); err != nil {
		return errWriteFailed
	}

	if err := m.etcOps.renameAt(etcDirFD, tempName, baseName); err != nil {
		// A bind-mounted resolv.conf, as in containers, cannot be replaced.
		_ = m.removeStateFile(stateDirFD)
		return ErrUnavailable
	}
	removeTemp = false
	if err := m.etcOps.syncDir(etcDirFD); err != nil {
		return errWriteFailed
	}

	m.active = true
	m.method = ModeFile
	m.cfg = Config{
		Interface: cfg.Interface,
		Listen:    cfg.Listen,
		Domains:   slices.Clone(cfg.Domains),
	}
	m.previous = prev
	return nil
}

func (m *Manager) restoreFileLocked(stateDirFD int, rec *stateRecord) error {
	etcDir, baseName := filepath.Split(filepath.Clean(m.resolvConfPath))
	if etcDir == "" || baseName == "" || baseName == "." || baseName == ".." {
		return errRestoreFailed
	}
	etcDirFD, err := openDirNoFollow(etcDir, false, 0, 0, false)
	if err != nil {
		return errRestoreFailed
	}
	defer func() { _ = unix.Close(etcDirFD) }()

	curBytes, exists, modified, err := readCurrentForRestoreAt(etcDirFD, baseName, maxOriginalBytes)
	if err != nil {
		return errRestoreFailed
	}
	if !exists || modified {
		if err := m.removeStateFile(stateDirFD); err != nil {
			return err
		}
		return ErrModified
	}

	curSHA := sha256Hex(curBytes)
	if equalHash(curSHA, rec.installedSHA256) {
		if err := writeAtomicAt(
			etcDirFD,
			baseName,
			rec.originalContent,
			rec.originalMode,
			rec.originalUID,
			rec.originalGID,
			rec.originalUID,
			true,
			m.etcOps,
		); err != nil {
			if errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				return ErrUnavailable
			}
			return errRestoreFailed
		}
		restored, _, _, rErr := readCurrentForRestoreAt(etcDirFD, baseName, maxOriginalBytes)
		if rErr != nil || !equalHash(sha256Hex(restored), rec.originalSHA256) {
			return errRestoreFailed
		}
		return m.removeStateFile(stateDirFD)
	}
	if equalHash(curSHA, rec.originalSHA256) {
		return m.removeStateFile(stateDirFD)
	}

	if err := m.removeStateFile(stateDirFD); err != nil {
		return err
	}
	return ErrModified
}

func (m *Manager) removeStateFile(stateDirFD int) error {
	if err := unix.Unlinkat(stateDirFD, stateFileName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return errRestoreFailed
	}
	if err := m.stateOps.syncDir(stateDirFD); err != nil {
		return errRestoreFailed
	}
	m.clearActive()
	return nil
}

func (m *Manager) openStateDir(create bool) (int, bool, error) {
	fd, err := openDirNoFollow(m.opts.StateDir, create, 0o700, m.ownerUID, true)
	if errors.Is(err, unix.ENOENT) && !create {
		return -1, false, nil
	}
	if err != nil {
		return -1, false, ErrUnavailable
	}
	return fd, true, nil
}

func openDirNoFollow(path string, createLast bool, createMode, ownerUID uint32, checkOwnerMode bool) (int, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return -1, errInvalidConfig
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, part := range parts {
		if part == "" {
			continue
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(openErr, unix.ENOENT) && i == len(parts)-1 && createLast {
			if mkErr := unix.Mkdirat(fd, part, createMode); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, mkErr
			}
			next, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, openErr
		}
		_ = unix.Close(fd)
		fd = next
	}
	if checkOwnerMode {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			_ = unix.Close(fd)
			return -1, errBackupState
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o7777 != 0o700 || st.Uid != ownerUID {
			_ = unix.Close(fd)
			return -1, errBackupState
		}
	}
	return fd, nil
}

func (m *Manager) readProtectedFileAt(dirFD int, name string, maxBytes int, reqMode uint32, singleLink bool) ([]byte, bool, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, errReadFailed
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, true, errReadFailed
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != m.ownerUID || st.Mode&0o7777 != reqMode {
		return nil, true, errReadFailed
	}
	if singleLink && st.Nlink != 1 {
		return nil, true, errReadFailed
	}
	if st.Size <= 0 || st.Size > int64(maxBytes) {
		return nil, true, errReadFailed
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != st.Size {
		return nil, true, errReadFailed
	}
	return data, true, nil
}

func (m *Manager) readOwnedRegularAt(dirFD int, name string, maxBytes int) ([]byte, unix.Stat_t, error) {
	var zero unix.Stat_t
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, zero, errReadFailed
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, zero, errReadFailed
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != m.ownerUID {
		return nil, zero, errReadFailed
	}
	if st.Size < 0 || st.Size > int64(maxBytes) {
		return nil, zero, errReadFailed
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != st.Size {
		return nil, zero, errReadFailed
	}
	return data, st, nil
}

func readCurrentForRestoreAt(dirFD int, name string, maxBytes int) ([]byte, bool, bool, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, false, false, nil
	}
	if errors.Is(err, unix.ELOOP) {
		return nil, true, true, nil
	}
	if err != nil {
		return nil, true, false, errReadFailed
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return nil, true, false, errReadFailed
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 0 || st.Size > int64(maxBytes) {
		return nil, true, true, nil
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != st.Size {
		return nil, true, false, errReadFailed
	}
	return data, true, false, nil
}

func readRegularBounded(path string, maxBytes int, checkOwner bool, ownerUID uint32) ([]byte, error) {
	dir, base := filepath.Split(filepath.Clean(path))
	if dir == "" || base == "" || base == "." || base == ".." {
		return nil, errReadFailed
	}
	dirFD, err := openDirNoFollow(dir, false, 0, 0, false)
	if err != nil {
		return nil, errReadFailed
	}
	defer func() { _ = unix.Close(dirFD) }()
	fd, err := unix.Openat(dirFD, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errReadFailed
	}
	file := os.NewFile(uintptr(fd), "")
	defer func() { _ = file.Close() }()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errReadFailed
	}
	if checkOwner && st.Uid != ownerUID {
		return nil, errReadFailed
	}
	if st.Size < 0 || st.Size > int64(maxBytes) {
		return nil, errReadFailed
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != st.Size {
		return nil, errReadFailed
	}
	return data, nil
}

func readBootID(path string) (string, error) {
	// procfs virtual files report size 0 on fstat, so read with LimitReader only.
	f, err := os.Open(path) // #nosec G304 -- fixed /proc/sys/kernel/random/boot_id in production.
	if err != nil {
		return "", errReadFailed
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBootIDBytes))
	if err != nil {
		return "", errReadFailed
	}
	id := strings.TrimSpace(string(raw))
	if !isCanonicalUUID(id) {
		return "", errReadFailed
	}
	return id, nil
}

func createTempAt(dirFD int, prefix string, perm uint32, ops fsOps) (string, int, error) {
	for range 5 {
		var suffix [16]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return "", -1, errWriteFailed
		}
		name := prefix + hex.EncodeToString(suffix[:]) + ".tmp"
		fd, err := ops.createTemp(dirFD, name, perm)
		if err == nil {
			return name, fd, nil
		}
		if !errors.Is(err, unix.EEXIST) {
			return "", -1, err
		}
	}
	return "", -1, errWriteFailed
}

func writeSyncCloseTemp(fd int, data []byte, perm, ownerUID, ownerGID uint32, chown bool, ops fsOps) error {
	// Chown before chmod so exact permission bits (including special bits) are preserved.
	if chown {
		if ownerUID > math.MaxInt32 || ownerGID > math.MaxInt32 {
			_ = unix.Close(fd)
			return errWriteFailed
		}
		if err := unix.Fchown(fd, int(ownerUID), int(ownerGID)); err != nil {
			_ = unix.Close(fd)
			return errWriteFailed
		}
	}
	if err := unix.Fchmod(fd, perm); err != nil {
		_ = unix.Close(fd)
		return errWriteFailed
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o7777 != perm || st.Nlink != 1 || st.Size != 0 {
		_ = unix.Close(fd)
		return errWriteFailed
	}
	if st.Uid != ownerUID || (chown && st.Gid != ownerGID) {
		_ = unix.Close(fd)
		return errWriteFailed
	}
	file := os.NewFile(uintptr(fd), "")
	if n, err := ops.writeFile(file, data); err != nil || n != len(data) {
		_ = file.Close()
		return errWriteFailed
	}
	if err := ops.syncFile(file); err != nil {
		_ = file.Close()
		return errWriteFailed
	}
	if err := ops.closeFile(file); err != nil {
		return errWriteFailed
	}
	return nil
}

func writeAtomicAt(dirFD int, target string, data []byte, perm, expectedUID, chownGID, chownUID uint32, chown bool, ops fsOps) error {
	tempName, fd, err := createTempAt(dirFD, ".zedhub-dns-", perm, ops)
	if err != nil {
		return err
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tempName, 0)
		}
	}()
	uid := expectedUID
	if chown {
		uid = chownUID
	}
	if err := writeSyncCloseTemp(fd, data, perm, uid, chownGID, chown, ops); err != nil {
		return err
	}
	if err := ops.renameAt(dirFD, tempName, target); err != nil {
		return errWriteFailed
	}
	removeTemp = false
	if err := ops.syncDir(dirFD); err != nil {
		return errWriteFailed
	}
	return nil
}

func defaultRunCmd(ctx context.Context, bin string, args []string) error {
	runCtx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	// #nosec G204 -- bin is verified /usr/bin/resolvectl and args are fixed flags plus validated identifiers.
	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Env = []string{}
	cmd.WaitDelay = cmdTimeout
	stdout := &limitedBuffer{limit: maxCmdOutputBytes}
	stderr := &limitedBuffer{limit: maxCmdOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return errResolvedCmd
	}
	return nil
}

func defaultIfaceExists(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, iface := range ifaces {
		if iface.Name == name {
			return true
		}
	}
	return false
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func dnsAddrArg(ap netip.AddrPort) string {
	if ap.Port() == 53 {
		return ap.Addr().Unmap().String()
	}
	return ap.String()
}
