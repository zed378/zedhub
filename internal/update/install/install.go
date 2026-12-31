// Package install applies verified Zedhub agent updates atomically on Linux
// tar-installed hosts (ADR-234, ADR-133, P5-08).
package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zed378/zedhub/internal/update"
)

const (
	// DefaultHealthTimeout bounds the socket version check after restart (ADR-234, initial value).
	DefaultHealthTimeout = 60 * time.Second
	// DefaultFetchTimeout bounds reading manifest, bundle, and release files (initial value).
	DefaultFetchTimeout = 5 * time.Minute

	manifestFileName = "manifest.json"
	bundleFileName   = "manifest.json.sigstore.json"
	journalFileName  = ".zedhub-update.state"
	previousSuffix   = ".previous"
	newSuffix        = ".new"
	tempSuffix       = ".tmp"
	fileMode         = os.FileMode(0o755)
	journalMode      = os.FileMode(0o600)
	lockFileName     = ".zedhub-update.lock"
	// rollbackTimeout bounds the return to the previous version (initial value).
	rollbackTimeout = time.Minute
	maxJournalBytes = 16 << 10
	pollInterval    = 200 * time.Millisecond
)

var (
	// ErrUnsupported indicates the updater is not available on this OS (ADR-133, ADR-234).
	ErrUnsupported = errors.New("update install: unsupported operating system (Linux tarball only)")
	// ErrNotRoot indicates the command was not started as root (ADR-234).
	ErrNotRoot = errors.New("update install: root privileges are required")
	// ErrBusy indicates another update already holds the lock file.
	ErrBusy = errors.New("update install: another update is already running")
	// ErrPackageManaged indicates the running binary belongs to a deb or rpm package (ADR-133, ADR-234).
	ErrPackageManaged = errors.New("update install: managed by system package manager")
	// ErrInvalidSource indicates SOURCE is empty or malformed.
	ErrInvalidSource = errors.New("update install: invalid update source")
	// ErrInsecureSource indicates a plain http:// source was refused (ADR-234).
	ErrInsecureSource = errors.New("update install: https source required")
	// ErrRedirectRefused indicates an https redirect changed scheme or host.
	ErrRedirectRefused = errors.New("update install: redirect to different scheme or host refused")
	// ErrSymlink indicates a symbolic link was found in the target directory.
	ErrSymlink = errors.New("update install: symbolic link refused in target directory")
	// ErrFetch indicates reading the manifest, bundle, or binary from SOURCE failed.
	ErrFetch = errors.New("update install: failed to read release source")
	// ErrRestartFailed indicates restarting the agent service failed.
	ErrRestartFailed = errors.New("update install: service restart failed")
	// ErrHealthCheck indicates the local socket did not report the new version in time.
	ErrHealthCheck = errors.New("update install: service did not report new version after restart")
	// ErrInterrupted indicates that an earlier update stopped halfway. Its files
	// are gone and the previous version runs again, so the caller starts anew.
	ErrInterrupted = errors.New("update install: an interrupted update was undone")
	// ErrUnsafeTarget indicates that others than root can change the program folder.
	ErrUnsafeTarget = errors.New("update install: program folder is not protected")
	// ErrRollbackFailed indicates restoring the previous files or restarting after rollback failed.
	ErrRollbackFailed = errors.New("update install: rollback failed")
)

// Options configures a single manual update run. It intentionally omits any
// policy field so no flag, environment variable, or build tag can override
// the compiled-in update.DefaultPolicy() (ADR-234, SG-09).
type Options struct {
	Source         string
	TargetDir      string
	SocketPath     string
	LockPath       string
	CurrentVersion string
	Target         string
	HealthTimeout  time.Duration
	FetchTimeout   time.Duration
	Stdout         io.Writer
	Stderr         io.Writer
}

type lockHandle interface {
	Release() error
}

type packageManager interface {
	// Owner returns the package manager name (for example "deb" or "rpm") if
	// programPath belongs to a system package, or empty string if unmanaged.
	Owner(ctx context.Context, programPath string) (string, error)
}

type serviceManager interface {
	Restart(ctx context.Context) error
}

type versionProbe interface {
	Version(ctx context.Context, socketPath string) (string, error)
}

type fileSystem interface {
	Lstat(path string) (os.FileInfo, error)
	OpenRead(path string) (io.ReadCloser, error)
	CreateExclusive(path string, mode os.FileMode) (syncWriteCloser, error)
	ReadFileBounded(path string, limit int64) ([]byte, error)
	Rename(oldPath, newPath string) error
	Link(oldPath, newPath string) error
	Remove(path string) error
	SyncDir(dir string) error
}

type syncWriteCloser interface {
	io.WriteCloser
	Sync() error
}

type deps struct {
	isRoot        func() bool
	acquireLock   func(path string) (lockHandle, error)
	pkgMgr        packageManager
	service       serviceManager
	probe         versionProbe
	fs            fileSystem
	checkTarget   func(dir string) error
	openSource    func(ctx context.Context, source string) (releaseSource, error)
	executable    func() (string, error)
	now           func() time.Time
	sleep         func(ctx context.Context, d time.Duration) error
	healthTimeout time.Duration
	fetchTimeout  time.Duration
}

type journalState struct {
	Phase   string   `json:"phase"`
	Version string   `json:"version"`
	Files   []string `json:"files"`
}

const (
	phaseStaging   = "staging"
	phaseBackingUp = "backing_up"
	phaseSwapping  = "swapping"
	phaseRestart   = "restarting"
)

// Run executes a manual update using only the compiled-in update.DefaultPolicy().
// On non-Linux systems it returns ErrUnsupported without touching any files.
func Run(ctx context.Context, opts Options) error {
	return platformRun(ctx, opts)
}

// runWithDeps implements the full ADR-234 order with an explicit policy so
// tests can pass synthetic trust roots without exposing any production override.
func runWithDeps(ctx context.Context, opts Options, policy update.Policy, d deps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.isRoot == nil || !d.isRoot() {
		return ErrNotRoot
	}
	if strings.TrimSpace(opts.Source) == "" {
		return ErrInvalidSource
	}
	if opts.TargetDir == "" || opts.Target == "" {
		return ErrInvalidSource
	}
	if opts.HealthTimeout <= 0 {
		if d.healthTimeout > 0 {
			opts.HealthTimeout = d.healthTimeout
		} else {
			opts.HealthTimeout = DefaultHealthTimeout
		}
	}
	if opts.FetchTimeout <= 0 {
		if d.fetchTimeout > 0 {
			opts.FetchTimeout = d.fetchTimeout
		} else {
			opts.FetchTimeout = DefaultFetchTimeout
		}
	}
	if d.now == nil {
		d.now = time.Now
	}
	if d.sleep == nil {
		d.sleep = sleepWithContext
	}

	// Refuse if the compiled-in signer is empty before locking, fetching, or writing any file.
	if strings.TrimSpace(policy.Issuer) == "" || strings.TrimSpace(policy.Subject) == "" {
		return update.ErrNoReleaseIdentity
	}
	if len(policy.TrustedRootJSON) == 0 {
		return update.ErrInvalidPolicy
	}

	// One update at a time (lock file).
	if d.acquireLock == nil {
		return ErrBusy
	}
	lock, err := d.acquireLock(opts.LockPath)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	// Refuse deb or rpm owned binaries before reading or changing anything (ADR-133, ADR-234).
	programPath := filepath.Join(opts.TargetDir, "zedhubd")
	if d.executable != nil {
		if exe, exeErr := d.executable(); exeErr == nil && exe != "" {
			programPath = exe
		}
	}
	if d.pkgMgr != nil {
		owner, err := d.pkgMgr.Owner(ctx, programPath)
		if err != nil {
			return fmt.Errorf("%w: could not verify package ownership", ErrPackageManaged)
		}
		if owner != "" {
			return fmt.Errorf("%w: %s", ErrPackageManaged, packageManagerHint(owner))
		}
	}

	// Validate target directory itself is not a symlink and repair any interrupted prior run.
	if err := checkNotSymlinkDir(d.fs, opts.TargetDir); err != nil {
		return err
	}
	if d.checkTarget != nil {
		if err := d.checkTarget(opts.TargetDir); err != nil {
			return err
		}
	}
	if err := recoverIfNeeded(ctx, d, opts.TargetDir); err != nil {
		return err
	}

	// Read manifest and bundle with size limits and total deadline.
	fetchCtx, cancelFetch := context.WithTimeout(ctx, opts.FetchTimeout)
	defer cancelFetch()

	src, err := d.openSource(fetchCtx, opts.Source)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	manifestBytes, err := src.ReadFile(fetchCtx, manifestFileName, update.MaxManifestBytes)
	if err != nil {
		return wrapFetchError(err)
	}
	bundleBytes, err := src.ReadFile(fetchCtx, bundleFileName, maxBundleBytes)
	if err != nil {
		return wrapFetchError(err)
	}

	// Verify signature over exact manifest bytes before parsing (ADR-234, AB-23).
	manifest, err := update.VerifyRelease(fetchCtx, manifestBytes, bundleBytes, policy)
	if err != nil {
		return err
	}

	// Refuse lower, equal, or development versions (ADR-234).
	if err := update.CheckUpgrade(opts.CurrentVersion, manifest.Version); err != nil {
		return err
	}

	// Select files for this host target.
	entries, err := agentFiles(manifest, opts.Target)
	if err != nil {
		return err
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name)
	}

	// Refuse symlinks at any destination, backup, staging, or journal path before staging.
	if err := checkPathsSafe(d.fs, opts.TargetDir, names); err != nil {
		return err
	}

	// Crash point 1 (phase="staging"): writing .new files.
	// If we crash here, original binaries are untouched. The next run removes
	// any .new files and clears the journal.
	if err := writeJournal(d.fs, opts.TargetDir, journalState{
		Phase:   phaseStaging,
		Version: manifest.Version,
		Files:   names,
	}); err != nil {
		return err
	}

	if err := stageFiles(fetchCtx, d.fs, src, opts.TargetDir, entries); err != nil {
		_ = cleanupNewFiles(d.fs, opts.TargetDir, names)
		_ = removeJournal(d.fs, opts.TargetDir)
		return err
	}

	// Crash point 2 (phase="backing_up"): creating .previous hardlinks/copies.
	// If we crash here, original binaries are still intact at their names.
	// The next run removes .new/.tmp files and clears the journal.
	if err := writeJournal(d.fs, opts.TargetDir, journalState{
		Phase:   phaseBackingUp,
		Version: manifest.Version,
		Files:   names,
	}); err != nil {
		_ = cleanupNewFiles(d.fs, opts.TargetDir, names)
		_ = removeJournal(d.fs, opts.TargetDir)
		return err
	}

	if err := backupFiles(d.fs, opts.TargetDir, names); err != nil {
		_ = cleanupNewFiles(d.fs, opts.TargetDir, names)
		_ = cleanupTempFiles(d.fs, opts.TargetDir, names)
		_ = removeJournal(d.fs, opts.TargetDir)
		return err
	}

	// Crash point 3 (phase="swapping"): renaming .new over active names.
	// Every .previous holds the verified old file before the first rename.
	// If we crash mid-pair, the next run restores every existing .previous.
	if err := writeJournal(d.fs, opts.TargetDir, journalState{
		Phase:   phaseSwapping,
		Version: manifest.Version,
		Files:   names,
	}); err != nil {
		_ = cleanupNewFiles(d.fs, opts.TargetDir, names)
		_ = removeJournal(d.fs, opts.TargetDir)
		return err
	}

	if err := swapFiles(d.fs, opts.TargetDir, names); err != nil {
		rbErr := rollback(ctx, d, opts.TargetDir, names, false)
		return errors.Join(err, rbErr)
	}

	// Crash point 4 (phase="restarting"): new pair is in place, awaiting socket
	// confirmation of manifest.Version. If we crash before removing the journal,
	// the next run restores .previous so an unconfirmed update is rolled back.
	if err := writeJournal(d.fs, opts.TargetDir, journalState{
		Phase:   phaseRestart,
		Version: manifest.Version,
		Files:   names,
	}); err != nil {
		rbErr := rollback(ctx, d, opts.TargetDir, names, false)
		return errors.Join(err, rbErr)
	}

	if err := d.service.Restart(ctx); err != nil {
		rbErr := rollback(ctx, d, opts.TargetDir, names, true)
		return errors.Join(ErrRestartFailed, rbErr)
	}

	if err := waitForVersion(ctx, d, opts.SocketPath, manifest.Version, opts.HealthTimeout); err != nil {
		rbErr := rollback(ctx, d, opts.TargetDir, names, true)
		return errors.Join(ErrHealthCheck, rbErr)
	}

	// New version confirmed on the local socket. Clear the journal and keep
	// .previous backups per ADR-234.
	if err := removeJournal(d.fs, opts.TargetDir); err != nil {
		return err
	}
	return nil
}

// agentFiles returns the two programs of the agent. A release can also hold the
// controller and the relay for the same target; they do not belong on this host.
func agentFiles(manifest update.Manifest, target string) ([]update.ManifestFile, error) {
	all, err := manifest.Select(target)
	if err != nil {
		return nil, err
	}
	var out []update.ManifestFile
	for _, name := range []string{"zedhubd", "zedhub"} {
		i := slices.IndexFunc(all, func(f update.ManifestFile) bool { return f.Component == name && f.Name == name })
		if i < 0 {
			return nil, update.ErrTargetNotFound
		}
		out = append(out, all[i])
	}
	return out, nil
}

func packageManagerHint(owner string) string {
	switch strings.ToLower(strings.TrimSpace(owner)) {
	case "deb":
		return "deb (upgrade with apt)"
	case "rpm":
		return "rpm (upgrade with dnf or rpm)"
	default:
		return "system package manager"
	}
}

func stageFiles(ctx context.Context, fs fileSystem, src releaseSource, targetDir string, entries []update.ManifestFile) error {
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.Name != path.Base(entry.Name) || strings.ContainsAny(entry.Name, `/\`) {
			return update.ErrInvalidManifest
		}
		stagedPath := filepath.Join(targetDir, entry.Name+newSuffix)
		_ = removeIfRegular(fs, stagedPath)

		r, err := src.OpenFile(ctx, entry.Name, entry.Size)
		if err != nil {
			return wrapFetchError(err)
		}
		dst, err := fs.CreateExclusive(stagedPath, fileMode)
		if err != nil {
			_ = r.Close()
			return fmt.Errorf("stage file: %w", err)
		}
		verifyErr := update.VerifyFile(entry, r, dst)
		closeRErr := r.Close()
		var syncErr error
		if verifyErr == nil && closeRErr == nil {
			syncErr = dst.Sync()
		}
		closeDstErr := dst.Close()
		if verifyErr != nil || closeRErr != nil || syncErr != nil || closeDstErr != nil {
			_ = fs.Remove(stagedPath)
			if verifyErr != nil {
				return verifyErr
			}
			return errors.Join(closeRErr, syncErr, closeDstErr)
		}
	}
	return fs.SyncDir(targetDir)
}

func backupFiles(fs fileSystem, targetDir string, names []string) error {
	for _, name := range names {
		activePath := filepath.Join(targetDir, name)
		prevPath := filepath.Join(targetDir, name+previousSuffix)
		tmpPath := filepath.Join(targetDir, name+previousSuffix+tempSuffix)

		_ = removeIfRegular(fs, tmpPath)
		if err := fs.Link(activePath, tmpPath); err != nil {
			// Fall back to a synced copy when hardlinks are unavailable.
			if copyErr := copyFileSynced(fs, activePath, tmpPath, fileMode); copyErr != nil {
				_ = fs.Remove(tmpPath)
				return fmt.Errorf("backup file: %w", copyErr)
			}
		}
		if err := fs.Rename(tmpPath, prevPath); err != nil {
			_ = fs.Remove(tmpPath)
			return fmt.Errorf("backup rename: %w", err)
		}
		// A rename between two links to the same file does nothing, so the
		// temporary name can still be there.
		if err := removeIfRegular(fs, tmpPath); err != nil {
			return fmt.Errorf("backup cleanup: %w", err)
		}
	}
	return fs.SyncDir(targetDir)
}

func swapFiles(fs fileSystem, targetDir string, names []string) error {
	for _, name := range names {
		newPath := filepath.Join(targetDir, name+newSuffix)
		activePath := filepath.Join(targetDir, name)
		if err := fs.Rename(newPath, activePath); err != nil {
			return fmt.Errorf("swap rename: %w", err)
		}
		if err := fs.SyncDir(targetDir); err != nil {
			return fmt.Errorf("swap sync: %w", err)
		}
	}
	return nil
}

func rollback(ctx context.Context, d deps, targetDir string, names []string, restart bool) error {
	// An operator who stops the command must not end up with half of the way back.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	var firstErr error
	for _, name := range names {
		prevPath := filepath.Join(targetDir, name+previousSuffix)
		activePath := filepath.Join(targetDir, name)
		info, err := d.fs.Lstat(prevPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			firstErr = errors.Join(firstErr, fmt.Errorf("%w: stat previous", ErrRollbackFailed))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			firstErr = errors.Join(firstErr, ErrSymlink)
			continue
		}
		// Copy/link through a temp file so .previous stays intact until rename succeeds.
		tmpPath := filepath.Join(targetDir, name+tempSuffix)
		_ = removeIfRegular(d.fs, tmpPath)
		if err := d.fs.Link(prevPath, tmpPath); err != nil {
			if copyErr := copyFileSynced(d.fs, prevPath, tmpPath, fileMode); copyErr != nil {
				_ = d.fs.Remove(tmpPath)
				firstErr = errors.Join(firstErr, fmt.Errorf("%w: restore copy", ErrRollbackFailed))
				continue
			}
		}
		if err := d.fs.Rename(tmpPath, activePath); err != nil {
			_ = d.fs.Remove(tmpPath)
			firstErr = errors.Join(firstErr, fmt.Errorf("%w: restore rename", ErrRollbackFailed))
			continue
		}
	}
	if err := d.fs.SyncDir(targetDir); err != nil {
		firstErr = errors.Join(firstErr, fmt.Errorf("%w: sync dir", ErrRollbackFailed))
	}
	_ = cleanupNewFiles(d.fs, targetDir, names)
	_ = cleanupTempFiles(d.fs, targetDir, names)
	if restart && d.service != nil {
		if err := d.service.Restart(ctx); err != nil {
			firstErr = errors.Join(firstErr, fmt.Errorf("%w: restart", ErrRollbackFailed))
		}
	}
	if firstErr == nil {
		if err := removeJournal(d.fs, targetDir); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	return firstErr
}

func recoverIfNeeded(ctx context.Context, d deps, targetDir string) error {
	fs := d.fs
	jPath := filepath.Join(targetDir, journalFileName)
	info, err := fs.Lstat(jPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	data, err := fs.ReadFileBounded(jPath, maxJournalBytes)
	if err != nil {
		return fmt.Errorf("read update journal: %w", err)
	}
	var st journalState
	if err := json.Unmarshal(data, &st); err != nil || !slices.Equal(st.Files, []string{"zedhubd", "zedhub"}) {
		return fmt.Errorf("invalid update journal")
	}
	if err := checkPathsSafe(fs, targetDir, st.Files); err != nil {
		return err
	}
	switch st.Phase {
	case phaseStaging, phaseBackingUp:
		_ = cleanupNewFiles(fs, targetDir, st.Files)
		_ = cleanupTempFiles(fs, targetDir, st.Files)
		if err := fs.SyncDir(targetDir); err != nil {
			return err
		}
		return removeJournal(fs, targetDir)
	case phaseSwapping, phaseRestart:
		// The service may run the new version already, so it restarts too. This
		// program can be the new version as well, so the caller has to start anew.
		if err := rollback(ctx, d, targetDir, st.Files, true); err != nil {
			return err
		}
		return ErrInterrupted
	default:
		return fmt.Errorf("unknown update journal phase")
	}
}

func waitForVersion(ctx context.Context, d deps, socketPath, wantVersion string, timeout time.Duration) error {
	if d.probe == nil {
		return ErrHealthCheck
	}
	deadline := d.now().Add(timeout)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		got, err := d.probe.Version(ctx, socketPath)
		if err == nil && got == wantVersion {
			return nil
		}
		remaining := deadline.Sub(d.now())
		if remaining <= 0 {
			return ErrHealthCheck
		}
		wait := pollInterval
		if remaining < wait {
			wait = remaining
		}
		if err := d.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func writeJournal(fs fileSystem, targetDir string, st journalState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	jPath := filepath.Join(targetDir, journalFileName)
	tmpPath := filepath.Join(targetDir, journalFileName+tempSuffix)
	_ = removeIfRegular(fs, tmpPath)
	f, err := fs.CreateExclusive(tmpPath, journalMode)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = fs.Remove(tmpPath)
		return errors.Join(writeErr, syncErr, closeErr)
	}
	if err := fs.Rename(tmpPath, jPath); err != nil {
		_ = fs.Remove(tmpPath)
		return err
	}
	return fs.SyncDir(targetDir)
}

func removeJournal(fs fileSystem, targetDir string) error {
	jPath := filepath.Join(targetDir, journalFileName)
	if err := removeIfRegular(fs, jPath); err != nil {
		return err
	}
	return fs.SyncDir(targetDir)
}

func checkNotSymlinkDir(fs fileSystem, dir string) error {
	info, err := fs.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.IsDir() {
		return ErrInvalidSource
	}
	return nil
}

func checkPathsSafe(fs fileSystem, targetDir string, names []string) error {
	checkOne := func(p string) error {
		info, err := fs.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrSymlink
		}
		return nil
	}
	if err := checkOne(filepath.Join(targetDir, journalFileName)); err != nil {
		return err
	}
	if err := checkOne(filepath.Join(targetDir, journalFileName+tempSuffix)); err != nil {
		return err
	}
	for _, name := range names {
		for _, suffix := range []string{"", previousSuffix, previousSuffix + tempSuffix, newSuffix, tempSuffix} {
			if err := checkOne(filepath.Join(targetDir, name+suffix)); err != nil {
				return err
			}
		}
	}
	return nil
}

func cleanupNewFiles(fs fileSystem, targetDir string, names []string) error {
	var firstErr error
	for _, name := range names {
		if err := removeIfRegular(fs, filepath.Join(targetDir, name+newSuffix)); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	return firstErr
}

func cleanupTempFiles(fs fileSystem, targetDir string, names []string) error {
	var firstErr error
	for _, name := range names {
		for _, suffix := range []string{tempSuffix, previousSuffix + tempSuffix} {
			if err := removeIfRegular(fs, filepath.Join(targetDir, name+suffix)); err != nil {
				firstErr = errors.Join(firstErr, err)
			}
		}
	}
	return firstErr
}

func removeIfRegular(fs fileSystem, p string) error {
	info, err := fs.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	return fs.Remove(p)
}

func copyFileSynced(fs fileSystem, srcPath, dstPath string, mode os.FileMode) error {
	r, err := fs.OpenRead(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	w, err := fs.CreateExclusive(dstPath, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(w, io.LimitReader(r, update.MaxFileBytes+1))
	var syncErr error
	if copyErr == nil {
		syncErr = w.Sync()
	}
	closeErr := w.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = fs.Remove(dstPath)
		return errors.Join(copyErr, syncErr, closeErr)
	}
	return nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func wrapFetchError(err error) error {
	if errors.Is(err, ErrInsecureSource) || errors.Is(err, ErrRedirectRefused) || errors.Is(err, ErrInvalidSource) || errors.Is(err, ErrSymlink) {
		return err
	}
	return ErrFetch
}

// sanitizeURLForError removes userinfo, query strings, and fragments so errors
// never expose tokens or proxy credentials (AB-21).
func sanitizeURLForError(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
