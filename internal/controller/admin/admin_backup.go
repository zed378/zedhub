package admin

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/zed378/zedhub/internal/cli"
	"github.com/zed378/zedhub/internal/controller/backup"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

const (
	// DefaultBackupDir holds the encrypted backups (ADR-232).
	DefaultBackupDir = "/var/lib/zedhub/backups"
	// DefaultRecipientsFile lists the age recipients of every backup (ADR-232).
	DefaultRecipientsFile = "/etc/zedhub/backup-recipients.txt"

	backupTimeout  = 10 * time.Minute
	restoreTimeout = 30 * time.Minute

	// Both names have their own lock, so a leftover of a killed run can be removed
	// without touching the file of a running one.
	snapshotSuffix = ".backup"
	checkSuffix    = ".check"
)

var (
	errBackupKeyFile  = errors.New("backup key file is missing, not owned by root, or its permissions are unsafe")
	errBackupSource   = errors.New("backup file cannot be read or is not a regular file")
	errBackupDir      = errors.New("backup directory must be owned by root with mode 0700")
	errRestoreChoice  = errors.New("invalid flag: use exactly one of --check, --yes and --resume")
	errRestoreInput   = errors.New("invalid flag: --from and --identity-file are required")
	errRestoreResume  = errors.New("invalid flag: --resume does not accept --from or --identity-file")
	errRestoreStopped = errors.New("restore was interrupted: run zedhub-controller admin restore --resume")
)

func runAdminBackup(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin backup", flag.ContinueOnError)
	var dbPath, dir, recipientsPath string
	var keep int
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&dir, "backup-dir", DefaultBackupDir, "Directory for encrypted backups (root only, mode 0700)")
	fs.StringVar(&recipientsPath, "recipients-file", DefaultRecipientsFile, "File with 1 to 16 age X25519 recipients, one for each line")
	fs.IntVar(&keep, "keep", backup.DefaultKeep, "Number of backups to keep (1 to 365)")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	if keep < backup.MinKeep || keep > backup.MaxKeep {
		return backup.ErrInvalidKeep
	}

	ctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()
	defer setRestrictiveUmask()()

	recipients, err := loadRecipients(opts.HostGuard, recipientsPath)
	if err != nil {
		return err
	}
	if err := opts.HostGuard.PrepareBackupDir(dir); err != nil {
		return err
	}
	if err := opts.HostGuard.VerifyExistingDB(dbPath); err != nil {
		return err
	}

	snapshot := dbPath + snapshotSuffix
	lock, err := sqlite.AcquireRestoreLock(ctx, snapshot)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := removeDatabaseFiles(snapshot); err != nil {
		return err
	}
	if err := backup.CleanTemp(dir); err != nil {
		return err
	}
	// The snapshot is not encrypted, so it goes away on every path.
	defer func() { _ = removeDatabaseFiles(snapshot) }()

	if err := takeSnapshot(ctx, dbPath, snapshot); err != nil {
		return err
	}
	summary, err := sqlite.CheckCandidate(ctx, snapshot)
	if err != nil {
		return err
	}
	src, err := os.Open(snapshot) // #nosec G304 -- fixed name beside the configured database.
	if err != nil {
		return store.ErrStorage
	}
	path, err := backup.WriteBackup(ctx, dir, opts.Now().UTC(), recipients, src)
	_ = src.Close()
	if err != nil {
		return err
	}
	if err := removeDatabaseFiles(snapshot); err != nil {
		return err
	}
	if err := backup.Prune(dir, keep); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "backup=%s recipients=%d\n", filepath.Base(path), len(recipients))
	printCandidate(stdout, summary)
	return nil
}

func takeSnapshot(ctx context.Context, dbPath, snapshot string) error {
	s, err := sqlite.OpenExisting(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		return err
	}
	snapErr := s.SnapshotTo(ctx, snapshot)
	closeErr := s.Close()
	if snapErr != nil {
		return snapErr
	}
	return closeErr
}

func runAdminRestore(ctx context.Context, args []string, stdout io.Writer, opts Options) error {
	fs := flag.NewFlagSet("admin restore", flag.ContinueOnError)
	var dbPath, from, identityPath string
	var check, yes, resume bool
	fs.StringVar(&dbPath, "db", DefaultDBPath, "Controller SQLite database path")
	fs.StringVar(&from, "from", "", "Encrypted backup file")
	fs.StringVar(&identityPath, "identity-file", "", "File with the age identity (root only, mode 0600), or - for standard input")
	fs.BoolVar(&check, "check", false, "Decrypt and check the backup without changing the controller")
	fs.BoolVar(&yes, "yes", false, "Replace the controller database; the controller must be stopped")
	fs.BoolVar(&resume, "resume", false, "Finish a restore that was interrupted")
	if err := parseFlags(fs, args, stdout); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%w: unexpected arguments", cli.ErrInvalidFlag)
	}
	chosen := 0
	for _, set := range []bool{check, yes, resume} {
		if set {
			chosen++
		}
	}
	if chosen != 1 {
		return errRestoreChoice
	}
	if resume && (from != "" || identityPath != "") {
		return errRestoreResume
	}
	if !resume && (strings.TrimSpace(from) == "" || strings.TrimSpace(identityPath) == "") {
		return errRestoreInput
	}

	ctx, cancel := context.WithTimeout(ctx, restoreTimeout)
	defer cancel()
	defer setRestrictiveUmask()()

	if err := opts.HostGuard.PrepareRestoreTarget(dbPath); err != nil {
		return err
	}
	switch {
	case check:
		return checkBackup(ctx, dbPath, from, identityPath, stdout, opts)
	case resume:
		return resumeRestore(ctx, dbPath, stdout)
	default:
		return restoreBackup(ctx, dbPath, from, identityPath, stdout, opts)
	}
}

// checkBackup works beside a running controller: it never opens the live database.
func checkBackup(ctx context.Context, dbPath, from, identityPath string, stdout io.Writer, opts Options) error {
	candidate := dbPath + checkSuffix
	lock, err := sqlite.AcquireRestoreLock(ctx, candidate)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	defer func() { _ = removeDatabaseFiles(candidate) }()
	summary, err := decryptCandidate(ctx, candidate, from, identityPath, opts)
	if err != nil {
		return err
	}
	printCandidate(stdout, summary)
	_, _ = fmt.Fprintln(stdout, "The backup is complete and can be restored. Nothing was changed.")
	return nil
}

func resumeRestore(ctx context.Context, dbPath string, stdout io.Writer) error {
	lock, err := sqlite.AcquireRestoreLock(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := backup.Resume(ctx, dbPath); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, "The restore is complete.")
	printRestoreNextSteps(stdout)
	return nil
}

func restoreBackup(ctx context.Context, dbPath, from, identityPath string, stdout io.Writer, opts Options) error {
	lock, err := sqlite.AcquireRestoreLock(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if markerExists(dbPath) {
		return errRestoreStopped
	}

	candidate := backup.CandidatePath(dbPath)
	// After the marker the candidate is the only copy of the restored state.
	defer func() {
		if !markerExists(dbPath) {
			_ = removeCandidate(candidate)
		}
	}()
	if _, err := decryptCandidate(ctx, candidate, from, identityPath, opts); err != nil {
		return err
	}
	now := opts.Now().UTC()
	changes, err := sqlite.PrepareRestore(ctx, candidate, now.Unix())
	if err != nil {
		return err
	}
	summary, err := sqlite.CheckCandidate(ctx, candidate)
	if err != nil {
		return err
	}
	if err := removeCandidateLocks(candidate); err != nil {
		return err
	}
	stamp := now.Format(backup.StampLayout)
	if err := backup.Replace(ctx, dbPath, stamp); err != nil {
		if markerExists(dbPath) {
			return errRestoreStopped
		}
		return err
	}

	printCandidate(stdout, summary)
	_, _ = fmt.Fprintf(stdout, "disabled_nodes=%d revoked_preauth_keys=%d voided_join_requests=%d revoked_sessions=%d revoked_api_tokens=%d\n",
		changes.DisabledNodes, changes.RevokedPreAuthKeys, changes.VoidedJoinRequests, changes.RevokedSessions, changes.RevokedAPITokens)
	_, _ = fmt.Fprintf(stdout, "The restore is complete. An earlier database is kept as %s.\n", filepath.Base(backup.BeforeRestoreBase(dbPath, stamp)))
	printRestoreNextSteps(stdout)
	return nil
}

func printRestoreNextSteps(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Before you start the controller, look at the relay keys: admin relay-key status")
	_, _ = fmt.Fprintln(w, "Every node is disabled. Review each one, then enable it: admin node enable")
}

func printCandidate(w io.Writer, s *sqlite.CandidateSummary) {
	newest := "none"
	if s.NewestAuditAt != nil {
		newest = time.Unix(*s.NewestAuditAt, 0).UTC().Format(time.RFC3339)
	}
	_, _ = fmt.Fprintf(w, "installation_id=%s schema=%d networks=%d users=%d newest_audit=%s\n",
		s.InstallationID, s.SchemaVersion, s.Networks, s.Users, newest)
	_, _ = fmt.Fprintf(w, "nodes: active=%d disabled=%d expired=%d removed=%d\n",
		s.Nodes.Active, s.Nodes.Disabled, s.Nodes.Expired, s.Nodes.Removed)
}

// decryptCandidate writes the decrypted backup to candidate, which must stay protected.
func decryptCandidate(ctx context.Context, candidate, from, identityPath string, opts Options) (*sqlite.CandidateSummary, error) {
	identities, err := loadIdentities(opts, identityPath)
	if err != nil {
		return nil, err
	}
	src, err := openBackupFile(from)
	if err != nil {
		return nil, err
	}
	defer func() { _ = src.Close() }()
	if err := removeCandidate(candidate); err != nil {
		return nil, err
	}
	// #nosec G304 -- fixed name beside the configured database.
	dst, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, store.ErrStorage
	}
	err = backup.Decrypt(ctx, dst, src, identities, backup.DefaultMaxDatabaseBytes)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if err != nil {
		return nil, err
	}
	if syncErr != nil || closeErr != nil {
		return nil, store.ErrStorage
	}
	return sqlite.CheckCandidate(ctx, candidate)
}

func openBackupFile(path string) (*os.File, error) {
	// A FIFO would block the open, so the type is checked first and again after it.
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return nil, errBackupSource
	}
	f, err := os.Open(path) // #nosec G304 -- root names the backup file.
	if err != nil {
		return nil, errBackupSource
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errBackupSource
	}
	return f, nil
}

func loadRecipients(guard HostGuard, path string) ([]*age.X25519Recipient, error) {
	f, err := guard.OpenKeyFile(path, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return backup.ParseRecipients(f)
}

func loadIdentities(opts Options, path string) ([]*age.X25519Identity, error) {
	if path == "-" {
		return backup.ParseIdentities(opts.Stdin)
	}
	f, err := opts.HostGuard.OpenKeyFile(path, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return backup.ParseIdentities(f)
}

func markerExists(dbPath string) bool {
	_, err := os.Lstat(backup.MarkerPath(dbPath))
	// An unreadable marker counts as present: deleting the candidate would lose data.
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func removeCandidate(path string) error {
	if err := removeDatabaseFiles(path); err != nil {
		return err
	}
	return removeCandidateLocks(path)
}

// removeCandidateLocks removes what opening the candidate left behind. The caller
// holds the lock of the real database, so nobody else can use them.
func removeCandidateLocks(path string) error {
	if strings.HasSuffix(path, checkSuffix) {
		return nil
	}
	return removeFiles(path+sqlite.LifecycleLockSuffix, path+".migrate.lock")
}

func removeDatabaseFiles(path string) error {
	return removeFiles(path, path+"-wal", path+"-shm", path+"-journal")
}

func removeFiles(paths ...string) error {
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return store.ErrStorage
		}
	}
	return nil
}
