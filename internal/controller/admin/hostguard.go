// Package admin implements controller-host bootstrap administration, network
// lifecycle CLI commands, OS privilege/filesystem isolation, and daemon startup
// verification (P1-03, P1-04, ADR-035, ADR-070, ADR-075, ADR-076, ADR-080).
package admin

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zed378/zedhub/internal/controller/pepper"
	"github.com/zed378/zedhub/internal/controller/store"
)

var (
	// ErrUnsupportedPlatform indicates controller host administration/daemon is invoked on non-Linux.
	ErrUnsupportedPlatform = errors.New("zedhub-controller host operations are supported only on Linux")
	// ErrPermissionDenied indicates the caller does not hold effective UID 0 (ADR-075).
	ErrPermissionDenied = errors.New("permission denied: zedhub-controller admin requires root (effective UID 0)")
	// ErrUnsafeDBStorage indicates unsafe directory or file ownership/permissions/type for the controller DB (ADR-070).
	ErrUnsafeDBStorage = errors.New("controller database directory or file permissions are unsafe")
)

// HostGuard enforces OS privilege, root-only database storage, and pepper custody rules.
type HostGuard interface {
	CheckAdminPrivilege() error
	VerifyExistingDB(dbPath string) error
	PrepareDaemonDB(dbPath string) error
	// EnsureDaemonSidecars checks the files SQLite created, without opening them.
	EnsureDaemonSidecars(dbPath string) error
	LoadPepper(pepperPath, dbDir string) (pepper.Secret, error)
	// PrepareBackupDir creates or checks the root-only directory of the backups.
	PrepareBackupDir(dir string) error
	// PrepareRestoreTarget checks the database directory and files; the database may be missing.
	PrepareRestoreTarget(dbPath string) error
	// OpenKeyFile opens an age key file. A secret one must be readable by root only.
	OpenKeyFile(path string, secret bool) (io.ReadCloser, error)
}

// NewHostGuardForTesting creates a HostGuard with an injectable effective-UID check
// for cross-platform unit and abuse tests. Production entrypoints always use the
// platform-native root-only HostGuard.
func NewHostGuardForTesting(euidFunc func() int) HostGuard {
	return &testingHostGuard{euidFunc: euidFunc}
}

type testingHostGuard struct {
	euidFunc func() int
}

func (g *testingHostGuard) CheckAdminPrivilege() error {
	if g.euidFunc == nil || g.euidFunc() != 0 {
		return ErrPermissionDenied
	}
	return nil
}

func (g *testingHostGuard) VerifyExistingDB(dbPath string) error {
	if strings.TrimSpace(dbPath) == "" {
		return store.ErrInvalidInput
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store.ErrSchemaUninitialized
		}
		return store.ErrStorage
	}
	if info.IsDir() {
		return store.ErrInvalidInput
	}
	return nil
}

func (g *testingHostGuard) PrepareDaemonDB(dbPath string) error {
	if strings.TrimSpace(dbPath) == "" {
		return store.ErrInvalidInput
	}
	return os.MkdirAll(filepath.Dir(dbPath), 0o700)
}

func (g *testingHostGuard) PrepareBackupDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errBackupDir
	}
	return os.MkdirAll(dir, 0o700)
}

func (g *testingHostGuard) PrepareRestoreTarget(dbPath string) error {
	return g.PrepareDaemonDB(dbPath)
}

func (g *testingHostGuard) OpenKeyFile(path string, _ bool) (io.ReadCloser, error) {
	// #nosec G304 -- test-only helper reading a test fixture.
	f, err := os.Open(path)
	if err != nil {
		return nil, errBackupKeyFile
	}
	return f, nil
}

func (g *testingHostGuard) EnsureDaemonSidecars(_ string) error {
	return nil
}

func (g *testingHostGuard) LoadPepper(pepperPath, dbDir string) (pepper.Secret, error) {
	if strings.TrimSpace(pepperPath) == "" {
		return pepper.Secret{}, pepper.ErrInvalidConfig
	}
	absP, err := filepath.Abs(pepperPath)
	if err != nil {
		return pepper.Secret{}, pepper.ErrInvalidConfig
	}
	if strings.TrimSpace(dbDir) != "" {
		absD, err := filepath.Abs(dbDir)
		if err != nil {
			return pepper.Secret{}, pepper.ErrInvalidConfig
		}
		rel, relErr := filepath.Rel(absD, absP)
		if relErr != nil || rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return pepper.Secret{}, pepper.ErrInvalidConfig
		}
	}
	// #nosec G304 -- test-only helper reading test-configured pepper fixture.
	f, err := os.Open(absP)
	if err != nil {
		return pepper.Secret{}, pepper.ErrInvalidFile
	}
	defer func() { _ = f.Close() }()
	// AB-21: even the test guard must not allocate an unbounded secret file.
	data, err := io.ReadAll(io.LimitReader(f, pepper.Size+1))
	if err != nil || len(data) != pepper.Size {
		clear(data)
		return pepper.Secret{}, pepper.ErrInvalidFile
	}
	var out [pepper.Size]byte
	copy(out[:], data)
	clear(data)
	return pepper.FromBytes(out), nil
}
