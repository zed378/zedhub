//go:build linux

package abuse

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// TestAB20_LiveWALSHM_ProtectedWhileOpen checks that while the controller
// SQLite database is open in WAL mode with both committed and uncommitted
// writes, the -wal and -shm sidecar files exist and have owner-only 0600 mode
// bits (no group or other rights). When run as root, it also verifies that an
// unprivileged user (UID 65534) cannot open the database directory or any of
// the live DB, -wal, or -shm files.
//
// Catches: WAL mode not active, missing sidecars during active writes, or
// sidecars with wider rights than the database (AB-20, AB-22).
func TestAB20_LiveWALSHM_ProtectedWhileOpen(t *testing.T) {
	if dbPath := os.Getenv("ZEDHUB_AB20_LIVE_WAL_CHILD_DB"); dbPath != "" {
		if os.Geteuid() != 65534 {
			t.Fatal("child did not drop privileges to UID 65534")
		}
		dir := filepath.Dir(dbPath)
		if _, err := os.ReadDir(dir); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("unprivileged ReadDir(%s) err = %v, want ErrPermission", dir, err)
		}
		for _, p := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
			if _, err := os.Stat(p); err != nil && !errors.Is(err, os.ErrPermission) {
				t.Fatalf("unexpected stat err for %s: %v", p, err)
			}
			f, err := os.Open(p) // #nosec G304 -- test checks OS denial on live DB sidecars.
			if err == nil {
				_ = f.Close()
				t.Fatalf("unprivileged Open(%s) succeeded", p)
			}
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("unprivileged Open(%s) err = %v, want ErrPermission", p, err)
			}
		}
		return
	}

	root, err := os.MkdirTemp("", "zedhub-ab20-live-wal-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("Chmod parent: %v", err)
	}

	dbDir := filepath.Join(root, "db")
	if err := os.Mkdir(dbDir, 0o700); err != nil {
		t.Fatalf("Mkdir dbDir: %v", err)
	}
	dbPath := filepath.Join(dbDir, "controller.db")

	// The controller creates the file with 0600. With an open umask the sidecar
	// files must still take the rights of the database.
	f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- isolated temp path.
	if err != nil {
		t.Fatalf("create db file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close created db file: %v", err)
	}
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)

	ctx := context.Background()
	s, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Committed write creates active WAL state.
	netID := newID(t)
	nowUnix := newTestFakeClock().Now().Unix()
	if _, err := s.CreateNetwork(ctx, store.CreateNetworkParams{
		NetworkID:        netID,
		Name:             "ab20-live-wal",
		IPv4Prefix:       "100.64.210.0/24",
		IPv6ULAPrefix:    "fd12:3456:0210::/48",
		RequireApproval:  false,
		NodeKeyLifetimeS: 3600,
		NowUnix:          nowUnix,
		Audit:            auditFor(store.AuditActionNetworkCreate, "network", &netID, nowUnix),
	}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}

	// Uncommitted write keeps an active write transaction open while checking.
	rawDB, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = rawDB.Close() }()
	tx, err := rawDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE networks SET name = 'ab20-uncommitted' WHERE network_id = ?`, netID[:])
	if err != nil {
		t.Fatalf("uncommitted UPDATE: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("uncommitted UPDATE changed %d rows (%v), want 1", n, err)
	}

	// Check mode bits without requiring root.
	dirInfo, err := os.Stat(dbDir)
	if err != nil {
		t.Fatalf("stat dbDir: %v", err)
	}
	if dirInfo.Mode().Perm()&0o077 != 0 || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dbDir mode = %#o, want 0700", dirInfo.Mode().Perm())
	}
	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if dbInfo.Mode().Perm() != 0o600 {
		t.Fatalf("db mode = %#o, want 0600", dbInfo.Mode().Perm())
	}
	for _, p := range []string{dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("live sidecar %s missing while WAL DB is open: %v", filepath.Base(p), err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("live sidecar %s is not a regular file", filepath.Base(p))
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 || perm != dbInfo.Mode().Perm() {
			t.Fatalf("live sidecar %s mode = %#o, want %#o (no group/other rights)", filepath.Base(p), perm, dbInfo.Mode().Perm())
		}
	}
	walInfo, err := os.Stat(dbPath + "-wal")
	if err != nil {
		t.Fatalf("stat live WAL file: %v", err)
	}
	if walInfo.Size() == 0 {
		t.Fatal("expected non-empty live WAL file")
	}

	if os.Geteuid() != 0 {
		t.Skip("mode bits verified without root; launching UID 65534 child to test distinct-user denial requires root")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	runner, err := os.ReadFile(self)
	if err != nil {
		t.Fatalf("ReadFile executable: %v", err)
	}
	childPath := filepath.Join(root, "ab20-live-wal-runner")
	if err := os.WriteFile(childPath, runner, 0o755); err != nil {
		t.Fatalf("WriteFile child runner: %v", err)
	}
	cmd := exec.Command(childPath, "-test.run=^TestAB20_LiveWALSHM_ProtectedWhileOpen$", "-test.timeout=30s")
	cmd.Env = []string{"ZEDHUB_AB20_LIVE_WAL_CHILD_DB=" + dbPath}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged live WAL/SHM child failed: %v\n%s", err, string(out))
	}
}
