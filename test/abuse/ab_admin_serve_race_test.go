package abuse

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// adminCommandHangLimit bounds each admin command instead of the whole run.
// The admin path may wait several times up to its 5 s limits (ADR-061, ADR-070),
// and an overloaded host stretches each wait, so a total limit measured the host.
const adminCommandHangLimit = 2 * time.Minute

// TestAB01_AdminDuringServeCheckpoints catches a false schema refusal while
// separate admin processes open a live WAL database (ADR-069, ADR-070, ADR-080).
func TestAB01_AdminDuringServeCheckpoints(t *testing.T) {
	ctx := t.Context()
	if dbPath := os.Getenv("ZEDHUB_U211_CHILD_DB"); dbPath != "" {
		for range 40 {
			for _, invocation := range []struct {
				args []string
				want int
			}{
				{[]string{"admin", "network", "list", "--db", dbPath}, admin.ExitOK},
				{[]string{"admin", "grant", "create", "--db", dbPath,
					"--network", "00000000-0000-4000-8000-000000000001",
					"--source", "00000000-0000-4000-8000-000000000002",
					"--dest", "00000000-0000-4000-8000-000000000003"}, admin.ExitNotFound},
			} {
				var out, diagnostic bytes.Buffer
				opts := adminTestOpts(0)
				if runtime.GOOS == "linux" && os.Geteuid() == 0 {
					// The root VM run must exercise production path custody checks,
					// not the testing guard that the earlier U197 test used.
					opts = admin.Options{}
				}
				cmdCtx, cancel := context.WithTimeout(ctx, adminCommandHangLimit)
				code := admin.RunWithOptions(cmdCtx, invocation.args, &out, &diagnostic, "test", opts)
				cancel()
				if code != invocation.want {
					t.Fatalf("admin %s: exit=%d want=%d stderr=%q", invocation.args[1], code, invocation.want, diagnostic.String())
				}
			}
		}
		return
	}

	dbDir := t.TempDir()
	// The production guard requires owner-only database custody (ADR-066).
	if err := os.Chmod(dbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dbDir, "controller.db")
	daemon, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Close() }()
	// A test-only connection drives the checkpoint operation performed by SQLite;
	// all application state writes still use the repository (ADR-036, ADR-069).
	checkpoint, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = checkpoint.Close() }()
	checkpoint.SetMaxOpenConns(1)
	if _, err := checkpoint.ExecContext(ctx, "PRAGMA busy_timeout=5000"); err != nil {
		t.Fatal(err)
	}
	// Match serve's sidecar custody before starting production-guard CLI children.
	for _, suffix := range []string{"", "-wal", "-shm", ".migrate.lock"} {
		if err := os.Chmod(dbPath+suffix, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	writerCtx, stopWriter := context.WithCancel(ctx)
	defer stopWriter()
	writerDone := make(chan error, 1)
	ready := make(chan struct{})
	var signalReady sync.Once
	go func() {
		var failure error
		defer func() { writerDone <- failure }()
		defer signalReady.Do(func() { close(ready) })
		for iteration := 0; writerCtx.Err() == nil; iteration++ {
			if _, err := daemon.NextHistoryEpoch(writerCtx); err != nil {
				if writerCtx.Err() == nil {
					failure = fmt.Errorf("epoch writer: %w", err)
				}
				if iteration == 0 {
					signalReady.Do(func() { close(ready) })
				}
				return
			}
			var busy, pages, done int
			if err := checkpoint.QueryRowContext(writerCtx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &pages, &done); err != nil {
				if writerCtx.Err() == nil {
					failure = fmt.Errorf("checkpoint: %w", err)
				}
			}
			if iteration == 0 {
				signalReady.Do(func() { close(ready) })
			}
			if failure != nil {
				return
			}
		}
	}()
	<-ready
	// The children inherit the time left to this test, less room to report,
	// so only a hung command (adminCommandHangLimit) or the outer
	// go test timeout ends a slow but progressing run.
	childTimeout := 30 * time.Minute
	if deadline, ok := t.Deadline(); ok {
		childTimeout = max(time.Until(deadline)-30*time.Second, time.Minute)
	}
	var children sync.WaitGroup
	for range 4 {
		children.Go(func() {
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestAB01_AdminDuringServeCheckpoints$", "-test.timeout="+childTimeout.String())
			cmd.Env = append(os.Environ(), "ZEDHUB_U211_CHILD_DB="+dbPath)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("admin child: %v\n%s", err, out)
			}
		})
	}
	children.Wait()
	stopWriter()
	if err := <-writerDone; err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
