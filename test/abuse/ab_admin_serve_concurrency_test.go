package abuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/admin"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// TestAB01_AdminDuringServeWrites exercises the direct-DB CLI while the daemon
// retains its WAL pool and reserves durable epochs (ADR-070, ADR-114).
func TestAB01_AdminDuringServeWrites(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	dbPath := filepath.Join(t.TempDir(), "controller.db")
	daemon, err := sqlite.Open(ctx, sqlite.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemon.Close() }()
	start := make(chan struct{})
	results := make(chan error, 5)
	writerCtx, stopWriter := context.WithCancel(ctx)
	defer stopWriter()
	writerDone := make(chan struct{})
	var workers sync.WaitGroup
	go func() {
		defer close(writerDone)
		<-start
		for writerCtx.Err() == nil {
			if _, err := daemon.NextHistoryEpoch(writerCtx); err != nil {
				// A cancellation during the transaction may surface as a storage error.
				if errors.Is(err, context.Canceled) || writerCtx.Err() != nil {
					return
				}
				results <- fmt.Errorf("serve epoch: %w", err)
				return
			}
		}
	}()
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			for range 40 {
				var out, diagnostic bytes.Buffer
				code := admin.RunWithOptions(ctx, []string{"admin", "network", "list", "--db", dbPath}, &out, &diagnostic, "test", adminTestOpts(0))
				if code != admin.ExitOK {
					results <- fmt.Errorf("initialized admin exit=%d stderr=%q", code, diagnostic.String())
					return
				}
			}
		}()
	}
	close(start)
	workers.Wait()
	stopWriter()
	<-writerDone
	close(results)
	for err := range results {
		t.Error(err)
	}
}

// TestAB01_AdminRefusesUninitializedDuringServeWrites prevents a concurrency
// repair from bypassing the ADR-080 no-migration boundary for admin commands.
func TestAB01_AdminRefusesUninitializedDuringServeWrites(t *testing.T) {
	for _, emptyFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("empty_file=%t", emptyFile), func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "controller.db")
			if emptyFile {
				if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var out, diagnostic bytes.Buffer
			code := admin.RunWithOptions(t.Context(), []string{"admin", "network", "list", "--db", dbPath}, &out, &diagnostic, "test", adminTestOpts(0))
			if code != admin.ExitSchema || out.Len() != 0 {
				t.Fatalf("uninitialized admin exit=%d stdout=%q stderr=%q", code, out.String(), diagnostic.String())
			}
			if _, err := sqlite.OpenExisting(t.Context(), sqlite.Config{Path: dbPath}); !errors.Is(err, store.ErrSchemaUninitialized) {
				t.Fatalf("admin initialized database: %v", err)
			}
		})
	}
}
