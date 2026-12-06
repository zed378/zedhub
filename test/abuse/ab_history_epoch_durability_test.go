package abuse

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store/sqlite"
)

// ADR-114 / AB-10: a committed reservation must survive a hard process kill
// before any hub consumes it. Replacing this with an in-memory counter or
// committing after first use would reuse the abandoned reservation.
func TestAB10_HistoryEpochHardKillBeforeFirstUse(t *testing.T) {
	if os.Getenv("ZEDHUB_U208_CHILD") == "1" {
		s, err := sqlite.Open(t.Context(), sqlite.Config{Path: os.Getenv("ZEDHUB_U208_DB")})
		if err != nil {
			t.Fatal(err)
		}
		epoch, err := s.NextHistoryEpoch(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// Deliberately keep SQLite open and never construct a hub (ADR-114).
		fmt.Printf("reserved=%d\n", epoch)
		var input [1]byte
		_, _ = os.Stdin.Read(input[:])
		_ = s.Close()
		return
	}
	path := filepath.Join(t.TempDir(), "controller.db")
	for want := uint64(1); want <= 3; want++ {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAB10_HistoryEpochHardKillBeforeFirstUse$")
		cmd.Env = append(os.Environ(), "ZEDHUB_U208_CHILD=1", "ZEDHUB_U208_DB="+path)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		stdin, err := cmd.StdinPipe()
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			cancel()
			t.Fatal(err)
		}
		line, readErr := bufio.NewReaderSize(stdout, 128).ReadSlice('\n')
		// A live WAL proves this is not only graceful close/checkpoint coverage.
		info, walErr := os.Stat(path + "-wal")
		killErr := cmd.Process.Kill()
		waitErr := cmd.Wait()
		_ = stdin.Close()
		cancel()
		if readErr != nil || string(line) != fmt.Sprintf("reserved=%d\n", want) {
			t.Fatalf("child reservation %q: %v", line, readErr)
		}
		if walErr != nil || info.Size() == 0 {
			t.Fatalf("reservation has no live WAL: %v", walErr)
		}
		if killErr != nil || waitErr == nil {
			t.Fatalf("hard kill=%v, wait=%v", killErr, waitErr)
		}
	}
	s, err := sqlite.Open(t.Context(), sqlite.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if epoch, err := s.NextHistoryEpoch(t.Context()); err != nil || epoch != 4 {
		t.Fatalf("after third killed process: epoch=%d err=%v, want 4", epoch, err)
	}
}
