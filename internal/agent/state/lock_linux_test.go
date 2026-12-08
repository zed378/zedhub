//go:build linux

package state

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// ADR-141/AB-05: another open file description may hold the directory lock,
// but every mutation/load path must fail closed rather than wait forever.
func TestFileStoreHeldLockRound53(t *testing.T) {
	for _, name := range []string{"load", "save", "initialize", "invalidate"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "state")
			s, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, rec := fixture(t)
			binding := ExpectedBinding{NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey, NodePublicKey: rec.NodePublicKey, ControllerOrigin: rec.ControllerOrigin}
			f, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			started := time.Now()
			go func() {
				switch name {
				case "load":
					_, _, err := s.Load(binding, false)
					done <- err
				case "save":
					done <- s.Save(rec)
				case "initialize":
					done <- s.Initialize(binding, false)
				case "invalidate":
					done <- s.Invalidate()
				}
			}()
			select {
			case err := <-done:
				if err == nil || err.Error() != "state storage: lock failed" {
					t.Errorf("held lock result: %v", err)
				}
				if time.Since(started) < 5*time.Second {
					t.Error("lock failed before the ADR-141 retry budget")
				}
			case <-time.After(7 * time.Second):
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				<-done
				t.Fatal("state lock exceeded the ADR-141 deadline")
			}
			if _, err := os.Stat(filepath.Join(dir, hmacKeyFile)); !os.IsNotExist(err) {
				t.Errorf("lock refusal created key: %v", err)
			}
		})
	}
}
