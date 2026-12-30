//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ADR-089: a failed replacement may expose the old or new complete record,
// but never a mixture, and never a floor below the last durable save.
func TestAB10_AB11_StatePersistenceFaults(t *testing.T) {
	for _, transition := range []string{"bootstrap-load", "bootstrap-save", "pending", "committed"} {
		for _, operation := range []string{"write", "file-sync", "close", "rename", "directory-sync"} {
			for _, after := range []bool{false, true} {
				name := transition + "/" + operation + "/before"
				if after {
					name = transition + "/" + operation + "/after"
				}
				t.Run(name, func(t *testing.T) {
					dir := filepath.Join(t.TempDir(), "state")
					store, err := OpenFileStore(dir)
					if err != nil {
						t.Fatal(err)
					}
					_, old := fixture(t)
					next := old
					next.RevisionFloor++
					next.PendingCandidate.PolicyRevision = next.RevisionFloor
					next.PendingCandidate.Seq++
					next.PendingCandidate.EnvelopeDigest[0] = 71
					bootstrap := strings.HasPrefix(transition, "bootstrap")
					if !bootstrap {
						if err := store.Save(old); err != nil {
							t.Fatal(err)
						}
					}
					if transition == "committed" {
						next.HasCommitted = true
						next.CommittedInstall = next.PendingCandidate
						next.Pending = false
						next.PendingCandidate = CandidateMeta{}
					}
					injected := errors.New("synthetic-secret-must-not-escape")
					ops := defaultFileOperations()
					fired := false
					fail := func(real func() error) error {
						fired = true
						if after {
							if err := real(); err != nil {
								t.Fatal(err)
							}
						}
						return injected
					}
					switch operation {
					case "write":
						real := ops.write
						ops.write = func(f *os.File, p []byte) (int, error) {
							return 0, fail(func() error { _, err := real(f, p); return err })
						}
					case "file-sync":
						real := ops.syncFile
						ops.syncFile = func(f *os.File) error { return fail(func() error { return real(f) }) }
					case "close":
						real := ops.closeFile
						ops.closeFile = func(f *os.File) error {
							// Close even on the before fault to avoid leaking the test descriptor.
							if !after {
								defer func() { _ = f.Close() }()
							}
							return fail(func() error { return real(f) })
						}
					case "rename":
						real := ops.rename
						ops.rename = func(fd int, from, to string, noReplace bool) error {
							return fail(func() error { return real(fd, from, to, noReplace) })
						}
					case "directory-sync":
						real := ops.syncDir
						ops.syncDir = func(fd int) error { return fail(func() error { return real(fd) }) }
					}
					store.ops = &ops
					expected := ExpectedBinding{NetworkID: old.NetworkID, RecipientNodeID: old.RecipientNodeID, MachinePublicKey: old.MachinePublicKey, NodePublicKey: old.NodePublicKey, ControllerOrigin: old.ControllerOrigin}
					if transition == "bootstrap-load" {
						_, _, err = store.Load(expected, false)
					} else {
						err = store.Save(next)
					}
					if !fired || err == nil {
						t.Fatalf("fault not propagated: fired=%v err=%v", fired, err)
					}
					if strings.Contains(err.Error(), injected.Error()) {
						t.Fatal("AB-21: injected diagnostic leaked")
					}
					reloaded, err := OpenFileStore(dir)
					if err != nil {
						t.Fatal(err)
					}
					got, exists, err := reloaded.Load(expected, true)
					if bootstrap {
						if exists || got != nil || !errors.Is(err, ErrMissingStateRecord) {
							t.Fatalf("bootstrap failure silently enrolled: exists=%v err=%v", exists, err)
						}
						return
					}
					if err != nil || !exists || got == nil {
						t.Fatalf("reload: exists=%v err=%v", exists, err)
					}
					want := old
					if operation == "directory-sync" || (operation == "rename" && after) {
						want = next
					}
					if *got != want {
						t.Fatal("reload did not return the complete expected record")
					}
					low := old
					low.RevisionFloor = got.RevisionFloor - 1
					low.Pending, low.HasCommitted = false, false
					low.PendingCandidate, low.CommittedInstall = CandidateMeta{}, CandidateMeta{}
					if err := reloaded.Save(low); !errors.Is(err, ErrRevisionRollback) {
						t.Fatalf("floor decreased after fault: %v", err)
					}
				})
			}
		}
	}
}

func TestAB04_StatePartialWriteAndOrphan(t *testing.T) {
	for _, writeError := range []bool{false, true} {
		t.Run(map[bool]string{false: "short-write", true: "partial-error"}[writeError], func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			store, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, old := fixture(t)
			if err := store.Save(old); err != nil {
				t.Fatal(err)
			}
			ops := defaultFileOperations()
			ops.write = func(f *os.File, p []byte) (int, error) {
				n, err := f.Write(p[:len(p)/2])
				if writeError && err == nil {
					err = errors.New("partial write")
				}
				return n, err
			}
			store.ops = &ops
			next := old
			next.RevisionFloor++
			if err := store.Save(next); err == nil {
				t.Fatal("partial write accepted")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				t.Fatal("temporary file not cleaned up")
			}
			// ADR-089: a crash may leave an incomplete temporary file; it is never a record.
			if err := os.WriteFile(filepath.Join(dir, ".install-state-00000000000000000000000000000000.tmp"), []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
			reloaded, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			expected := ExpectedBinding{NetworkID: old.NetworkID, RecipientNodeID: old.RecipientNodeID, MachinePublicKey: old.MachinePublicKey, NodePublicKey: old.NodePublicKey, ControllerOrigin: old.ControllerOrigin}
			got, exists, err := reloaded.Load(expected, true)
			if err != nil || !exists || got == nil || *got != old {
				t.Fatalf("partial/orphan changed record: %v", err)
			}
		})
	}
}

// ADR-058: failure during invalidation never resurrects the removed record;
// rotation must begin only after the removal's directory sync succeeds.
func TestAB10_StateInvalidationFaults(t *testing.T) {
	for _, boundary := range []string{"removal-sync", "write", "file-sync", "rename", "rotation-sync"} {
		for _, after := range []bool{false, true} {
			name := boundary + "/before"
			if after {
				name = boundary + "/after"
			}
			t.Run(name, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				store, err := OpenFileStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				_, rec := fixture(t)
				if err := store.Save(rec); err != nil {
					t.Fatal(err)
				}
				ops := defaultFileOperations()
				fired := false
				fail := func(real func() error) error {
					fired = true
					if after {
						if err := real(); err != nil {
							t.Fatal(err)
						}
					}
					return errors.New("injected invalidation fault")
				}
				realWrite := ops.write
				writeCalled := false
				ops.write = func(f *os.File, p []byte) (int, error) {
					writeCalled = true
					if boundary == "write" {
						return 0, fail(func() error { _, err := realWrite(f, p); return err })
					}
					return realWrite(f, p)
				}
				if boundary == "file-sync" {
					real := ops.syncFile
					ops.syncFile = func(f *os.File) error { return fail(func() error { return real(f) }) }
				}
				if boundary == "rename" {
					real := ops.rename
					ops.rename = func(fd int, from, to string, noReplace bool) error {
						return fail(func() error { return real(fd, from, to, noReplace) })
					}
				}
				realSync := ops.syncDir
				syncCount := 0
				ops.syncDir = func(fd int) error {
					syncCount++
					if (boundary == "removal-sync" && syncCount == 1) || (boundary == "rotation-sync" && syncCount == 2) {
						return fail(func() error { return realSync(fd) })
					}
					return realSync(fd)
				}
				store.ops = &ops
				if err := store.Invalidate(); err == nil || !fired {
					t.Fatalf("invalidation fault not propagated: %v", err)
				}
				if boundary == "removal-sync" && writeCalled {
					t.Fatal("key rotated before durable state removal")
				}
				reloaded, err := OpenFileStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				got, exists, err := reloaded.Load(ExpectedBinding{}, true)
				if got != nil || exists || !errors.Is(err, ErrMissingStateRecord) {
					t.Fatalf("invalidation resurrected record: %v", err)
				}
			})
		}
	}
}
