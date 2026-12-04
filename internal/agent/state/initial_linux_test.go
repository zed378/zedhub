//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func initialBinding(t *testing.T) ExpectedBinding {
	t.Helper()
	_, r := fixture(t)
	return ExpectedBinding{NetworkID: r.NetworkID, RecipientNodeID: r.RecipientNodeID, MachinePublicKey: r.MachinePublicKey, NodePublicKey: r.NodePublicKey, ControllerOrigin: r.ControllerOrigin}
}

// ADR-108: a pending enrollment can retry initial publication without replacing a floor.
func TestAB13_InitializePreservesProtectedRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := initialBinding(t)
	if err := s.Initialize(b, false); err != nil {
		t.Fatal(err)
	}
	r, exists, err := s.Load(b, true)
	if err != nil || !exists {
		t.Fatalf("load initial: exists=%v err=%v", exists, err)
	}
	if r.RevisionFloor != 0 || r.Pending || r.HasCommitted || r.BootID == ([16]byte{}) {
		t.Fatalf("initial record grants authority: %+v", r)
	}
	_, high := fixture(t)
	if err := s.Save(high); err != nil {
		t.Fatal(err)
	}
	s, err = OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(b, false); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Load(b, true)
	if err != nil || !reflect.DeepEqual(got, &high) {
		t.Fatalf("initialization replaced floor: %v", err)
	}
	b.NodePublicKey[0]++
	if err := s.Initialize(b, false); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("foreign binding: %v", err)
	}
}

func TestAB13_InitializeNeverRepairsEnrolledState(t *testing.T) {
	for _, mode := range []string{"enrolled", "identity-exists", "corrupt"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			s, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if mode != "enrolled" {
				name := "identity.json"
				if mode == "corrupt" {
					name = installStateFile
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte("invalid"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Initialize(initialBinding(t), mode == "enrolled"); err == nil {
				t.Fatal("missing/corrupt enrolled record repaired")
			}
			if mode != "corrupt" {
				if _, err := os.Stat(filepath.Join(dir, installStateFile)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("created enrolled state: %v", err)
				}
			}
		})
	}
}

// ADR-108/SG-16: both key publication and record publication must survive retry
// after each persistence boundary without treating failed publication as success.
func TestAB10_InitializePersistenceFailures(t *testing.T) {
	for _, target := range []string{"key", "record"} {
		for _, operation := range []string{"write", "file-sync", "close", "rename", "directory-sync"} {
			t.Run(target+"/"+operation, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				s, err := OpenFileStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				b := initialBinding(t)
				if target == "record" {
					if _, _, err := s.Load(b, false); err != nil {
						t.Fatal(err)
					}
				}
				ops := defaultFileOperations()
				injected := errors.New("injected persistence failure")
				switch operation {
				case "write":
					ops.write = func(*os.File, []byte) (int, error) { return 0, injected }
				case "file-sync":
					ops.syncFile = func(*os.File) error { return injected }
				case "close":
					ops.closeFile = func(f *os.File) error { _ = f.Close(); return injected }
				case "rename":
					ops.rename = func(int, string, string, uint) error { return injected }
				case "directory-sync":
					ops.syncDir = func(int) error { return injected }
				}
				s.ops = &ops
				if err := s.Initialize(b, false); err == nil {
					t.Fatal("publication failure acknowledged")
				}
				s, err = OpenFileStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.Initialize(b, false); err != nil {
					t.Fatalf("pending retry failed: %v", err)
				}
				r, exists, err := s.Load(b, true)
				if err != nil || !exists || r.RevisionFloor != 0 || r.Pending || r.HasCommitted {
					t.Fatalf("retry record: exists=%v err=%v", exists, err)
				}
			})
		}
	}
}
