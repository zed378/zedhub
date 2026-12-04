//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFileStoreRecoveryAndMissingRecord(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, rec := fixture(t)
	expected := ExpectedBinding{NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey, NodePublicKey: rec.NodePublicKey, ControllerOrigin: rec.ControllerOrigin}
	if _, exists, err := s.Load(expected, false); err != nil || exists {
		t.Fatalf("first load: %v", err)
	}
	if err := s.Save(rec); err != nil {
		t.Fatal(err)
	}
	s, err = OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, exists, err := s.Load(expected, true)
	if err != nil || !exists || got.RevisionFloor != 9 || !got.Pending {
		t.Fatalf("pending floor lost on restart: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, installStateFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(expected, true); !errors.Is(err, ErrMissingStateRecord) {
		t.Fatalf("missing state reset floor: %v", err)
	}
}

func TestFileStoreRejectsRevisionFloorRollback(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	store, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, high := fixture(t)
	if err := store.Save(high); err != nil {
		t.Fatal(err)
	}

	store, err = OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	low := high
	low.RevisionFloor--
	low.Pending = false
	low.PendingCandidate = CandidateMeta{}
	low.HasCommitted = false
	low.CommittedInstall = CandidateMeta{}
	if err := store.Save(low); err == nil {
		t.Fatal("lower revision floor replaced authenticated state")
	}

	store, err = OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	expected := ExpectedBinding{NetworkID: high.NetworkID, RecipientNodeID: high.RecipientNodeID, MachinePublicKey: high.MachinePublicKey, NodePublicKey: high.NodePublicKey, ControllerOrigin: high.ControllerOrigin}
	got, exists, err := store.Load(expected, true)
	if err != nil || !exists || got.RevisionFloor != high.RevisionFloor {
		t.Fatalf("rollback changed persisted floor: exists=%v record=%v err=%v", exists, got, err)
	}
}

func TestFileStoreRejectsKeyReplacementAndSymlinks(t *testing.T) {
	for _, mode := range []string{"missing", "wrong-mode", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			s, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			_, rec := fixture(t)
			if err := s.Save(rec); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, hmacKeyFile)
			if mode == "wrong-mode" {
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if mode == "symlink" {
					if err := os.Symlink("install.state", path); err != nil {
						t.Fatal(err)
					}
				}
			}
			s, err = OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.Load(ExpectedBinding{}, true); !errors.Is(err, ErrKeyCorruptOrMissing) {
				t.Fatalf("invalid key accepted: %v", err)
			}
		})
	}
}
