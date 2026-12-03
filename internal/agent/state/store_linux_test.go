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
