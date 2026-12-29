//go:build windows

package state

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func windowsState(t *testing.T) (string, *FileStore, ExpectedBinding, Record) {
	t.Helper()
	dir := winfile.UseForTest(t)
	_, rec := fixture(t)
	return dir, reopen(t, dir), ExpectedBinding{
		NetworkID: rec.NetworkID, RecipientNodeID: rec.RecipientNodeID, MachinePublicKey: rec.MachinePublicKey,
		NodePublicKey: rec.NodePublicKey, ControllerOrigin: rec.ControllerOrigin,
	}, rec
}

func reopen(t *testing.T, dir string) *FileStore {
	t.Helper()
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func stateIs(t *testing.T, step string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: %v, want %v", step, got, want)
	}
}

func TestAB13_WindowsStateKeepsTheFloor(t *testing.T) {
	dir, s, binding, rec := windowsState(t)
	_, _, err := s.Load(binding, true)
	stateIs(t, "enrolled without a record", err, ErrMissingStateRecord)
	if _, exists, err := s.Load(binding, false); err != nil || exists {
		t.Fatalf("fresh: %v, %v", exists, err)
	}
	stateIs(t, "initialize", s.Initialize(binding, false), nil)
	first, exists, err := s.Load(binding, true)
	if err != nil || !exists || first.RevisionFloor != 0 || first.BootID == [16]byte{} {
		t.Fatalf("initial record %+v, %v, %v", first, exists, err)
	}
	stateIs(t, "save", s.Save(rec), nil)
	stateIs(t, "initialize again", s.Initialize(binding, true), nil)
	s = reopen(t, dir)
	if got, _, err := s.Load(binding, true); err != nil || !reflect.DeepEqual(got, &rec) {
		t.Fatalf("restart: %+v, %v", got, err)
	}
	lower := rec
	lower.RevisionFloor--
	stateIs(t, "lower floor", reopen(t, dir).Save(lower), ErrRevisionRollback)

	next := binding
	next.NodePublicKey[0] ^= 0xff
	for range 2 {
		stateIs(t, "adopt", s.AdoptNodeKey(next), nil)
	}
	want := rec
	want.NodePublicKey = next.NodePublicKey
	if got, _, err := s.Load(next, true); err != nil || !reflect.DeepEqual(got, &want) {
		t.Fatalf("adoption changed more than the key: %+v, %v", got, err)
	}
	other := next
	other.MachinePublicKey[0] ^= 0xff
	other.NodePublicKey[1] ^= 0xff
	stateIs(t, "adopt for another machine", s.AdoptNodeKey(other), ErrIdentityMismatch)

	old, err := os.ReadFile(filepath.Join(dir, installStateFile))
	stateIs(t, "read", err, nil)
	stateIs(t, "invalidate", s.Invalidate(), nil)
	// The folder keeps its access list, so a planted file inherits it.
	stateIs(t, "plant", os.WriteFile(filepath.Join(dir, installStateFile), old, 0o600), nil)
	if _, _, err := reopen(t, dir).Load(next, true); err == nil {
		t.Fatal("a record from before the invalidation is still valid")
	}
}

func TestAB10_WindowsStateRefusesDamage(t *testing.T) {
	dir, s, binding, rec := windowsState(t)
	stateIs(t, "initialize", s.Initialize(binding, false), nil)
	stateIs(t, "save", s.Save(rec), nil)
	path, key := filepath.Join(dir, installStateFile), filepath.Join(dir, hmacKeyFile)
	good, err := os.ReadFile(path)
	stateIs(t, "read", err, nil)
	stateIs(t, "damage", os.WriteFile(path, append(bytes.Clone(good), 0), 0o600), nil)
	if _, _, err := reopen(t, dir).Load(binding, true); err == nil {
		t.Fatal("loaded a damaged record")
	}
	stateIs(t, "restore", os.WriteFile(path, good, 0o600), nil)
	stateIs(t, "remove the key", os.Remove(key), nil)
	_, _, err = reopen(t, dir).Load(binding, true)
	stateIs(t, "record without its key", err, ErrKeyCorruptOrMissing)
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("made a new key for an old record")
	}

	// An identity without a record is not a fresh installation (ADR-108).
	stateIs(t, "remove the record", os.Remove(path), nil)
	stateIs(t, "identity", os.WriteFile(filepath.Join(dir, identityFile), []byte("x"), 0o600), nil)
	stateIs(t, "initialize", reopen(t, dir).Initialize(binding, false), ErrMissingStateRecord)
}

func TestAB20_WindowsExitChoice(t *testing.T) {
	dir, s, _, _ := windowsState(t)
	if c, err := s.LoadExit(); c != nil || err != nil {
		t.Fatalf("empty: %v, %v", c, err)
	}
	stateIs(t, "damage", os.WriteFile(filepath.Join(dir, exitFile), []byte("x"), 0o600), nil)
	_, err := s.LoadExit()
	stateIs(t, "damaged choice", err, ErrExitCorrupt)
	stateIs(t, "clear", errors.Join(s.ClearExit(), s.ClearExit()), nil)
	if c, err := s.LoadExit(); c != nil || err != nil {
		t.Fatalf("cleared: %v, %v", c, err)
	}
}

func TestWindowsBootID(t *testing.T) {
	var s FileStore
	a, err := s.CurrentBootID()
	b, err2 := s.CurrentBootID()
	if err != nil || err2 != nil || a != b || a == [16]byte{} {
		t.Fatalf("%x, %x, %v, %v", a, b, err, err2)
	}
}
