//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAB13_AdoptNodeKeyKeepsTheFloor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := initialBinding(t)
	if err := s.Initialize(old, false); err != nil {
		t.Fatal(err)
	}
	_, saved := fixture(t)
	if saved.RevisionFloor == 0 {
		t.Fatal("fixture has no floor to lose")
	}
	if err := s.Save(saved); err != nil {
		t.Fatal(err)
	}
	next := old
	next.NodePublicKey[0] ^= 0xff
	if s, err = OpenFileStore(dir); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.AdoptNodeKey(next); err != nil {
			t.Fatal(err)
		}
	}
	got, _, err := s.Load(next, true)
	want := saved
	want.NodePublicKey = next.NodePublicKey
	if err != nil || !reflect.DeepEqual(got, &want) {
		t.Fatalf("adoption changed more than the key: %+v, %v", got, err)
	}
	if _, _, err := s.Load(old, true); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("old key still accepted: %v", err)
	}
}

func TestAB13_AdoptNodeKeyRefusesOtherNodes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := initialBinding(t)
	if err := s.Initialize(old, false); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, installStateFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ExpectedBinding){
		"machine": func(b *ExpectedBinding) { b.MachinePublicKey[0] ^= 0xff },
		"node ID": func(b *ExpectedBinding) { b.RecipientNodeID = b.NetworkID },
		"network": func(b *ExpectedBinding) { b.NetworkID = b.RecipientNodeID },
		"origin":  func(b *ExpectedBinding) { b.ControllerOrigin = "https://other.example.test" },
	} {
		b := old
		b.NodePublicKey[0] ^= 0xff
		change(&b)
		if err := s.AdoptNodeKey(b); !errors.Is(err, ErrIdentityMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("a refused adoption changed the record")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.AdoptNodeKey(old); !errors.Is(err, ErrMissingStateRecord) {
		t.Fatalf("missing record: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("adoption made a record with an empty floor")
	}
}
