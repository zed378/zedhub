//go:build linux

package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAB20_ExitChoiceFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.LoadExit(); c != nil || err != nil {
		t.Fatalf("choice without a file: %+v, %v", c, err)
	}
	if err := s.SaveExit(ExitChoice{NodeID: exitNode, AllowLAN: true}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, exitFile)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", st.Mode(), err)
	}
	if c, err := s.LoadExit(); err != nil || c.NodeID != exitNode || !c.AllowLAN {
		t.Fatalf("loaded %+v, %v", c, err)
	}
	for name, damage := range map[string]func() error{
		"mode":  func() error { return os.Chmod(path, 0o644) },
		"empty": func() error { return errors.Join(os.Chmod(path, 0o600), os.WriteFile(path, nil, 0o600)) },
		"symlink": func() error {
			return errors.Join(os.Rename(path, path+".x"), os.Symlink(path+".x", path))
		},
	} {
		_ = os.Remove(path)
		if err := s.SaveExit(ExitChoice{NodeID: exitNode}); err != nil {
			t.Fatal(err)
		}
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		if c, err := s.LoadExit(); c != nil || !errors.Is(err, ErrExitCorrupt) {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
	_ = os.Remove(path)
	if err := s.SaveExit(ExitChoice{NodeID: exitNode}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.ClearExit(); err != nil {
			t.Fatal(err)
		}
	}
	if c, err := s.LoadExit(); c != nil || err != nil {
		t.Fatalf("choice after clear: %+v, %v", c, err)
	}
}
