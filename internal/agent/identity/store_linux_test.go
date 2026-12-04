//go:build linux

package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func rootStore(t *testing.T) (string, *FileStore, Record) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("ADR-101 requires root")
	}
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse([]byte(validJSON))
	if err != nil {
		t.Fatal(err)
	}
	return dir, s, *r
}

func TestAB04_IdentityPersistenceAndBinding(t *testing.T) {
	dir, s, r := rootStore(t)
	ctx := context.Background()
	if _, err := s.Load(ctx, r.ControllerID); !errors.Is(err, ErrMissing) {
		t.Fatal("missing state accepted")
	}
	if err := s.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	other, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := other.Load(ctx, r.ControllerID)
	if err != nil || !reflect.DeepEqual(got, &r) {
		t.Fatal("restart lost identity")
	}
	if err := other.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(ctx, "other-controller"); !errors.Is(err, ErrMismatch) {
		t.Fatal("controller mismatch accepted")
	}
	for _, change := range []func(*Record){
		func(v *Record) { v.ControllerID = "other" },
		func(v *Record) { v.NetworkID = v.NodeID },
		func(v *Record) { v.NodeID = v.NetworkID },
		func(v *Record) { v.ClientOpID = []byte{1} },
	} {
		changed := r
		change(&changed)
		if err := other.Save(ctx, changed); !errors.Is(err, ErrMismatch) {
			t.Fatal("different identity replaced state")
		}
	}
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("unsafe file mode")
	}
	got, err = s.Load(ctx, r.ControllerID)
	if err != nil || !reflect.DeepEqual(got, &r) {
		t.Fatal("rejected replacement changed the stored identity")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Save(canceled, r); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
}

func TestAB04_IdentityNonRootRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root process")
	}
	if _, err := OpenFileStore(filepath.Join(t.TempDir(), "state")); !errors.Is(err, ErrStorage) {
		t.Fatal("non-root identity writer accepted")
	}
}

func TestAB04_IdentityUnsafeFiles(t *testing.T) {
	for _, attack := range []string{"symlink", "hardlink", "mode", "directory", "fifo", "owner", "oversize", "corrupt"} {
		t.Run(attack, func(t *testing.T) {
			dir, s, r := rootStore(t)
			path := filepath.Join(dir, FileName)
			if err := s.Save(context.Background(), r); err != nil {
				t.Fatal(err)
			}
			if err := poisonFile(path, attack); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Load(context.Background(), r.ControllerID); err == nil {
				t.Fatal("unsafe identity loaded")
			}
			if err := s.Save(context.Background(), r); err == nil {
				t.Fatal("unsafe identity silently repaired")
			}
		})
	}
}

func TestAB04_IdentityUnsafeDirectory(t *testing.T) {
	dir, _, _ := rootStore(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(dir); err == nil {
		t.Fatal("unsafe directory accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(dir), "alias")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFileStore(link); err == nil {
		t.Fatal("directory symlink accepted")
	}
}
