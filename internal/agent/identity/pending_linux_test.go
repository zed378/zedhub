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

func TestAB01_PendingRestartAndCompletion(t *testing.T) {
	dir, s, r := rootStore(t)
	ctx := context.Background()
	p := Pending{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}
	if _, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); !errors.Is(err, ErrMissing) {
		t.Fatal("missing pending accepted")
	}
	if err := s.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID)
	if err != nil || !reflect.DeepEqual(got, &p) {
		t.Fatal("restart lost pending")
	}
	if err := s.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePending(ctx, p); !errors.Is(err, ErrMissing) {
		t.Fatal("pending removed before identity save")
	}
	for _, change := range []func(*Pending){func(v *Pending) { v.ControllerID = "other" }, func(v *Pending) { v.NetworkID = r.NodeID }, func(v *Pending) { v.ClientOpID = []byte{1} }} {
		wrong := p
		change(&wrong)
		if err := s.SavePending(ctx, wrong); !errors.Is(err, ErrMismatch) {
			t.Fatal("pending replaced")
		}
		if err := s.RemovePending(ctx, wrong); err == nil {
			t.Fatal("different pending removed")
		}
	}
	wrong := r
	wrong.ClientOpID = []byte{1}
	if err := s.Save(ctx, wrong); !errors.Is(err, ErrMismatch) {
		t.Fatal("identity ignored pending binding")
	}
	if _, err := s.LoadPending(ctx, "other", p.NetworkID); !errors.Is(err, ErrMismatch) {
		t.Fatal("controller mismatch accepted")
	}
	if _, err := s.LoadPending(ctx, p.ControllerID, r.NodeID); !errors.Is(err, ErrMismatch) {
		t.Fatal("network mismatch accepted")
	}
	if err := s.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	// ADR-105: restart after identity publication must finish pending cleanup.
	s, err = OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePending(ctx, p); err != nil {
		t.Fatal("cleanup retry failed")
	}
	if _, err := os.Lstat(filepath.Join(dir, PendingFileName)); !os.IsNotExist(err) {
		t.Fatal("pending still present")
	}
	saved, err := s.Load(ctx, r.ControllerID)
	if err != nil || !reflect.DeepEqual(saved, &r) {
		t.Fatal("cleanup changed identity")
	}
}

func TestAB20_PendingUnsafeFiles(t *testing.T) {
	for _, attack := range []string{"symlink", "hardlink", "mode", "directory", "fifo", "owner", "oversize", "corrupt"} {
		t.Run(attack, func(t *testing.T) {
			dir, s, r := rootStore(t)
			ctx := context.Background()
			p := Pending{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}
			if err := s.SavePending(ctx, p); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(filepath.Join(dir, PendingFileName))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("unsafe pending mode")
			}
			if err := s.Save(ctx, r); err != nil {
				t.Fatal(err)
			}
			if err := poisonFile(filepath.Join(dir, PendingFileName), attack); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); err == nil {
				t.Fatal("unsafe pending loaded")
			}
			if err := s.SavePending(ctx, p); err == nil {
				t.Fatal("unsafe pending repaired")
			}
			if err := s.RemovePending(ctx, p); err == nil {
				t.Fatal("unsafe pending removed")
			}
		})
	}
}

func TestAB01_PendingCanceledAndConflictingIdentity(t *testing.T) {
	_, s, r := rootStore(t)
	ctx := context.Background()
	p := Pending{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.SavePending(canceled, p); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if err := s.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadPending(canceled, p.ControllerID, p.NetworkID); !errors.Is(err, context.Canceled) {
		t.Fatal("load cancellation ignored")
	}
	if err := s.RemovePending(canceled, p); !errors.Is(err, context.Canceled) {
		t.Fatal("remove cancellation ignored")
	}
	if _, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); err != nil {
		t.Fatal("cancellation changed pending")
	}
}
