//go:build linux

package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAB01_AbandonPendingAtomicRemoval(t *testing.T) {
	dir, s, r := rootStore(t)
	ctx := context.Background()
	p := Pending{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}
	if err := s.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.AbandonPending(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if _, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); err != nil {
		t.Fatal("canceled operation removed file")
	}
	if err := s.AbandonPending(ctx); err != nil {
		t.Fatal(err)
	}
	again, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := again.LoadPending(ctx, p.ControllerID, p.NetworkID); !errors.Is(err, ErrMissing) {
		t.Fatal("restart retained pending")
	}
	if err := again.AbandonPending(ctx); err != nil {
		t.Fatal("absent pending not idempotent")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("abandon left partial file")
	}
	p.ClientOpID = []byte("new-operation")
	if err := again.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if err := again.Save(ctx, Record{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, NodeID: r.NodeID, ClientOpID: p.ClientOpID}); err != nil {
		t.Fatal(err)
	}
	if err := again.AbandonPending(ctx); !errors.Is(err, ErrEnrolled) {
		t.Fatal("enrolled abandon accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, PendingFileName)); err != nil {
		t.Fatal("enrolled pending removed")
	}
}

func TestAB21_AbandonPendingCorruptStateRefused(t *testing.T) {
	for _, name := range []string{FileName, PendingFileName} {
		t.Run(name, func(t *testing.T) {
			dir, s, _ := rootStore(t)
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("synthetic-corrupt-canary"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := s.AbandonPending(context.Background()); err == nil {
				t.Fatal("corrupt state accepted")
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("corrupt state deleted")
			}
		})
	}
}
