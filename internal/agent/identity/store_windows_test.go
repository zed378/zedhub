//go:build windows

package identity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/zed378/zedhub/internal/agent/winfile"
)

func windowsStore(t *testing.T) (string, *FileStore, Record, Pending) {
	t.Helper()
	dir := winfile.UseForTest(t)
	s, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := Record{
		Version: 1, ControllerID: "controller", NetworkID: "018bcfe5-6800-7000-8000-000000000001",
		NodeID: "018bcfe5-6800-7000-8000-000000000002", ClientOpID: []byte("operation"),
	}
	if _, err := Encode(r); err != nil {
		t.Fatal(err)
	}
	return dir, s, r, Pending{Version: r.Version, ControllerID: r.ControllerID, NetworkID: r.NetworkID, ClientOpID: r.ClientOpID}
}

func want(t *testing.T, step string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: %v, want %v", step, got, want)
	}
}

func TestAB01_WindowsEnrollmentFiles(t *testing.T) {
	dir, s, r, p := windowsStore(t)
	ctx := context.Background()
	_, err := s.Load(ctx, r.ControllerID)
	want(t, "load without a file", err, ErrMissing)
	want(t, "save pending", s.SavePending(ctx, p), nil)
	want(t, "repeat", s.SavePending(ctx, p), nil)
	want(t, "remove an unanswered operation", s.RemovePending(ctx, p), ErrMissing)
	other := p
	other.ClientOpID = []byte("another")
	want(t, "other operation", s.SavePending(ctx, other), ErrMismatch)
	_, err = s.LoadPending(ctx, "other", p.NetworkID)
	want(t, "other controller", err, ErrMismatch)

	s, err = OpenFileStore(dir)
	want(t, "restart", err, nil)
	if got, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); err != nil || !reflect.DeepEqual(got, &p) {
		t.Fatalf("a restart lost the operation: %v, %v", got, err)
	}
	foreign := r
	foreign.ClientOpID = []byte("another")
	want(t, "record of another operation", s.Save(ctx, foreign), ErrMismatch)
	want(t, "save", s.Save(ctx, r), nil)
	want(t, "repeat", s.Save(ctx, r), nil)
	want(t, "abandon an enrolled node", s.AbandonPending(ctx), ErrEnrolled)
	want(t, "remove pending", s.RemovePending(ctx, p), nil)
	want(t, "repeat", s.RemovePending(ctx, p), nil)
	_, err = s.LoadPending(ctx, p.ControllerID, p.NetworkID)
	want(t, "load removed", err, ErrMissing)

	changed := r
	changed.NodeID = r.NetworkID
	want(t, "replace the identity", s.Save(ctx, changed), ErrMismatch)
	_, err = s.Load(ctx, "other")
	want(t, "other controller", err, ErrMismatch)
	if got, err := s.Load(ctx, r.ControllerID); err != nil || !reflect.DeepEqual(got, &r) {
		t.Fatalf("load: %v, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.Save(ctx, r) == nil {
		t.Fatal("replaced a damaged identity")
	}
}

func TestWindowsAbandonAndContention(t *testing.T) {
	dir, s, r, p := windowsStore(t)
	ctx := context.Background()
	want(t, "save pending", s.SavePending(ctx, p), nil)
	want(t, "abandon", s.AbandonPending(ctx), nil)
	want(t, "repeat", s.AbandonPending(ctx), nil)
	held, err := winfile.OpenState(dir, true)
	want(t, "lock", err, nil)
	want(t, "save while locked", s.Save(ctx, r), ErrStorage)
	want(t, "unlock", held.Close(), nil)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	want(t, "canceled", s.Save(canceled, r), context.Canceled)
	_, err = s.Load(ctx, r.ControllerID)
	want(t, "nothing stored", err, ErrMissing)
}
