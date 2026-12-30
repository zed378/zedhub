package abuse

import (
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/identity"
)

func TestAB21_IdentityErrorsExcludeInput(t *testing.T) {
	canary := "synthetic-identity-canary"
	for _, data := range [][]byte{
		[]byte(`{"` + canary + `":"` + canary + `"}`),
		bytes.Repeat([]byte(canary), 4097),
	} {
		_, err := identity.Parse(data)
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Fatal("input leaked or invalid state accepted")
		}
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		if _, err := identity.OpenFileStore(canary); !errors.Is(err, identity.ErrUnsupportedPlatform) {
			t.Fatal("unsupported platform accepted")
		}
		return
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Skip("ADR-101 requires root")
	}
	s, err := identity.OpenFileStore(stateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(context.Background(), canary); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatal("load failure leaked input")
	}
}

func TestAB21_PendingErrorsExcludeInput(t *testing.T) {
	canary := "synthetic-pending-canary"
	for _, data := range [][]byte{[]byte(`{"preauth_key":"` + canary + `"}`), bytes.Repeat([]byte(canary), 4097)} {
		_, err := identity.ParsePending(data)
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Fatal("pending input leaked or invalid state accepted")
		}
	}
}

func TestAB01_PendingEnrollmentRecovery(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("no protected storage on this system")
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Skip("ADR-105 requires root")
	}
	dir := stateDir(t)
	s, err := identity.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p := identity.Pending{Version: 1, ControllerID: "controller-test", NetworkID: "11111111-1111-4111-8111-111111111111", ClientOpID: []byte{0, 255, 128}}
	if err := s.SavePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	s, err = identity.OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID)
	if err != nil || !bytes.Equal(got.ClientOpID, p.ClientOpID) {
		t.Fatal("pending retry lost on restart")
	}
	wrong := p
	wrong.ClientOpID = []byte{1}
	if err := s.SavePending(ctx, wrong); !errors.Is(err, identity.ErrMismatch) {
		t.Fatal("pending operation overwritten")
	}
	if err := s.RemovePending(ctx, p); err == nil {
		t.Fatal("pending removed before identity persisted")
	}
	r := identity.Record{Version: p.Version, ControllerID: p.ControllerID, NetworkID: p.NetworkID, NodeID: "22222222-2222-4222-8222-222222222222", ClientOpID: p.ClientOpID}
	if err := s.Save(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := s.RemovePending(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadPending(ctx, p.ControllerID, p.NetworkID); !errors.Is(err, identity.ErrMissing) {
		t.Fatal("pending remains")
	}
}
