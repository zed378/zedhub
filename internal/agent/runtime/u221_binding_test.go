package runtime

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
)

// ADR-113/AB-01: controller-only overrides must not bypass the durable binding
// check merely because the enrolled overlay is already running.
func TestAB01_ManagedActiveControllerOnlyBinding(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	store := &managedEnrolledStore{record: identity.Record{
		Version: identity.FormatVersion, ControllerID: "controller-one",
		ControllerURL: "https://controller.invalid", NetworkID: managedNetworkID,
		NodeID: "22222222-2222-4222-8222-222222222222", ClientOpID: bytes.Repeat([]byte{1}, 16),
	}}
	initializer := &managedRecordInitializer{}
	prep, err := enrollflow.New(enrollflow.Config{
		ControllerURL: "https://controller.invalid", ControllerID: "controller-one",
		RootCAs: x509.NewCertPool(), Identity: id, IdentityStore: store, ProtectedRecord: initializer,
	})
	if err != nil {
		t.Fatal(err)
	}
	m := managedForTest(t, context.Background(), prep, &fakeInstaller{}, &statusSession{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := m.Down(cleanup); err != nil {
			t.Error(err)
		}
	})
	if err := m.Up(ctx, "", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url  string
		want error
	}{
		{"https://other.invalid", ErrPrepareUp},
		{"http://controller.invalid", ErrPrepareUp},
		{"https://controller.invalid", nil},
		{"", nil},
	} {
		if err := m.Up(ctx, tc.url, "", ""); !errors.Is(err, tc.want) {
			t.Errorf("active controller override: error = %v, want %v", err, tc.want)
		}
	}
	if !m.Snapshot().Running || store.writes != 0 || initializer.calls != 0 {
		t.Fatal("binding checks replaced the session or changed durable identity")
	}
}
