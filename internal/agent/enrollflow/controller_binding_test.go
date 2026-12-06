package enrollflow

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB01_ControllerFlagBindsBeforeCredential(t *testing.T) {
	store := &fakeIdentityStore{}
	initial := &fakeProtectedRecord{store: store}
	calls := 0
	makePreparer := func() *Preparer {
		p, err := New(Config{ControllerID: testControllerID, RootCAs: x509.NewCertPool(), Identity: newTestIdentity(t), IdentityStore: store, ProtectedRecord: initial, Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			calls++
			if c.ControllerURL != "https://controller.example:443" {
				t.Fatal("credential redirected")
			}
			return &controlv1.SelfNode{NetworkId: testNetworkID, NodeId: testNodeID}, nil
		}})
		if err != nil {
			t.Fatal("optional configured address refused")
		}
		return p
	}
	p := makePreparer()
	if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, generateTestKeyBytes(t)); err != nil {
		t.Fatal(err)
	}
	p = makePreparer()
	if err := p.PrepareUp(context.Background(), "", "", nil); err != nil {
		t.Fatal("stored address not reused", err)
	}
	if err := p.PrepareUp(context.Background(), "https://other.example", "", generateTestKeyBytes(t)); !errors.Is(err, ErrControllerMismatch) {
		t.Fatal("changed enrolled address accepted")
	}
	if calls != 1 {
		t.Fatal("enrolled node repeated enrollment")
	}
}
