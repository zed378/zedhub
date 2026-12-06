package abuse

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestAB01_AB21_ControllerBindingSurvivesRetryAndRestart(t *testing.T) {
	ctx := context.Background()
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{store: store}
	local, err := keys.Generate()
	if err != nil {
		t.Fatal("generate identity")
	}
	calls, fail := 0, true
	newPreparer := func(configured string) *enrollflow.Preparer {
		p, e := enrollflow.New(enrollflow.Config{ControllerURL: configured, ControllerID: enrollFlowControllerID, RootCAs: x509.NewCertPool(), Identity: local, IdentityStore: store, ProtectedRecord: initial, Enroll: func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			calls++
			if cfg.ControllerURL != "https://controller.example:443" || store.pending == nil || store.pending.ControllerURL != cfg.ControllerURL {
				t.Fatal("credential destination was not durably bound")
			}
			if fail {
				return nil, errors.New("synthetic dependency diagnostic")
			}
			return enrollFlowReply(enrollFlowNetwork), nil
		}})
		if e != nil {
			t.Fatal("construct preparer")
		}
		return p
	}
	up := func(p *enrollflow.Preparer, address, network string) error {
		key := validEnrollFlowKey(t)
		err := p.PrepareUp(ctx, address, network, key)
		if !bytes.Equal(key, make([]byte, len(key))) {
			t.Fatal("credential not erased")
		}
		return err
	}
	p := newPreparer("")
	if err := up(p, enrollFlowController, enrollFlowNetwork); !errors.Is(err, enrollflow.ErrEnrollment) {
		t.Fatal("expected failed enrollment")
	}
	if store.pending == nil {
		t.Fatal("pending binding not retained")
	}
	data, err := identity.EncodePending(*store.pending)
	if err != nil {
		t.Fatal("encode pending")
	}
	store.pending, err = identity.ParsePending(data)
	if err != nil {
		t.Fatal("reload pending")
	}
	p = newPreparer("")
	if err := up(p, "https://other.example", enrollFlowNetwork); !errors.Is(err, enrollflow.ErrControllerMismatch) {
		t.Fatal("pending controller redirected")
	}
	if calls != 1 {
		t.Fatal("conflicting pending request sent credential")
	}
	fail = false
	if err := up(p, "", enrollFlowNetwork); err != nil {
		t.Fatal("retry omitted durable address", err)
	}
	if store.record == nil || store.record.ControllerURL != "https://controller.example:443" || initial.binding.ControllerOrigin != "https://controller.example:443" {
		t.Fatal("completed binding lost address")
	}
	data, err = identity.Encode(*store.record)
	if err != nil {
		t.Fatal("encode identity")
	}
	store.record, err = identity.Parse(data)
	if err != nil {
		t.Fatal("reload identity")
	}
	p = newPreparer("")
	if err := p.PrepareUp(ctx, "", "", nil); err != nil {
		t.Fatal("enrolled restart omitted stored address", err)
	}
	for _, configured := range []string{"", "https://other.example"} {
		p = newPreparer(configured)
		if err := up(p, "https://other.example", ""); !errors.Is(err, enrollflow.ErrControllerMismatch) {
			t.Fatal("enrolled controller redirected")
		}
	}
	if calls != 2 {
		t.Fatal("enrolled node sent credential")
	}
	canary := "https://synthetic-user:synthetic-password@other.example"
	if err := up(p, canary, ""); err == nil || strings.Contains(err.Error(), "synthetic-") {
		t.Fatal("userinfo accepted or echoed")
	}
}

func TestAB01_ControllerConfigConflictBeforeEnrollment(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	calls := 0
	p := newEnrollFlow(t, store, initial, func(_ context.Context, _ control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		calls++
		return nil, errors.New("unexpected enrollment")
	})
	key := validEnrollFlowKey(t)
	if err := p.PrepareUp(context.Background(), "https://other.example", enrollFlowNetwork, key); !errors.Is(err, enrollflow.ErrControllerMismatch) {
		t.Fatal("configuration conflict accepted")
	}
	if calls != 0 || store.pending != nil || !bytes.Equal(key, make([]byte, len(key))) {
		t.Fatal("conflict mutated binding, sent or retained credential")
	}
}
