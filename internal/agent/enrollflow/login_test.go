package enrollflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/joincode"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

func TestPrepareLogin_PendingRestartAndEnrolled(t *testing.T) {
	code, err := joincode.New()
	if err != nil {
		t.Fatal(err)
	}
	id := newTestIdentity(t)
	wantFP := joincode.Fingerprint(id.PublicKeys().Machine)
	store := &abandonStore{}
	prot := &fakeProtectedRecord{store: &store.fakeIdentityStore}
	expires := time.Now().Add(10 * time.Minute).Unix()

	step := 0
	var opIDs [][]byte
	var newCodes []bool
	cfg := Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			if !c.Login || c.PreAuthKey.WireValue() != "" {
				t.Fatal("expected login exchange without pre-auth key")
			}
			if store.pending == nil || !bytes.Equal(store.pending.ClientOpID, c.ClientOpID) {
				t.Fatal("pending file was not written before exchange")
			}
			opIDs = append(opIDs, bytes.Clone(c.ClientOpID))
			newCodes = append(newCodes, c.NewCode)
			step++
			switch step {
			case 1:
				return nil, &control.PendingError{
					State:         controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_LOGIN,
					UserCode:      code,
					LoginOrigin:   testControllerURL,
					ExpiresAtUnix: expires,
				}
			case 2:
				return nil, &control.PendingError{
					State:         controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL,
					ExpiresAtUnix: expires + 3600,
				}
			default:
				pub := id.PublicKeys()
				return &controlv1.SelfNode{
					NetworkId:     c.NetworkID,
					NodeId:        testNodeID,
					NodePublicKey: pub.Node[:],
				}, nil
			}
		},
	}

	p1, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = p1.PrepareLogin(context.Background(), testControllerURL, testNetworkID, true)
	var pending *runtime.PendingError
	if !errors.As(err, &pending) || pending.Reason != "login" || pending.UserCode != code || pending.LoginOrigin != testControllerURL || pending.MachineFingerprint != wantFP || pending.ExpiresAtUnix != expires {
		t.Fatalf("step 1 = %v", err)
	}
	// AB-21: pending file and error string must never carry the login code.
	if strings.Contains(err.Error(), code) {
		t.Fatalf("error leaked login code: %v", err)
	}
	encodedPending, encErr := identity.EncodePending(*store.pending)
	if encErr != nil || bytes.Contains(encodedPending, []byte(code)) {
		t.Fatalf("pending file leaked login code or failed encoding: %v", encErr)
	}

	// Simulate restart with a new Preparer sharing the same store.
	p2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	err = p2.PrepareLogin(context.Background(), testControllerURL, testNetworkID, false)
	if !errors.As(err, &pending) || pending.Reason != "approval" || pending.UserCode != "" || pending.MachineFingerprint != wantFP {
		t.Fatalf("step 2 = %v", err)
	}
	if store.pending == nil {
		t.Fatal("pending file removed while awaiting approval")
	}

	if err := p2.PrepareLogin(context.Background(), testControllerURL, testNetworkID, false); err != nil {
		t.Fatalf("step 3 = %v", err)
	}
	if store.pending != nil || store.record == nil {
		t.Fatal("completed enrollment did not publish identity and remove pending")
	}
	if len(opIDs) != 3 || !bytes.Equal(opIDs[0], opIDs[1]) || !bytes.Equal(opIDs[0], opIDs[2]) {
		t.Fatal("client_op_id changed across calls or restart")
	}
	if len(newCodes) != 3 || !newCodes[0] || newCodes[1] || newCodes[2] {
		t.Fatalf("new_code = %v, want [true false false]", newCodes)
	}
}

func TestPrepareLogin_RejectedRemovesPendingExpiredKeepsPending(t *testing.T) {
	id := newTestIdentity(t)
	store := &abandonStore{}
	prot := &fakeProtectedRecord{store: &store.fakeIdentityStore}
	state := controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED
	var opIDs [][]byte
	seq := 0

	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		NewClientOpID: func() ([]byte, error) {
			seq++
			return []byte{byte(seq), 2, 3, 4, 5, 6, 7, 8}, nil
		},
		Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			opIDs = append(opIDs, bytes.Clone(c.ClientOpID))
			return nil, &control.PendingError{State: state}
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	err = p.PrepareLogin(context.Background(), testControllerURL, testNetworkID, true)
	var pending *runtime.PendingError
	if !errors.As(err, &pending) || pending.Reason != "expired" {
		t.Fatalf("expired = %v", err)
	}
	if store.pending == nil {
		t.Fatal("expired removed pending file")
	}

	state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED
	err = p.PrepareLogin(context.Background(), testControllerURL, testNetworkID, false)
	if !errors.As(err, &pending) || pending.Reason != "rejected" {
		t.Fatalf("rejected = %v", err)
	}
	if store.pending != nil {
		t.Fatal("rejected kept pending file")
	}

	// Next up after rejection must start a new operation with a fresh client_op_id.
	state = controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED
	_ = p.PrepareLogin(context.Background(), testControllerURL, testNetworkID, true)
	if len(opIDs) != 3 || !bytes.Equal(opIDs[0], opIDs[1]) || bytes.Equal(opIDs[0], opIDs[2]) {
		t.Fatalf("client_op_id sequence = %x", opIDs)
	}
}

func TestPrepareUp_PreAuthApprovalWaitsAndWipesKey(t *testing.T) {
	id := newTestIdentity(t)
	store := &abandonStore{}
	prot := &fakeProtectedRecord{store: &store.fakeIdentityStore}
	calls := 0
	var opIDs [][]byte
	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			calls++
			opIDs = append(opIDs, bytes.Clone(c.ClientOpID))
			if calls == 1 {
				return nil, &control.PendingError{
					State:         controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL,
					ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
				}
			}
			pub := id.PublicKeys()
			return &controlv1.SelfNode{NetworkId: c.NetworkID, NodeId: testNodeID, NodePublicKey: pub.Node[:]}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	key1 := generateTestKeyBytes(t)
	key2 := bytes.Clone(key1)
	err = p.PrepareUp(context.Background(), testControllerURL, testNetworkID, key1)
	var pending *runtime.PendingError
	if !errors.As(err, &pending) || pending.Reason != "approval" {
		t.Fatalf("first preauth call = %v", err)
	}
	if !bytes.Equal(key1, make([]byte, len(key1))) {
		t.Fatal("preauth key not wiped while pending")
	}
	if store.pending == nil {
		t.Fatal("pending file removed while awaiting approval")
	}
	if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, key2); err != nil {
		t.Fatalf("second preauth call = %v", err)
	}
	if len(opIDs) != 2 || !bytes.Equal(opIDs[0], opIDs[1]) {
		t.Fatal("preauth approval changed client_op_id")
	}
}

func TestPrepareLogin_MapsOldControllerAndBusy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enroll   error
		wantErr  error
		wantCode string
	}{
		{"old-controller", control.ErrControllerTooOld, control.ErrControllerTooOld, "UNIMPLEMENTED"},
		{"busy", control.ErrEnrollBusy, control.ErrEnrollBusy, "BUSY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &abandonStore{}
			p, err := New(Config{
				ControllerURL:   testControllerURL,
				ControllerID:    testControllerID,
				RootCAs:         x509.NewCertPool(),
				Identity:        newTestIdentity(t),
				IdentityStore:   store,
				ProtectedRecord: &fakeProtectedRecord{store: &store.fakeIdentityStore},
				Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
					return nil, tc.enroll
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = p.PrepareLogin(context.Background(), testControllerURL, testNetworkID, true)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			var coded interface{ LocalErrorCode() string }
			if !errors.As(err, &coded) || coded.LocalErrorCode() != tc.wantCode {
				t.Fatalf("code = %v, want %s", err, tc.wantCode)
			}
		})
	}
}
