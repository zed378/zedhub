package enrollflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/localapi"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeStager struct {
	next      *keys.Identity
	stageErr  error
	adopted   bool
	discarded int
}

func (s *fakeStager) Staged() (bool, error)          { return !s.adopted, nil }
func (s *fakeStager) Stage() (*keys.Identity, error) { return s.next, s.stageErr }
func (s *fakeStager) Discard() error                 { s.discarded++; return nil }

type reauthFixture struct {
	preparer *Preparer
	stager   *fakeStager
	enrolls  []control.EnrollmentConfig
	rotates  []control.RotateConfig
	nodeID   string
	err      error
}

// The staged pair is the same identity as the current one here: only the Linux
// key store can make a second pair for one machine key.
func newReauthFixture(t *testing.T, enrolled bool) *reauthFixture {
	t.Helper()
	id := newTestIdentity(t)
	f := &reauthFixture{stager: &fakeStager{next: id}, nodeID: testNodeID}
	store := &abandonStore{}
	if enrolled {
		store.record = &identity.Record{
			Version: identity.FormatVersion, ControllerID: testControllerID, ControllerURL: testControllerURL,
			NetworkID: testNetworkID, NodeID: testNodeID, ClientOpID: bytes.Repeat([]byte{7}, 16),
		}
	}
	self := func() (*controlv1.SelfNode, error) {
		if f.err != nil {
			return nil, f.err
		}
		pub := id.PublicKeys()
		return &controlv1.SelfNode{NetworkId: testNetworkID, NodeId: f.nodeID, NodePublicKey: pub.Node[:]}, nil
	}
	p, err := New(Config{
		ControllerURL: testControllerURL, ControllerID: testControllerID, RootCAs: x509.NewCertPool(),
		Identity: id, IdentityStore: store, ProtectedRecord: &fakeProtectedRecord{store: &store.fakeIdentityStore},
		Stager: f.stager,
		Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			f.enrolls = append(f.enrolls, c)
			return self()
		},
		Rotate: func(_ context.Context, c control.RotateConfig) (*controlv1.SelfNode, error) {
			f.rotates = append(f.rotates, c)
			return self()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.preparer = p
	return f
}

func (f *reauthFixture) wantCode(t *testing.T, req localapi.ReauthRequest, code string) {
	t.Helper()
	_, err := f.preparer.Reauth(t.Context(), req)
	var coded interface{ LocalErrorCode() string }
	if !errors.As(err, &coded) || coded.LocalErrorCode() != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

func TestReauth_WaysAndOperationIDs(t *testing.T) {
	f := newReauthFixture(t, true)
	want := f.stager.next.PublicKeys().Node
	key := "zhpa_" + strings.Repeat("A", 43)
	for _, req := range []localapi.ReauthRequest{
		{Login: true, NewCode: true}, {Login: true}, {PreauthKey: key}, {RotateOnly: true},
	} {
		got, err := f.preparer.Reauth(t.Context(), req)
		if err != nil || got != want {
			t.Fatalf("reauth: %v", err)
		}
	}
	if len(f.enrolls) != 3 || len(f.rotates) != 1 || f.stager.discarded != 0 {
		t.Fatalf("enrolls=%d rotates=%d discarded=%d", len(f.enrolls), len(f.rotates), f.stager.discarded)
	}
	login, again, preauth := f.enrolls[0], f.enrolls[1], f.enrolls[2]
	if !login.Login || !login.NewCode || again.NewCode || preauth.Login || preauth.PreAuthKey.WireValue() != key {
		t.Fatal("wrong enrollment exchange")
	}
	if len(login.ClientOpID) != defaultClientOpIDBytes || !bytes.Equal(login.ClientOpID, again.ClientOpID) || bytes.Equal(login.ClientOpID, preauth.ClientOpID) {
		t.Fatal("the operation ID must follow the staged keys and the kind of proof")
	}
	if r := f.rotates[0]; r.NodeID != testNodeID || r.NetworkID != testNetworkID {
		t.Fatal("rotation for another node")
	}
}

// A confirmed login of an active node reaches the agent as a netmap first.
func TestReauth_PollAfterTheKeyIsInUse(t *testing.T) {
	f := newReauthFixture(t, true)
	f.stager.adopted = true
	got, err := f.preparer.Reauth(t.Context(), localapi.ReauthRequest{Login: true})
	if err != nil || got != f.preparer.identity.PublicKeys().Node || len(f.enrolls) != 0 {
		t.Fatalf("poll after adoption: %v, %d exchanges", err, len(f.enrolls))
	}
	if _, err := f.preparer.Reauth(t.Context(), localapi.ReauthRequest{Login: true, NewCode: true}); err != nil || len(f.enrolls) != 1 {
		t.Fatalf("a new login must reach the controller: %v", err)
	}
}

func TestReauth_Refusals(t *testing.T) {
	login := localapi.ReauthRequest{Login: true}
	newReauthFixture(t, false).wantCode(t, login, "NOT_ENROLLED")
	for _, req := range []localapi.ReauthRequest{{}, {NewCode: true, RotateOnly: true}, {Login: true, RotateOnly: true}, {PreauthKey: "short"}} {
		f := newReauthFixture(t, true)
		f.wantCode(t, req, "INVALID_ARGUMENT")
		if len(f.enrolls)+len(f.rotates) != 0 {
			t.Fatal("an invalid request reached the controller")
		}
	}
	// A new node ID means new addresses: this host must not take them over.
	f := newReauthFixture(t, true)
	f.nodeID = testNetworkID
	f.wantCode(t, login, "ENROLLMENT_FAILED")
	f = newReauthFixture(t, true)
	f.stager.next = newTestIdentity(t)
	f.wantCode(t, login, "INTERNAL")
	f = newReauthFixture(t, true)
	f.preparer.stager = nil
	f.wantCode(t, login, "INTERNAL")
}

func TestReauth_KeepsTheStagedKeysWhileTheyCanStillBeAccepted(t *testing.T) {
	login := localapi.ReauthRequest{Login: true}
	rotate := localapi.ReauthRequest{RotateOnly: true}
	for _, tc := range []struct {
		name    string
		req     localapi.ReauthRequest
		err     error
		code    string
		discard int
	}{
		{"lost answer", login, status.Error(codes.Unavailable, "SYNTHETIC_SECRET"), "CONTROLLER_UNREACHABLE", 0},
		{"rotation refused", rotate, control.ErrRotateRefused, "ENROLLMENT_FAILED", 0},
		{"rotation unsupported", rotate, control.ErrRotateUnsupported, "UNIMPLEMENTED", 0},
		{"old controller", login, control.ErrControllerTooOld, "UNIMPLEMENTED", 0},
		{"busy", login, control.ErrEnrollBusy, "BUSY", 0},
		{"approval came too late", login, status.Error(codes.FailedPrecondition, "x"), "ENROLLMENT_FAILED", 1},
	} {
		f := newReauthFixture(t, true)
		f.err = tc.err
		f.wantCode(t, tc.req, tc.code)
		if f.stager.discarded != tc.discard {
			t.Fatalf("%s: discarded %d times", tc.name, f.stager.discarded)
		}
	}
	for state, discard := range map[controlv1.EnrollPendingState]int{
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_AWAITING_APPROVAL: 0,
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_EXPIRED:           0,
		controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED:          1,
	} {
		f := newReauthFixture(t, true)
		f.err = &control.PendingError{State: state}
		_, err := f.preparer.Reauth(t.Context(), login)
		var pending *localapi.PendingError
		if !errors.As(err, &pending) || f.stager.discarded != discard {
			t.Fatalf("%v: err=%v discarded=%d", state, err, f.stager.discarded)
		}
	}
}
