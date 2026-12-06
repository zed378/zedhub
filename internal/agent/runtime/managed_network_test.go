package runtime

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/state"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const managedNetworkID = "11111111-1111-4111-8111-111111111111"

// ADR-107: only enrollment transport and persistence are replaced; binding
// validation still runs through the real preparer on an enrolled identity.
type managedEnrolledStore struct {
	record identity.Record
	writes int
}

func (s *managedEnrolledStore) Load(context.Context, string) (*identity.Record, error) {
	rec := s.record
	rec.ClientOpID = bytes.Clone(rec.ClientOpID)
	return &rec, nil
}

func (*managedEnrolledStore) LoadPending(context.Context, string, string) (*identity.Pending, error) {
	return nil, identity.ErrMissing
}

func (s *managedEnrolledStore) SavePending(context.Context, identity.Pending) error {
	s.writes++
	return errors.New("unexpected pending write")
}

func (s *managedEnrolledStore) Save(context.Context, identity.Record) error {
	s.writes++
	return errors.New("unexpected identity write")
}

func (s *managedEnrolledStore) RemovePending(context.Context, identity.Pending) error {
	s.writes++
	return errors.New("unexpected pending removal")
}

type managedRecordInitializer struct{ calls int }

func (i *managedRecordInitializer) Initialize(state.ExpectedBinding, bool) error {
	i.calls++
	return errors.New("unexpected record initialization")
}

func TestAB12_ManagedActiveNetworkBindingPreservesSession(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	store := &managedEnrolledStore{record: identity.Record{
		Version: identity.FormatVersion, ControllerID: "controller-one",
		NetworkID: managedNetworkID, NodeID: "22222222-2222-4222-8222-222222222222",
		ClientOpID: bytes.Repeat([]byte{1}, 16),
	}}
	initializer := &managedRecordInitializer{}
	enrollments := 0
	prep, err := enrollflow.New(enrollflow.Config{
		ControllerURL: "https://controller.invalid", ControllerID: "controller-one",
		RootCAs: x509.NewCertPool(), Identity: id, IdentityStore: store,
		ProtectedRecord: initializer,
		Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			enrollments++
			return nil, errors.New("unexpected enrollment")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	sessionCtx := make(chan context.Context, 1)
	session := controlSessionFunc(func(ctx context.Context) error {
		starts.Add(1)
		sessionCtx <- ctx
		<-ctx.Done()
		return ctx.Err()
	})
	inst := &fakeInstaller{}
	m := managedForTest(t, context.Background(), prep, inst, session)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Up(ctx, "", managedNetworkID, "SYNTHETIC_SECRET_INITIAL"); err != nil {
		t.Fatal(err)
	}
	var active context.Context
	select {
	case active = <-sessionCtx:
	case <-ctx.Done():
		t.Fatal("control session did not start")
	}
	for _, tc := range []struct {
		name, network string
		want          error
	}{
		{"different", "33333333-3333-4333-8333-333333333333", ErrPrepareUp},
		{"empty", "", nil},
		{"equal", managedNetworkID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := m.Up(ctx, "", tc.network, "SYNTHETIC_SECRET_ACTIVE"); !errors.Is(err, tc.want) {
				t.Fatalf("Up error = %v, want %v", err, tc.want)
			}
			if active.Err() != nil || starts.Load() != 1 || !m.Snapshot().Running || !inst.isStarted() {
				t.Fatal("active up interrupted or replaced the installed session")
			}
			if enrollments != 0 || store.writes != 0 || initializer.calls != 0 {
				t.Fatal("active up performed enrollment or changed durable identity state")
			}
		})
	}
}

// AB-21: the preparer deliberately does not wipe the borrowed slice, so these
// assertions detect removal of Managed's own erasure on either call site.
func TestAB21_ManagedNetworkCredentialErasure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		prepareError bool
		cancelParent bool
		installerErr bool
		want         error
	}{
		{name: "startup success"},
		{name: "startup preparation failure", prepareError: true, want: ErrPrepareUp},
		{name: "startup canceled after preparation", cancelParent: true, want: context.Canceled},
		{name: "startup installer failure", installerErr: true, want: ErrInstallerStart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			var borrowed []byte
			prep := prepareFunc(func(_ context.Context, _, _ string, key []byte) error {
				borrowed = key
				if string(key) != "SYNTHETIC_SECRET_BORROWED" {
					t.Error("preparation did not receive the credential")
				}
				if tc.cancelParent {
					cancel()
				}
				if tc.prepareError {
					return errors.New("SYNTHETIC_SECRET_BORROWED")
				}
				return nil
			})
			inst := &fakeInstaller{}
			if tc.installerErr {
				inst.startErr = errors.New("synthetic installer failure")
			}
			m := managedForTest(t, parent, prep, inst, &statusSession{})
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err := m.Up(ctx, "", managedNetworkID, "SYNTHETIC_SECRET_BORROWED"); !errors.Is(err, tc.want) {
				t.Fatalf("Up error = %v, want %v", err, tc.want)
			}
			assertManagedCredentialCleared(t, borrowed)
		})
	}
	for _, reject := range []bool{false, true} {
		name := "active matching network"
		if reject {
			name = "active refused network"
		}
		t.Run(name, func(t *testing.T) {
			var borrowed []byte
			calls := 0
			prep := prepareFunc(func(_ context.Context, _, _ string, key []byte) error {
				calls++
				borrowed = key
				if reject && calls > 1 {
					return errors.New("SYNTHETIC_SECRET_BORROWED")
				}
				return nil
			})
			m := managedForTest(t, context.Background(), prep, &fakeInstaller{}, &statusSession{})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := m.Up(ctx, "", managedNetworkID, "SYNTHETIC_SECRET_BORROWED"); err != nil {
				t.Fatal(err)
			}
			assertManagedCredentialCleared(t, borrowed)
			var want error
			if reject {
				want = ErrPrepareUp
			}
			if err := m.Up(ctx, "", managedNetworkID, "SYNTHETIC_SECRET_BORROWED"); !errors.Is(err, want) {
				t.Fatalf("active Up error = %v, want %v", err, want)
			}
			if calls != 2 {
				t.Fatal("active nonempty network bypassed preparation")
			}
			assertManagedCredentialCleared(t, borrowed)
		})
	}
}

func assertManagedCredentialCleared(t *testing.T, key []byte) {
	t.Helper()
	if len(key) == 0 {
		t.Fatal("no borrowed credential to inspect")
	}
	for _, b := range key {
		if b != 0 {
			t.Fatal("borrowed credential retained after Up returned")
		}
	}
}
