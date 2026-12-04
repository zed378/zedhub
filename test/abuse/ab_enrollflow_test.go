package abuse

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/zed378/zedhub/internal/agent/enrollflow"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	enrollFlowController = "https://controller.example"
	enrollFlowControllerID = "controller-one"
	enrollFlowNetwork = "11111111-1111-4111-8111-111111111111"
	enrollFlowNode = "22222222-2222-4222-8222-222222222222"
)

type enrollFlowStore struct {
	record  *identity.Record
	pending *identity.Pending
	events  []string
	fail    string
}

func (s *enrollFlowStore) Load(ctx context.Context, controllerID string) (*identity.Record, error) {
	s.events = append(s.events, "load-identity")
	if err := ctx.Err(); err != nil { return nil, err }
	if s.record == nil { return nil, identity.ErrMissing }
	if s.record.ControllerID != controllerID { return nil, identity.ErrMismatch }
	r := *s.record
	r.ClientOpID = append([]byte(nil), r.ClientOpID...)
	return &r, nil
}

func (s *enrollFlowStore) LoadPending(ctx context.Context, controllerID, networkID string) (*identity.Pending, error) {
	s.events = append(s.events, "load-pending")
	if err := ctx.Err(); err != nil { return nil, err }
	if s.pending == nil { return nil, identity.ErrMissing }
	if s.pending.ControllerID != controllerID || s.pending.NetworkID != networkID { return nil, identity.ErrMismatch }
	p := *s.pending
	p.ClientOpID = append([]byte(nil), p.ClientOpID...)
	return &p, nil
}

func (s *enrollFlowStore) SavePending(ctx context.Context, p identity.Pending) error {
	s.events = append(s.events, "save-pending")
	if err := ctx.Err(); err != nil { return err }
	if s.fail == "save-pending" { return errors.New("injected pending failure") }
	if s.pending != nil && !reflect.DeepEqual(*s.pending, p) { return identity.ErrMismatch }
	p.ClientOpID = append([]byte(nil), p.ClientOpID...)
	s.pending = &p
	return nil
}

func (s *enrollFlowStore) Save(ctx context.Context, r identity.Record) error {
	s.events = append(s.events, "save-identity")
	if err := ctx.Err(); err != nil { return err }
	if s.fail == "save-identity" { return errors.New("injected identity failure") }
	if s.pending == nil || s.pending.ControllerID != r.ControllerID || s.pending.NetworkID != r.NetworkID || !reflect.DeepEqual(s.pending.ClientOpID, r.ClientOpID) {
		return identity.ErrMismatch
	}
	if s.record != nil && !reflect.DeepEqual(*s.record, r) { return identity.ErrMismatch }
	r.ClientOpID = append([]byte(nil), r.ClientOpID...)
	s.record = &r
	return nil
}

func (s *enrollFlowStore) RemovePending(ctx context.Context, p identity.Pending) error {
	s.events = append(s.events, "remove-pending")
	if err := ctx.Err(); err != nil { return err }
	if s.fail == "remove-pending" { return errors.New("injected remove failure") }
	if s.record == nil || s.pending == nil || !reflect.DeepEqual(*s.pending, p) { return identity.ErrMismatch }
	s.pending = nil
	return nil
}

type enrollFlowInitial struct {
	store *enrollFlowStore
	binding state.ExpectedBinding
	called bool
	fail   bool
}

func (i *enrollFlowInitial) Initialize(binding state.ExpectedBinding, enrolled bool) error {
	i.store.events = append(i.store.events, "initialize-record")
	if enrolled { return errors.New("unexpected enrolled initialization") }
	if i.fail { return errors.New("injected protected record failure") }
	i.binding, i.called = binding, true
	return nil
}

func validEnrollFlowKey(t *testing.T) []byte {
	t.Helper()
	key, err := preauthkey.Generate()
	if err != nil { t.Fatal("generate test credential") }
	return []byte(key.WireValue())
}

func newEnrollFlow(t *testing.T, store *enrollFlowStore, initial *enrollFlowInitial, enroll enrollflow.EnrollFunc) *enrollflow.Preparer {
	t.Helper()
	localIdentity, err := keys.Generate()
	if err != nil { t.Fatal("generate test node identity") }
	initial.store = store
	preparer, err := enrollflow.New(enrollflow.Config{
		ControllerURL: enrollFlowController,
		ControllerID: enrollFlowControllerID,
		RootCAs: x509.NewCertPool(),
		Identity: localIdentity,
		IdentityStore: store,
		ProtectedRecord: initial,
		Enroll: enroll,
		NewClientOpID: func() ([]byte, error) { return []byte("0123456789abcdef"), nil },
	})
	if err != nil { t.Fatal("construct preparer") }
	return preparer
}

func enrollFlowReply(networkID string) *controlv1.SelfNode {
	return &controlv1.SelfNode{NetworkId: networkID, NodeId: enrollFlowNode}
}

func TestAB01_EnrollFlowPersistsPendingBeforeEnrollment(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	credential := validEnrollFlowKey(t)
	keyText := string(credential)
	var gotConfig control.EnrollmentConfig
	preparer := newEnrollFlow(t, store, initial, func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		if store.pending == nil { t.Fatal("ENROLL ran before pending operation was durable") }
		store.events = append(store.events, "enroll")
		gotConfig = cfg
		return enrollFlowReply(cfg.NetworkID), nil
	})
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, credential); err != nil { t.Fatalf("prepare enrollment: %v", err) }
	if !reflect.DeepEqual(store.events, []string{"load-identity", "load-pending", "save-pending", "enroll", "initialize-record", "save-identity", "remove-pending"}) {
		t.Fatalf("unexpected persistence order: %v", store.events)
	}
	if store.record == nil || store.record.NodeID != enrollFlowNode || store.pending != nil || !initial.called {
		t.Fatal("enrollment did not persist protected state and identity in order")
	}
	if gotConfig.NetworkID != enrollFlowNetwork || gotConfig.ControllerID != enrollFlowControllerID || gotConfig.ControllerURL != "https://controller.example:443" || gotConfig.PreAuthKey.WireValue() != keyText {
		t.Fatal("enrollment tuple was not passed to control")
	}
	for _, b := range credential { if b != 0 { t.Fatal("caller credential buffer was not cleared") } }
}

func TestAB01_EnrollFlowRetryReusesOperationID(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	var operationIDs [][]byte
	calls := 0
	preparer := newEnrollFlow(t, store, initial, func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		calls++
		operationIDs = append(operationIDs, append([]byte(nil), cfg.ClientOpID...))
		if calls == 1 { return nil, errors.New("controller unavailable") }
		return enrollFlowReply(cfg.NetworkID), nil
	})
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, validEnrollFlowKey(t)); !errors.Is(err, enrollflow.ErrEnrollment) { t.Fatalf("first call: %v", err) }
	if store.record != nil || store.pending == nil { t.Fatal("failed enrollment did not retain only pending state") }
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, validEnrollFlowKey(t)); err != nil { t.Fatalf("retry: %v", err) }
	if calls != 2 || !reflect.DeepEqual(operationIDs[0], operationIDs[1]) { t.Fatal("retry changed the client operation ID") }
}

func TestAB01_EnrollFlowRejectsDifferentNetworkAfterEnrollment(t *testing.T) {
	store := &enrollFlowStore{record: &identity.Record{Version: identity.FormatVersion, ControllerID: enrollFlowControllerID, NetworkID: enrollFlowNetwork, NodeID: enrollFlowNode, ClientOpID: []byte("0123456789abcdef")}}
	initial := &enrollFlowInitial{}
	called := false
	preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) { called = true; return nil, errors.New("unexpected enrollment") })
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, "33333333-3333-4333-8333-333333333333", nil); !errors.Is(err, enrollflow.ErrNetworkMismatch) { t.Fatalf("network replacement: %v", err) }
	if called || initial.called || store.pending != nil { t.Fatal("different network mutated enrollment state") }
}

func TestAB20_EnrollFlowCredentialIsNeverPersisted(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	credential := validEnrollFlowKey(t)
	sentinel := string(credential)
	preparer := newEnrollFlow(t, store, initial, func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
		if cfg.PreAuthKey.WireValue() != sentinel { t.Fatal("control did not receive the supplied credential") }
		return enrollFlowReply(cfg.NetworkID), nil
	})
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, credential); err != nil { t.Fatal(err) }
	pendingJSON, err := identity.EncodePending(identity.Pending{Version: identity.FormatVersion, ControllerID: store.record.ControllerID, NetworkID: store.record.NetworkID, ClientOpID: store.record.ClientOpID})
	if err != nil { t.Fatal("encode pending test record") }
	if strings.Contains(string(pendingJSON), sentinel) { t.Fatal("credential was present in pending enrollment JSON") }
	for _, b := range credential { if b != 0 { t.Fatal("credential buffer retained bytes") } }
}

func TestAB21_EnrollFlowErrorsDoNotExposeCredential(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	credential := validEnrollFlowKey(t)
	sentinel := string(credential)
	preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) { return nil, errors.New(sentinel) })
	err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, credential)
	if err == nil || strings.Contains(err.Error(), sentinel) { t.Fatalf("unsafe enrollment diagnostic: %v", err) }
	for _, b := range credential { if b != 0 { t.Fatal("credential buffer retained bytes on error") } }
}

func TestAB01_EnrollFlowCrashBoundariesKeepPending(t *testing.T) {
	for _, failAt := range []string{"enroll", "initialize-record", "save-identity", "remove-pending"} {
		t.Run(failAt, func(t *testing.T) {
			store := &enrollFlowStore{fail: failAt}
			initial := &enrollFlowInitial{fail: failAt == "initialize-record"}
			preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				if failAt == "enroll" { return nil, errors.New("interrupted") }
				return enrollFlowReply(enrollFlowNetwork), nil
			})
			err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, validEnrollFlowKey(t))
			if err == nil { t.Fatal("injected crash boundary acknowledged") }
			if store.pending == nil { t.Fatal("failed boundary discarded retry operation") }
			if failAt == "save-identity" && store.record != nil { t.Fatal("identity became visible after failed save") }
			if failAt == "remove-pending" && store.record == nil { t.Fatal("identity was not saved before pending cleanup") }
		})
	}
}

func TestAB01_EnrollFlowValidatesControllerAndNetworkBeforeMutation(t *testing.T) {
	for _, tc := range []struct{ name, controllerURL, networkID string }{
		{name: "controller", controllerURL: "https://other.example", networkID: enrollFlowNetwork},
		{name: "network", controllerURL: enrollFlowController, networkID: "not-a-uuid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &enrollFlowStore{}
			initial := &enrollFlowInitial{}
			called := false
			preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) { called = true; return nil, nil })
			err := preparer.PrepareUp(context.Background(), tc.controllerURL, tc.networkID, validEnrollFlowKey(t))
			if err == nil || called || store.pending != nil { t.Fatal("invalid binding reached enrollment or persisted pending state") }
		})
	}
}

func TestAB01_EnrollFlowUsesSavedNetworkAndCleansResidualPending(t *testing.T) {
	store := &enrollFlowStore{
		record: &identity.Record{Version: identity.FormatVersion, ControllerID: enrollFlowControllerID, NetworkID: enrollFlowNetwork, NodeID: enrollFlowNode, ClientOpID: []byte("0123456789abcdef")},
		pending: &identity.Pending{Version: identity.FormatVersion, ControllerID: enrollFlowControllerID, NetworkID: enrollFlowNetwork, ClientOpID: []byte("0123456789abcdef")},
	}
	initial := &enrollFlowInitial{}
	called := false
	preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) { called = true; return nil, errors.New("must not reenroll") })
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, "", nil); err != nil { t.Fatalf("resume enrolled identity: %v", err) }
	if called || initial.called || store.pending != nil { t.Fatal("residual cleanup re-enrolled or recreated protected state") }
}

func TestAB01_EnrollFlowContextCancellationDoesNotCreateEnrollment(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	called := false
	preparer := newEnrollFlow(t, store, initial, func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) { called = true; return nil, nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := preparer.PrepareUp(ctx, enrollFlowController, enrollFlowNetwork, validEnrollFlowKey(t)); !errors.Is(err, context.Canceled) { t.Fatalf("canceled operation: %v", err) }
	if called || store.pending != nil || initial.called { t.Fatal(fmt.Sprint("canceled call mutated state: ", store.events)) }
}

func TestAB01_EnrollFlowGeneratesBoundedClientOperationID(t *testing.T) {
	store := &enrollFlowStore{}
	initial := &enrollFlowInitial{}
	var gotID []byte
	preparer := newEnrollFlow(t, store, initial, func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) { gotID = cfg.ClientOpID; return enrollFlowReply(cfg.NetworkID), nil })
	if err := preparer.PrepareUp(context.Background(), enrollFlowController, enrollFlowNetwork, validEnrollFlowKey(t)); err != nil { t.Fatal(err) }
	if len(gotID) < controlproto.MinClientOpIDBytes || len(gotID) > controlproto.MaxClientOpIDBytes { t.Fatalf("operation ID length out of bounds: %d", len(gotID)) }
}
