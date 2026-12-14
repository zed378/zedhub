package enrollflow

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/runtime"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

var _ runtime.UpPreparer = (*Preparer)(nil)

const (
	testControllerURL = "https://controller.example"
	testControllerID  = "controller-one"
	testNetworkID     = "11111111-1111-4111-8111-111111111111"
	testOtherNetID    = "33333333-3333-4333-8333-333333333333"
	testNodeID        = "22222222-2222-4222-8222-222222222222"
)

type fakeIdentityStore struct {
	record  *identity.Record
	pending *identity.Pending
	events  []string

	loadErr        error
	loadPendingErr error
	savePendingErr error
	saveErr        error
	removeErr      error
}

func (s *fakeIdentityStore) Load(ctx context.Context, controllerID string) (*identity.Record, error) {
	s.events = append(s.events, "load-identity")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	if s.record == nil {
		return nil, identity.ErrMissing
	}
	if s.record.ControllerID != controllerID {
		return nil, identity.ErrMismatch
	}
	cp := *s.record
	cp.ClientOpID = append([]byte(nil), s.record.ClientOpID...)
	return &cp, nil
}

func (s *fakeIdentityStore) LoadPending(ctx context.Context, controllerID, networkID string) (*identity.Pending, error) {
	s.events = append(s.events, "load-pending")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.loadPendingErr != nil {
		return nil, s.loadPendingErr
	}
	if s.pending == nil {
		return nil, identity.ErrMissing
	}
	if s.pending.ControllerID != controllerID || s.pending.NetworkID != networkID {
		return nil, identity.ErrMismatch
	}
	cp := *s.pending
	cp.ClientOpID = append([]byte(nil), s.pending.ClientOpID...)
	return &cp, nil
}

func (s *fakeIdentityStore) SavePending(ctx context.Context, p identity.Pending) error {
	s.events = append(s.events, "save-pending")
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.savePendingErr != nil {
		return s.savePendingErr
	}
	if s.pending != nil && (!reflect.DeepEqual(*s.pending, p)) {
		return identity.ErrMismatch
	}
	p.ClientOpID = append([]byte(nil), p.ClientOpID...)
	s.pending = &p
	return nil
}

func (s *fakeIdentityStore) Save(ctx context.Context, r identity.Record) error {
	s.events = append(s.events, "save-identity")
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.saveErr != nil {
		return s.saveErr
	}
	if s.pending == nil || s.pending.ControllerID != r.ControllerID ||
		s.pending.NetworkID != r.NetworkID || !bytes.Equal(s.pending.ClientOpID, r.ClientOpID) {
		return identity.ErrMismatch
	}
	if s.record != nil && !reflect.DeepEqual(*s.record, r) {
		return identity.ErrMismatch
	}
	r.ClientOpID = append([]byte(nil), r.ClientOpID...)
	s.record = &r
	return nil
}

func (s *fakeIdentityStore) RemovePending(ctx context.Context, p identity.Pending) error {
	s.events = append(s.events, "remove-pending")
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.removeErr != nil {
		return s.removeErr
	}
	if s.record == nil || s.pending == nil || !reflect.DeepEqual(*s.pending, p) {
		return identity.ErrMismatch
	}
	s.pending = nil
	return nil
}

type fakeProtectedRecord struct {
	store       *fakeIdentityStore
	initialized bool
	calls       int
	binding     state.ExpectedBinding
	err         error
}

func (f *fakeProtectedRecord) Initialize(binding state.ExpectedBinding, enrolled bool) error {
	f.calls++
	if f.store != nil {
		f.store.events = append(f.store.events, "initialize-record")
	}
	if enrolled {
		return errors.New("unexpected enrolled initialization")
	}
	if f.err != nil {
		return f.err
	}
	f.initialized = true
	f.binding = binding
	return nil
}

func generateTestKeyBytes(t *testing.T) []byte {
	t.Helper()
	k, err := preauthkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return []byte(k.WireValue())
}

func newTestIdentity(t *testing.T) *keys.Identity {
	t.Helper()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNewValidation(t *testing.T) {
	id := newTestIdentity(t)
	store := &fakeIdentityStore{}
	prot := &fakeProtectedRecord{store: store}
	pool := x509.NewCertPool()

	valid := func() Config {
		return Config{
			ControllerURL:   testControllerURL,
			ControllerID:    testControllerID,
			RootCAs:         pool,
			Identity:        id,
			IdentityStore:   store,
			ProtectedRecord: prot,
		}
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"http-url", func(c *Config) { c.ControllerURL = "http://controller.example" }},
		{"empty-controller-id", func(c *Config) { c.ControllerID = "" }},
		{"control-char-controller-id", func(c *Config) { c.ControllerID = "ctrl\x00" }},
		{"nil-root-cas", func(c *Config) { c.RootCAs = nil }},
		{"nil-identity", func(c *Config) { c.Identity = nil }},
		{"zero-identity", func(c *Config) { c.Identity = &keys.Identity{} }},
		{"nil-identity-store", func(c *Config) { c.IdentityStore = nil }},
		{"nil-protected-record", func(c *Config) { c.ProtectedRecord = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid()
			tc.mutate(&cfg)
			p, err := New(cfg)
			if p != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New(%s) = (%v, %v), want ErrInvalidConfig", tc.name, p, err)
			}
		})
	}
}

func TestConfigAndPreparerRedaction(t *testing.T) {
	id := newTestIdentity(t)
	store := &fakeIdentityStore{}
	prot := &fakeProtectedRecord{store: store}
	cfg := Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []any{cfg, &cfg, p} {
		for _, verb := range []string{"%s", "%v", "%+v", "%#v"} {
			got := fmt.Sprintf(verb, item)
			if got != diag.Redacted {
				t.Fatalf("fmt %s = %q, want %q", verb, got, diag.Redacted)
			}
		}
		raw, err := json.Marshal(item)
		if err != nil || !bytes.Contains(raw, []byte(diag.Redacted)) {
			t.Fatalf("json.Marshal = %q, %v", raw, err)
		}
		var logBuf bytes.Buffer
		slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("test", "item", item)
		if !bytes.Contains(logBuf.Bytes(), []byte(diag.Redacted)) {
			t.Fatalf("slog output missing redaction: %s", logBuf.String())
		}
	}
}

func TestPrepareUpBindingAndProxyForwarding(t *testing.T) {
	id := newTestIdentity(t)
	pub := id.PublicKeys()
	store := &fakeIdentityStore{}
	prot := &fakeProtectedRecord{store: store}
	proxy := &control.ProxyConfig{ProxyURL: "http://proxy.internal:3128"}
	var gotCfg control.EnrollmentConfig

	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Proxy:           proxy,
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		Enroll: func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			gotCfg = cfg
			return &controlv1.SelfNode{
				NetworkId:     cfg.NetworkID,
				NodeId:        testNodeID,
				NodePublicKey: append([]byte(nil), pub.Node[:]...),
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	cred := generateTestKeyBytes(t)
	if err := p.PrepareUp(context.Background(), "https://controller.example:443", testNetworkID, cred); err != nil {
		t.Fatalf("PrepareUp: %v", err)
	}
	if gotCfg.Proxy != proxy {
		t.Fatal("proxy config was not forwarded to control.Enroll")
	}
	if len(gotCfg.ClientOpID) != defaultClientOpIDBytes {
		t.Fatalf("default client_op_id len = %d, want %d", len(gotCfg.ClientOpID), defaultClientOpIDBytes)
	}
	wantBinding := state.ExpectedBinding{
		NetworkID:        testNetworkID,
		RecipientNodeID:  testNodeID,
		MachinePublicKey: pub.Machine,
		NodePublicKey:    pub.Node,
		ControllerOrigin: "https://controller.example:443",
	}
	if !prot.initialized || prot.binding != wantBinding {
		t.Fatalf("protected record binding = %+v, want %+v", prot.binding, wantBinding)
	}
	for _, b := range cred {
		if b != 0 {
			t.Fatal("credential bytes were not cleared")
		}
	}
}

func TestPrepareUpNilAndValidationCases(t *testing.T) {
	var nilPreparer *Preparer
	cred := generateTestKeyBytes(t)
	if err := nilPreparer.PrepareUp(context.Background(), testControllerURL, testNetworkID, cred); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil preparer: %v", err)
	}
	for _, b := range cred {
		if b != 0 {
			t.Fatal("nil preparer did not wipe credential")
		}
	}

	id := newTestIdentity(t)
	store := &fakeIdentityStore{}
	prot := &fakeProtectedRecord{store: store}
	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			t.Fatal("Enroll should not be called")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var nilCtx context.Context
	cred = generateTestKeyBytes(t)
	if err := p.PrepareUp(nilCtx, testControllerURL, testNetworkID, cred); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil ctx: %v", err)
	}
	for _, b := range cred {
		if b != 0 {
			t.Fatal("nil ctx did not wipe credential")
		}
	}

	if err := p.PrepareUp(context.Background(), "http://controller.example", testNetworkID, generateTestKeyBytes(t)); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("invalid controller URL: %v", err)
	}
	if err := p.PrepareUp(context.Background(), "https://other.example", testNetworkID, generateTestKeyBytes(t)); !errors.Is(err, ErrControllerMismatch) {
		t.Fatalf("controller mismatch: %v", err)
	}
	if err := p.PrepareUp(context.Background(), testControllerURL, "", generateTestKeyBytes(t)); !errors.Is(err, ErrNetworkRequired) {
		t.Fatalf("empty network when unenrolled: %v", err)
	}
	if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, nil); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("empty key when unenrolled: %v", err)
	} else {
		var coded interface{ LocalErrorCode() string }
		if !errors.As(err, &coded) || coded.LocalErrorCode() != "NOT_ENROLLED" {
			t.Fatalf("empty key code = %v", err)
		}
	}
	badKey := []byte("not-a-valid-preauth-key")
	if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, badKey); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("bad key: %v", err)
	}
	for _, b := range badKey {
		if b != 0 {
			t.Fatal("invalid key bytes were not wiped")
		}
	}
	if store.pending != nil || prot.initialized {
		t.Fatal("validation failures mutated store state")
	}
}

func TestPrepareUpClientOpIDBounds(t *testing.T) {
	id := newTestIdentity(t)
	for _, badOpID := range [][]byte{nil, {}, bytes.Repeat([]byte{1}, controlproto.MaxClientOpIDBytes+1)} {
		store := &fakeIdentityStore{}
		prot := &fakeProtectedRecord{store: store}
		p, err := New(Config{
			ControllerURL:   testControllerURL,
			ControllerID:    testControllerID,
			RootCAs:         x509.NewCertPool(),
			Identity:        id,
			IdentityStore:   store,
			ProtectedRecord: prot,
			NewClientOpID:   func() ([]byte, error) { return badOpID, nil },
			Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				t.Fatal("Enroll called with invalid client_op_id")
				return nil, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, generateTestKeyBytes(t)); !errors.Is(err, ErrIdentityState) {
			t.Fatalf("bad client_op_id len %d: %v", len(badOpID), err)
		}
	}
}

func TestPrepareUpEnrolledEmptyAndMatchingOverrides(t *testing.T) {
	id := newTestIdentity(t)
	store := &fakeIdentityStore{
		record: &identity.Record{
			Version:      identity.FormatVersion,
			ControllerID: testControllerID,
			NetworkID:    testNetworkID,
			NodeID:       testNodeID,
			ClientOpID:   []byte("0123456789abcdef"),
		},
	}
	prot := &fakeProtectedRecord{store: store}
	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
		Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
			t.Fatal("Enroll must not run when already enrolled")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := p.PrepareUp(context.Background(), "", "", nil); err != nil {
		t.Fatalf("enrolled startup with empty overrides: %v", err)
	}
	if err := p.PrepareUp(context.Background(), "https://controller.example:443", testNetworkID, nil); err != nil {
		t.Fatalf("enrolled with matching network and canonical URL: %v", err)
	}
	if err := p.PrepareUp(context.Background(), testControllerURL, testOtherNetID, nil); !errors.Is(err, ErrNetworkMismatch) {
		t.Fatalf("enrolled with different network: %v", err)
	}
	if err := p.PrepareUp(context.Background(), "https://other.example", "", nil); !errors.Is(err, ErrControllerMismatch) {
		t.Fatalf("enrolled with different controller: %v", err)
	}
	if prot.calls != 0 {
		t.Fatal("Initialize must not be called when already enrolled")
	}
}

func TestPrepareUpEnrolledWithForeignPendingFailsClosed(t *testing.T) {
	id := newTestIdentity(t)
	store := &fakeIdentityStore{
		record: &identity.Record{
			Version:      identity.FormatVersion,
			ControllerID: testControllerID,
			NetworkID:    testNetworkID,
			NodeID:       testNodeID,
			ClientOpID:   []byte("0123456789abcdef"),
		},
		pending: &identity.Pending{
			Version:      identity.FormatVersion,
			ControllerID: testControllerID,
			NetworkID:    testNetworkID,
			ClientOpID:   []byte("fedcba9876543210"),
		},
	}
	prot := &fakeProtectedRecord{store: store}
	p, err := New(Config{
		ControllerURL:   testControllerURL,
		ControllerID:    testControllerID,
		RootCAs:         x509.NewCertPool(),
		Identity:        id,
		IdentityStore:   store,
		ProtectedRecord: prot,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.PrepareUp(context.Background(), "", "", nil); !errors.Is(err, ErrIdentityState) {
		t.Fatalf("foreign pending cleanup: %v", err)
	}
	if store.pending == nil {
		t.Fatal("mismatched pending entry was removed")
	}
}

func TestPrepareUpStorageFailureRestart(t *testing.T) {
	for _, step := range []string{"save", "cleanup"} {
		t.Run(step, func(t *testing.T) {
			store := &fakeIdentityStore{}
			if step == "save" {
				store.saveErr = syscall.ENOSPC
			} else {
				store.removeErr = syscall.EACCES
			}
			var attempts [][]byte
			cfg := Config{
				ControllerURL:   testControllerURL,
				ControllerID:    testControllerID,
				RootCAs:         x509.NewCertPool(),
				Identity:        newTestIdentity(t),
				IdentityStore:   store,
				ProtectedRecord: &fakeProtectedRecord{store: store},
				Enroll: func(_ context.Context, c control.EnrollmentConfig) (*controlv1.SelfNode, error) {
					attempts = append(attempts, bytes.Clone(c.ClientOpID))
					return &controlv1.SelfNode{NetworkId: c.NetworkID, NodeId: testNodeID}, nil
				},
			}
			start := func(key []byte) error {
				p, err := New(cfg)
				if err != nil {
					t.Fatal(err)
				}
				return p.PrepareUp(t.Context(), testControllerURL, testNetworkID, key)
			}
			key := generateTestKeyBytes(t)
			if err := start(bytes.Clone(key)); !errors.Is(err, ErrIdentityState) {
				t.Fatalf("storage failure returned %v", err)
			}
			if len(attempts) != 1 || store.pending == nil || !bytes.Equal(store.pending.ClientOpID, attempts[0]) || (store.record != nil) != (step == "cleanup") {
				t.Fatal("unexpected pending or committed identity after storage failure")
			}
			store.saveErr, store.removeErr = nil, nil
			var retryKey []byte
			wantAttempts := 1
			if step == "save" {
				retryKey = key
				wantAttempts = 2
			}
			if err := start(retryKey); err != nil {
				t.Fatal(err)
			}
			if len(attempts) != wantAttempts || !bytes.Equal(attempts[len(attempts)-1], attempts[0]) ||
				store.pending != nil || store.record == nil || !bytes.Equal(store.record.ClientOpID, attempts[0]) {
				t.Fatal("restart did not finish the original enrollment operation")
			}
		})
	}
}

func TestPrepareUpSanitizesDependencyErrorCanaries(t *testing.T) {
	const canary = "secret-canary-do-not-leak"
	id := newTestIdentity(t)

	for _, step := range []string{"load", "load-pending", "save-pending", "enroll", "initialize", "save", "remove"} {
		t.Run(step, func(t *testing.T) {
			store := &fakeIdentityStore{}
			prot := &fakeProtectedRecord{store: store}
			enrollFn := func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				return &controlv1.SelfNode{NetworkId: cfg.NetworkID, NodeId: testNodeID}, nil
			}
			switch step {
			case "load":
				store.loadErr = errors.New(canary)
			case "load-pending":
				store.loadPendingErr = errors.New(canary)
			case "save-pending":
				store.savePendingErr = errors.New(canary)
			case "enroll":
				enrollFn = func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
					return nil, errors.New(canary)
				}
			case "initialize":
				prot.err = errors.New(canary)
			case "save":
				store.saveErr = errors.New(canary)
			case "remove":
				store.removeErr = errors.New(canary)
			}
			p, err := New(Config{
				ControllerURL:   testControllerURL,
				ControllerID:    testControllerID,
				RootCAs:         x509.NewCertPool(),
				Identity:        id,
				IdentityStore:   store,
				ProtectedRecord: prot,
				Enroll:          enrollFn,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = p.PrepareUp(context.Background(), testControllerURL, testNetworkID, generateTestKeyBytes(t))
			if err == nil || strings.Contains(err.Error(), canary) {
				t.Fatalf("step %s leaked canary or succeeded: %v", step, err)
			}
		})
	}
}

func TestPrepareUp_EnrolledRejectsUnsupportedFormatVersion(t *testing.T) {
	id := newTestIdentity(t)
	for _, badVersion := range []int{0, identity.FormatVersion + 1} {
		for _, tc := range []struct {
			name      string
			cfgOrigin string
			override  string
		}{
			{name: "matching-config-no-override", cfgOrigin: testControllerURL, override: ""},
			{name: "empty-config-conflicting-override", cfgOrigin: "", override: "https://other.example"},
		} {
			store := &fakeIdentityStore{
				record: &identity.Record{
					Version:       badVersion,
					ControllerID:  testControllerID,
					ControllerURL: "https://controller.example:443",
					NetworkID:     testNetworkID,
					NodeID:        testNodeID,
					ClientOpID:    []byte("0123456789abcdef"),
				},
			}
			prot := &fakeProtectedRecord{store: store}
			p, err := New(Config{
				ControllerURL:   tc.cfgOrigin,
				ControllerID:    testControllerID,
				RootCAs:         x509.NewCertPool(),
				Identity:        id,
				IdentityStore:   store,
				ProtectedRecord: prot,
				Enroll: func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error) {
					t.Fatal("Enroll must not run on unsupported identity record version")
					return nil, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = p.PrepareUp(context.Background(), tc.override, testNetworkID, nil)
			if !errors.Is(err, ErrIdentityState) {
				t.Fatalf("version=%d (%s): got %v, want ErrIdentityState", badVersion, tc.name, err)
			}
			var coded interface{ LocalErrorCode() string }
			if !errors.As(err, &coded) || coded.LocalErrorCode() != "INTERNAL" {
				t.Fatalf("version=%d (%s): got code %v, want INTERNAL", badVersion, tc.name, err)
			}
			if prot.calls != 0 {
				t.Fatalf("Initialize called on unsupported identity record version %d", badVersion)
			}
		}
	}
}

func TestPrepareUp_LegacyAddresslessV1Compatibility(t *testing.T) {
	t.Run("enrolled-v1-uses-configured-origin", func(t *testing.T) {
		id := newTestIdentity(t)
		store := &fakeIdentityStore{
			record: &identity.Record{
				Version:      identity.FormatVersion,
				ControllerID: testControllerID,
				NetworkID:    testNetworkID,
				NodeID:       testNodeID,
				ClientOpID:   []byte("0123456789abcdef"),
			},
		}
		prot := &fakeProtectedRecord{store: store}
		p, err := New(Config{
			ControllerURL:   testControllerURL,
			ControllerID:    testControllerID,
			RootCAs:         x509.NewCertPool(),
			Identity:        id,
			IdentityStore:   store,
			ProtectedRecord: prot,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, nil); err != nil {
			t.Fatalf("legacy v1 enrolled record with matching configured origin failed: %v", err)
		}
		if store.record.ControllerURL != "" {
			t.Fatalf("legacy v1 record ControllerURL unexpectedly mutated: %q", store.record.ControllerURL)
		}
	})

	t.Run("enrolled-v1-missing-both-origins-fails-closed", func(t *testing.T) {
		id := newTestIdentity(t)
		store := &fakeIdentityStore{
			record: &identity.Record{
				Version:      identity.FormatVersion,
				ControllerID: testControllerID,
				NetworkID:    testNetworkID,
				NodeID:       testNodeID,
				ClientOpID:   []byte("0123456789abcdef"),
			},
		}
		prot := &fakeProtectedRecord{store: store}
		p, err := New(Config{
			ControllerID:    testControllerID,
			RootCAs:         x509.NewCertPool(),
			Identity:        id,
			IdentityStore:   store,
			ProtectedRecord: prot,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.PrepareUp(context.Background(), testControllerURL, testNetworkID, nil); !errors.Is(err, ErrIdentityState) {
			t.Fatalf("legacy v1 missing both origins = %v, want ErrIdentityState", err)
		}
	})

	t.Run("pending-v1-preserves-empty-url-when-completing", func(t *testing.T) {
		id := newTestIdentity(t)
		opID := []byte("0123456789abcdef")
		store := &fakeIdentityStore{
			pending: &identity.Pending{
				Version:      identity.FormatVersion,
				ControllerID: testControllerID,
				NetworkID:    testNetworkID,
				ClientOpID:   append([]byte(nil), opID...),
			},
		}
		prot := &fakeProtectedRecord{store: store}
		var enrolledURL string
		p, err := New(Config{
			ControllerURL:   testControllerURL,
			ControllerID:    testControllerID,
			RootCAs:         x509.NewCertPool(),
			Identity:        id,
			IdentityStore:   store,
			ProtectedRecord: prot,
			Enroll: func(_ context.Context, cfg control.EnrollmentConfig) (*controlv1.SelfNode, error) {
				enrolledURL = cfg.ControllerURL
				return &controlv1.SelfNode{NetworkId: cfg.NetworkID, NodeId: testNodeID}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.PrepareUp(context.Background(), "", testNetworkID, generateTestKeyBytes(t)); err != nil {
			t.Fatalf("legacy v1 pending completion failed: %v", err)
		}
		if enrolledURL != "https://controller.example:443" {
			t.Fatalf("enrolled against %q, want canonical configured origin", enrolledURL)
		}
		if store.record == nil || store.record.ControllerURL != "" {
			t.Fatalf("legacy v1 pending completion unexpectedly populated record ControllerURL: %+v", store.record)
		}
	})
}
