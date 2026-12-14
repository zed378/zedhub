// Package enrollflow implements the P1-05/P1-10 enrollment preparation sequence
// behind runtime.UpPreparer (ADR-105, ADR-107, ADR-108).
package enrollflow

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const defaultClientOpIDBytes = 16

var (
	// ErrInvalidConfig reports missing or malformed preparer dependencies.
	ErrInvalidConfig = errors.New("agent enrollflow: invalid configuration")
	// ErrInvalidBinding reports a malformed controller URL or network UUID.
	ErrInvalidBinding = errors.New("agent enrollflow: invalid controller or network binding")
	// ErrControllerMismatch reports an up request targeting a different controller than configured.
	ErrControllerMismatch = errors.New("agent enrollflow: controller URL mismatch")
	// ErrNetworkMismatch reports an up request targeting a different network after enrollment (ADR-107).
	ErrNetworkMismatch = errors.New("agent enrollflow: network ID mismatch")
	// ErrNetworkRequired reports an initial enrollment attempt without a canonical network UUID (ADR-107).
	ErrNetworkRequired = errors.New("agent enrollflow: network ID required for initial enrollment")
	// ErrInvalidCredential reports a missing or syntactically invalid pre-auth credential.
	ErrInvalidCredential = errors.New("agent enrollflow: invalid or missing pre-auth credential")
	// ErrEnrollment reports a failed or invalid controller enrollment exchange (AB-01, AB-21).
	ErrEnrollment = errors.New("agent enrollflow: enrollment failed")
	// ErrIdentityState reports a corrupt, mismatched, or unreadable identity or pending file.
	ErrIdentityState = errors.New("agent enrollflow: enrollment identity state error")
	// ErrProtectedState reports a failure initializing the initial protected installation record (ADR-108).
	ErrProtectedState = errors.New("agent enrollflow: protected installation record error")
)

type codedError struct {
	sentinel error
	code     string
}

func (e codedError) Error() string          { return e.sentinel.Error() }
func (e codedError) Unwrap() error          { return e.sentinel }
func (e codedError) LocalErrorCode() string { return e.code }

// IdentityStore persists completed (ADR-101) and pending (ADR-105) enrollment
// bindings without ever storing pre-auth credentials.
type IdentityStore interface {
	Load(ctx context.Context, controllerID string) (*identity.Record, error)
	LoadPending(ctx context.Context, controllerID, networkID string) (*identity.Pending, error)
	SavePending(ctx context.Context, p identity.Pending) error
	Save(ctx context.Context, r identity.Record) error
	RemovePending(ctx context.Context, p identity.Pending) error
}

// ProtectedRecordInitializer creates the initial closed ADR-108 installation
// record after successful enrollment and before identity publication.
type ProtectedRecordInitializer interface {
	Initialize(expected state.ExpectedBinding, enrolled bool) error
}

// EnrollFunc executes one bounded P1-05 enrollment exchange.
type EnrollFunc func(context.Context, control.EnrollmentConfig) (*controlv1.SelfNode, error)

// Config supplies validated trust, identity, and persistence dependencies for
// enrollment preparation.
type Config struct {
	ControllerURL   string
	ControllerID    string
	RootCAs         *x509.CertPool
	Proxy           *control.ProxyConfig
	Identity        *keys.Identity
	IdentityStore   IdentityStore
	ProtectedRecord ProtectedRecordInitializer
	Enroll          EnrollFunc
	NewClientOpID   func() ([]byte, error)
}

// String redacts preparer configuration in ordinary formatting (AB-21).
func (Config) String() string { return diag.Redacted }

// GoString redacts preparer configuration in Go-syntax formatting (AB-21).
func (Config) GoString() string { return diag.Redacted }

// Format redacts preparer configuration across all fmt verbs (AB-21).
func (Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// MarshalText redacts preparer configuration in text serialization (AB-21).
func (Config) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts preparer configuration in slog output (AB-21).
func (Config) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// Preparer implements runtime.UpPreparer for P1-05/P1-10 enrollment and retry
// recovery (ADR-105, ADR-107, ADR-108).
type Preparer struct {
	controllerOrigin string
	controllerID     string
	rootCAs          *x509.CertPool
	proxy            *control.ProxyConfig
	identity         *keys.Identity
	identityStore    IdentityStore
	protectedRecord  ProtectedRecordInitializer
	enroll           EnrollFunc
	newClientOpID    func() ([]byte, error)
	operation        chan struct{}
}

// String redacts preparer state in ordinary formatting (AB-21).
func (*Preparer) String() string { return diag.Redacted }

// GoString redacts preparer state in Go-syntax formatting (AB-21).
func (*Preparer) GoString() string { return diag.Redacted }

// Format redacts preparer state across all fmt verbs (AB-21).
func (*Preparer) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// MarshalText redacts preparer state in text serialization (AB-21).
func (*Preparer) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts preparer state in slog output (AB-21).
func (*Preparer) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// New validates dependencies and constructs an enrollment Preparer.
func New(cfg Config) (*Preparer, error) {
	origin := ""
	if cfg.ControllerURL != "" {
		ep, err := control.ParseControllerURL(cfg.ControllerURL)
		if err != nil {
			return nil, codedError{sentinel: ErrInvalidConfig, code: "INVALID_ARGUMENT"}
		}
		origin = ep.Origin
	}
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, codedError{sentinel: ErrInvalidConfig, code: "INVALID_ARGUMENT"}
	}
	if cfg.RootCAs == nil || cfg.Identity == nil || cfg.IdentityStore == nil || cfg.ProtectedRecord == nil {
		return nil, codedError{sentinel: ErrInvalidConfig, code: "INTERNAL"}
	}
	pub := cfg.Identity.PublicKeys()
	if pub.Machine == ([32]byte{}) || pub.Node == ([32]byte{}) {
		return nil, codedError{sentinel: ErrInvalidConfig, code: "INTERNAL"}
	}
	enrollFn := cfg.Enroll
	if enrollFn == nil {
		enrollFn = control.Enroll
	}
	opIDFn := cfg.NewClientOpID
	if opIDFn == nil {
		opIDFn = defaultNewClientOpID
	}
	return &Preparer{
		controllerOrigin: origin,
		controllerID:     cfg.ControllerID,
		rootCAs:          cfg.RootCAs.Clone(),
		proxy:            cfg.Proxy,
		identity:         cfg.Identity,
		identityStore:    cfg.IdentityStore,
		protectedRecord:  cfg.ProtectedRecord,
		enroll:           enrollFn,
		newClientOpID:    opIDFn,
		operation:        make(chan struct{}, 1),
	}, nil
}

// PrepareUp validates controller and network bindings, enrolls the node when
// identity.json is absent using an ADR-105 pending binding, initializes the
// ADR-108 protected record, saves identity.json, and removes the pending file.
// The borrowed preAuthKey buffer is always cleared before returning (AB-21).
func (p *Preparer) PrepareUp(ctx context.Context, controllerURL, networkID string, preAuthKey []byte) error {
	defer clear(preAuthKey)

	if p == nil || ctx == nil {
		return codedError{sentinel: ErrInvalidConfig, code: "INTERNAL"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if controllerURL != "" {
		ep, err := control.ParseControllerURL(controllerURL)
		if err != nil {
			return codedError{sentinel: ErrInvalidBinding, code: "INVALID_ARGUMENT"}
		}
		if p.controllerOrigin != "" && ep.Origin != p.controllerOrigin {
			return codedError{sentinel: ErrControllerMismatch, code: "INVALID_ARGUMENT"}
		}
		controllerURL = ep.Origin
	}
	if networkID != "" {
		if err := controlproto.ValidateCanonicalUUID(networkID); err != nil {
			return codedError{sentinel: ErrInvalidBinding, code: "INVALID_ARGUMENT"}
		}
	}

	// ADR-105/117: own the pending-to-identity publication sequence, while
	// queued callers can cancel and clear their credentials (ADR-098, AB-21).
	select {
	case p.operation <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.operation }()

	if err := ctx.Err(); err != nil {
		return err
	}
	rec, err := p.identityStore.Load(ctx, p.controllerID)
	if err == nil {
		// Validate stored format version and record invariants before endpoint resolution
		// so corrupt or unsupported-version state fails closed as ErrIdentityState.
		if !validIdentityRecord(rec, p.controllerID) {
			return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		if rec.ControllerURL == "" && p.controllerOrigin == "" {
			return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		if _, err := ResolveControllerURL(p.controllerOrigin, rec.ControllerURL, controllerURL); err != nil {
			return err
		}
		return p.finishEnrolled(ctx, rec, networkID)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !errors.Is(err, identity.ErrMissing) {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}

	if networkID == "" {
		return codedError{sentinel: ErrNetworkRequired, code: "INVALID_ARGUMENT"}
	}
	if len(preAuthKey) == 0 {
		return codedError{sentinel: ErrInvalidCredential, code: "NOT_ENROLLED"}
	}
	if len(preAuthKey) > controlproto.MaxPreAuthKeyWireBytes {
		return codedError{sentinel: ErrInvalidCredential, code: "INVALID_ARGUMENT"}
	}
	key, err := preauthkey.Parse(string(preAuthKey))
	if err != nil {
		return codedError{sentinel: ErrInvalidCredential, code: "INVALID_ARGUMENT"}
	}
	defer func() {
		key = preauthkey.Key{}
	}()

	pending, err := p.loadOrCreatePending(ctx, networkID, controllerURL)
	if err != nil {
		return err
	}
	origin, err := ResolveControllerURL(p.controllerOrigin, pending.ControllerURL, controllerURL)
	if err != nil {
		return err
	}
	if err := p.identityStore.SavePending(ctx, pending); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	self, err := p.enroll(ctx, control.EnrollmentConfig{
		ControllerURL: origin,
		RootCAs:       p.rootCAs.Clone(),
		Proxy:         p.proxy,
		Identity:      p.identity,
		PreAuthKey:    key,
		ControllerID:  p.controllerID,
		NetworkID:     networkID,
		ClientOpID:    append([]byte(nil), pending.ClientOpID...),
	})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// AB-21: never wrap raw enrollment errors that may contain credential bytes.
		return codedError{sentinel: ErrEnrollment, code: "ENROLLMENT_FAILED"}
	}
	pub := p.identity.PublicKeys()
	if !validEnrolledSelf(self, networkID, pub.Node) {
		return codedError{sentinel: ErrEnrollment, code: "ENROLLMENT_FAILED"}
	}

	// ADR-108: create the initial zero-floor protected record before saving
	// identity.json; enrolled=false preserves an existing retry record without
	// ever resetting an already-enrolled floor.
	binding := state.ExpectedBinding{
		NetworkID:        networkID,
		RecipientNodeID:  self.GetNodeId(),
		MachinePublicKey: pub.Machine,
		NodePublicKey:    pub.Node,
		ControllerOrigin: origin,
	}
	if err := p.protectedRecord.Initialize(binding, false); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrProtectedState, code: "INTERNAL"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	completed := identity.Record{
		Version:       identity.FormatVersion,
		ControllerID:  p.controllerID,
		ControllerURL: pending.ControllerURL,
		NetworkID:     networkID,
		NodeID:        self.GetNodeId(),
		ClientOpID:    append([]byte(nil), pending.ClientOpID...),
	}
	if err := p.identityStore.Save(ctx, completed); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if err := p.identityStore.RemovePending(ctx, pending); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	return nil
}

func (p *Preparer) finishEnrolled(ctx context.Context, rec *identity.Record, networkID string) error {
	if !validIdentityRecord(rec, p.controllerID) {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if networkID != "" && networkID != rec.NetworkID {
		return codedError{sentinel: ErrNetworkMismatch, code: "INVALID_ARGUMENT"}
	}
	pending, err := p.identityStore.LoadPending(ctx, p.controllerID, rec.NetworkID)
	if errors.Is(err, identity.ErrMissing) {
		return nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if !pendingMatchesRecord(*pending, *rec) {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	if err := p.identityStore.RemovePending(ctx, *pending); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	return nil
}

func (p *Preparer) loadOrCreatePending(ctx context.Context, networkID, requested string) (identity.Pending, error) {
	existing, err := p.identityStore.LoadPending(ctx, p.controllerID, networkID)
	if err == nil {
		if existing == nil || existing.Version != identity.FormatVersion ||
			existing.ControllerID != p.controllerID || existing.NetworkID != networkID ||
			len(existing.ClientOpID) < controlproto.MinClientOpIDBytes ||
			len(existing.ClientOpID) > controlproto.MaxClientOpIDBytes {
			return identity.Pending{}, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		if existing.ControllerURL == "" && p.controllerOrigin == "" {
			return identity.Pending{}, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		if _, err := ResolveControllerURL(p.controllerOrigin, existing.ControllerURL, requested); err != nil {
			return identity.Pending{}, err
		}
		return identity.Pending{
			Version:       existing.Version,
			ControllerID:  existing.ControllerID,
			ControllerURL: existing.ControllerURL,
			NetworkID:     existing.NetworkID,
			ClientOpID:    append([]byte(nil), existing.ClientOpID...),
		}, nil
	}
	if ctx.Err() != nil {
		return identity.Pending{}, ctx.Err()
	}
	if !errors.Is(err, identity.ErrMissing) {
		return identity.Pending{}, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	origin, err := ResolveControllerURL(p.controllerOrigin, "", requested)
	if err != nil {
		return identity.Pending{}, err
	}
	opID, err := p.newClientOpID()
	if err != nil || len(opID) < controlproto.MinClientOpIDBytes || len(opID) > controlproto.MaxClientOpIDBytes {
		return identity.Pending{}, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	return identity.Pending{
		Version:       identity.FormatVersion,
		ControllerID:  p.controllerID,
		ControllerURL: origin,
		NetworkID:     networkID,
		ClientOpID:    append([]byte(nil), opID...),
	}, nil
}

func validIdentityRecord(rec *identity.Record, controllerID string) bool {
	return rec != nil &&
		rec.Version == identity.FormatVersion &&
		rec.ControllerID == controllerID &&
		controlproto.ValidateCanonicalUUID(rec.NetworkID) == nil &&
		controlproto.ValidateCanonicalUUID(rec.NodeID) == nil &&
		len(rec.ClientOpID) >= controlproto.MinClientOpIDBytes &&
		len(rec.ClientOpID) <= controlproto.MaxClientOpIDBytes
}

func pendingMatchesRecord(p identity.Pending, r identity.Record) bool {
	return p.Version == r.Version &&
		p.ControllerID == r.ControllerID &&
		p.ControllerURL == r.ControllerURL &&
		p.NetworkID == r.NetworkID &&
		bytes.Equal(p.ClientOpID, r.ClientOpID)
}

func validEnrolledSelf(self *controlv1.SelfNode, networkID string, nodePub [32]byte) bool {
	if self == nil || self.GetNetworkId() != networkID {
		return false
	}
	if controlproto.ValidateCanonicalUUID(self.GetNodeId()) != nil {
		return false
	}
	if len(self.GetNodePublicKey()) != 0 && !bytes.Equal(self.GetNodePublicKey(), nodePub[:]) {
		return false
	}
	return true
}

func defaultNewClientOpID() ([]byte, error) {
	id := make([]byte, defaultClientOpIDBytes)
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return nil, ErrIdentityState
	}
	return id, nil
}
