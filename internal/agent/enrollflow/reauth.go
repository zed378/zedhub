package enrollflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/agent/identity"
	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/agent/localapi"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// KeyStager keeps the next key pair until the controller has accepted it.
type KeyStager interface {
	// Staged reports whether a pair is waiting.
	Staged() (bool, error)
	// Stage returns the waiting pair, or makes and stores a new one.
	Stage() (*keys.Identity, error)
	// Discard deletes a waiting pair that the controller can no longer accept.
	Discard() error
}

// RotateFunc executes one key change without a new login.
type RotateFunc func(context.Context, control.RotateConfig) (*controlv1.SelfNode, error)

// Reauth offers the staged keys of an enrolled node to the controller and
// returns the accepted node key, which can already be in use. The caller then
// puts the staged pair into use. After an error the pair stays, because the
// controller may have accepted it without the answer reaching this host
// (ADR-208).
func (p *Preparer) Reauth(ctx context.Context, req localapi.ReauthRequest) ([32]byte, error) {
	var none [32]byte
	if p == nil || ctx == nil || p.stager == nil {
		return none, codedError{sentinel: ErrInvalidConfig, code: "INTERNAL"}
	}
	if !req.Valid() {
		return none, codedError{sentinel: ErrInvalidCredential, code: "INVALID_ARGUMENT"}
	}
	var credential preauthkey.Key
	if req.PreauthKey != "" {
		var err error
		if credential, err = preauthkey.Parse(req.PreauthKey); err != nil {
			return none, codedError{sentinel: ErrInvalidCredential, code: "INVALID_ARGUMENT"}
		}
		defer func() { credential = preauthkey.Key{} }()
	}
	select {
	case p.operation <- struct{}{}:
	case <-ctx.Done():
		return none, ctx.Err()
	}
	defer func() { <-p.operation }()

	rec, err := p.identityStore.Load(ctx, p.controllerID)
	if ctx.Err() != nil {
		return none, ctx.Err()
	}
	if errors.Is(err, identity.ErrMissing) {
		return none, codedError{sentinel: ErrIdentityState, code: "NOT_ENROLLED"}
	}
	if err != nil || !validIdentityRecord(rec, p.controllerID) {
		return none, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	origin, err := ResolveControllerURL(p.controllerOrigin, rec.ControllerURL, "")
	if err != nil {
		return none, err
	}
	if req.Login && !req.NewCode {
		// The netmap can bring the new key before the next question of a waiting
		// client. Then no pair waits any more, and the login has succeeded.
		staged, err := p.stager.Staged()
		if err != nil {
			return none, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		if !staged {
			return p.identity.PublicKeys().Node, nil
		}
	}
	next, err := p.stager.Stage()
	if err != nil || next.PublicKeys().Machine != p.identity.PublicKeys().Machine {
		return none, codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	nodeKey := next.PublicKeys().Node

	var self *controlv1.SelfNode
	if req.RotateOnly {
		self, err = p.rotate(ctx, control.RotateConfig{
			ControllerURL: origin, RootCAs: p.rootCAs.Clone(), Proxy: p.proxy,
			Identity: p.identity, Next: next,
			ControllerID: p.controllerID, NetworkID: rec.NetworkID, NodeID: rec.NodeID,
		})
	} else {
		self, err = p.enroll(ctx, control.EnrollmentConfig{
			ControllerURL: origin, RootCAs: p.rootCAs.Clone(), Proxy: p.proxy,
			Identity: next, PreAuthKey: credential, Login: req.Login, NewCode: req.NewCode,
			ControllerID: p.controllerID, NetworkID: rec.NetworkID,
			ClientOpID: reauthOperationID(nodeKey, req.Login),
		})
	}
	if err != nil {
		return none, p.reauthError(ctx, req, err)
	}
	// The controller made a new node if an administrator removed this one. Its
	// ID and addresses are not ours, so this host must be enrolled again.
	if !validEnrolledSelf(self, rec.NetworkID, nodeKey) || self.GetNodeId() != rec.NodeID ||
		!bytes.Equal(self.GetNodePublicKey(), nodeKey[:]) {
		return none, codedError{sentinel: ErrEnrollment, code: "ENROLLMENT_FAILED"}
	}
	return nodeKey, nil
}

// reauthOperationID gives the same operation the same ID after a restart
// without another file: the staged keys name it (ADR-032).
func reauthOperationID(nodeKey [32]byte, login bool) []byte {
	label := "zedhub-reauth-key-v1:"
	if login {
		label = "zedhub-reauth-login-v1:"
	}
	sum := sha256.Sum256(append([]byte(label), nodeKey[:]...))
	return sum[:defaultClientOpIDBytes]
}

func (p *Preparer) reauthError(ctx context.Context, req localapi.ReauthRequest, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var pending *control.PendingError
	switch {
	case errors.As(err, &pending):
		if pending.State == controlv1.EnrollPendingState_ENROLL_PENDING_STATE_REJECTED && p.stager.Discard() != nil {
			return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
		}
		return p.pendingAnswer(pending)
	case errors.Is(err, control.ErrControllerTooOld):
		return codedError{sentinel: control.ErrControllerTooOld, code: "UNIMPLEMENTED"}
	case errors.Is(err, control.ErrRotateUnsupported):
		return codedError{sentinel: control.ErrRotateUnsupported, code: "UNIMPLEMENTED"}
	case errors.Is(err, control.ErrEnrollBusy):
		return codedError{sentinel: control.ErrEnrollBusy, code: "BUSY"}
	case control.AttemptCategory(err) == "dial_failed":
		return codedError{sentinel: ErrEnrollment, code: "CONTROLLER_UNREACHABLE"}
	}
	// A login with these keys was approved, but the key ended before this host
	// used it. Only a new pair can log in again.
	if req.Login && status.Code(err) == codes.FailedPrecondition && p.stager.Discard() != nil {
		return codedError{sentinel: ErrIdentityState, code: "INTERNAL"}
	}
	// AB-21: never wrap raw errors that may contain credential bytes.
	return codedError{sentinel: ErrEnrollment, code: "ENROLLMENT_FAILED"}
}
