package control

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

var (
	// ErrRotateRefused reports a final refusal: the node or its key is no longer
	// valid, or the new keys are in use. The same request cannot succeed later.
	ErrRotateRefused = errors.New("agent key rotation: refused by the controller")
	// ErrRotateUnsupported reports a controller older than protocol 1.3.
	ErrRotateUnsupported = errors.New("agent key rotation: controller too old")
)

// RotateConfig holds one key change. Identity and Next share the machine key.
type RotateConfig struct {
	ControllerURL string
	RootCAs       *x509.CertPool
	Proxy         *ProxyConfig
	Identity      *keys.Identity
	Next          *keys.Identity
	ControllerID  string
	NetworkID     string
	NodeID        string
}

// String redacts identity holders and origins (AB-21).
func (RotateConfig) String() string { return diag.Redacted }

// GoString redacts identity holders in Go-syntax formatting (AB-21).
func (RotateConfig) GoString() string { return diag.Redacted }

// RotateNodeKey asks the controller to replace the node and disco keys by those
// of cfg.Next (ADR-208). Any error other than ErrRotateRefused and
// ErrRotateUnsupported leaves the result unknown; the caller repeats the call
// with the same keys, which the controller accepts without a second change.
func RotateNodeKey(ctx context.Context, cfg RotateConfig) (*controlv1.SelfNode, error) {
	if ctx == nil || cfg.RootCAs == nil || cfg.Identity == nil || cfg.Next == nil {
		return nil, errors.New("agent key rotation: incomplete configuration")
	}
	current, next := cfg.Identity.PublicKeys(), cfg.Next.PublicKeys()
	if current.Machine != next.Machine {
		return nil, errors.New("agent key rotation: machine key must not change")
	}
	req := &controlv1.RotateNodeKeyRequest{NewNodePublicKey: next.Node[:], NewDiscoPublicKey: next.Disco[:]}
	if err := controlproto.ValidateRotateNodeKeyRequest(req); err != nil {
		return nil, err
	}
	auth, err := NewMachineAuthenticator(MachineAuthenticatorConfig{
		Identity: cfg.Identity, ControllerID: cfg.ControllerID, NetworkID: cfg.NetworkID, NodeID: cfg.NodeID,
	})
	if err != nil {
		return nil, err
	}
	client, err := newClient(ClientConfig{
		ControllerURL: cfg.ControllerURL, RootCAs: cfg.RootCAs, Proxy: cfg.Proxy, Authenticator: auth,
	}, false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), controlproto.AuthHandshakeDeadline)
	defer cancel()
	conn, err := client.dialGRPCClient(ctx, nil)
	if err != nil {
		return nil, sanitizeTransportError("agent key rotation", err)
	}
	defer func() { _ = conn.Close() }()
	stream, err := controlv1.NewControlServiceClient(conn).Connect(ctx)
	if err != nil {
		return nil, sanitizeTransportError("agent key rotation", err)
	}
	version, err := client.runHandshakeSteps(ctx, stream)
	if err != nil {
		return nil, sanitizeTransportError("agent key rotation", err)
	}
	if version.Minor < 3 {
		return nil, ErrRotateUnsupported
	}
	if err := sendOrRecvErr(stream, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_RotateNodeKey{RotateNodeKey: req},
	}, "send key rotation"); err != nil {
		return nil, rotateError(err)
	}
	msg, err := stream.Recv()
	if err != nil {
		return nil, rotateError(err)
	}
	if err := controlproto.ValidateControllerMessageForVersion(msg, version.Minor); err != nil {
		zeroRelayTokenResponse(msg.GetRelayTokenResponse())
		return nil, sanitizeTransportError("agent key rotation", err)
	}
	self := msg.GetRotateNodeKeyResponse().GetSelf()
	if self == nil {
		zeroRelayTokenResponse(msg.GetRelayTokenResponse())
		return nil, errors.New("agent key rotation: unexpected answer")
	}
	if self.GetNodeId() != cfg.NodeID || self.GetNetworkId() != cfg.NetworkID ||
		self.GetLifecycleState() != controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE ||
		!bytes.Equal(self.GetNodePublicKey(), next.Node[:]) || self.GetNodeKeyExpiresUnixS() <= time.Now().Unix() {
		return nil, errors.New("agent key rotation: answer does not match the request")
	}
	return self, nil
}

func rotateError(err error) error {
	switch status.Code(err) {
	case codes.FailedPrecondition, codes.AlreadyExists, codes.InvalidArgument, codes.PermissionDenied:
		return ErrRotateRefused
	}
	return sanitizeTransportError("agent key rotation", err)
}
