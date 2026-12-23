package control

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/zed378/zedhub/internal/agent/keys"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	"github.com/zed378/zedhub/internal/preauthkey"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/metadata"
)

// EnrollmentConfig supplies the complete ADR-032 redemption tuple. The caller
// preserves the keys, credential, network and explicit ClientOpID for ambiguous
// retries; this call does not decide or persist a pending-operation format.
type EnrollmentConfig struct {
	ControllerURL string
	RootCAs       *x509.CertPool
	Proxy         *ProxyConfig
	Identity      *keys.Identity
	PreAuthKey    preauthkey.Key
	ControllerID  string
	NetworkID     string
	ClientOpID    []byte
}

// String redacts enrollment credentials and private identity holders (AB-21).
func (EnrollmentConfig) String() string { return diag.Redacted }

// GoString redacts enrollment credentials in Go-syntax formatting (AB-21).
func (EnrollmentConfig) GoString() string { return diag.Redacted }

// Format covers every fmt verb, including invalid verbs (AB-21).
func (EnrollmentConfig) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, diag.Redacted) }

// MarshalText prevents serialization from exposing origins and retry IDs (AB-21).
func (EnrollmentConfig) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue prevents structured telemetry from inspecting credentials (AB-21).
func (EnrollmentConfig) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// Enroll performs exactly one bounded TLS 1.3 Connect/hello/ENROLL exchange and
// returns an independent, validated public SelfNode for completed identity
// persistence (ADR-101). No netmap is requested or authority retained; runtime
// must authenticate on its own stream (ADR-067). An ambiguous error is retried
// by the caller with the identical ADR-032 tuple and a fresh invocation.
func Enroll(ctx context.Context, cfg EnrollmentConfig) (*controlv1.SelfNode, error) {
	if ctx == nil {
		return nil, errors.New("agent enrollment: context required")
	}
	if cfg.RootCAs == nil {
		return nil, errors.New("agent enrollment: explicit CA pool required")
	}
	if len(cfg.ClientOpID) < controlproto.MinClientOpIDBytes || len(cfg.ClientOpID) > controlproto.MaxClientOpIDBytes {
		return nil, errors.New("agent enrollment: explicit client operation ID required within protocol bounds")
	}
	pub := cfg.Identity.PublicKeys()
	if pub.Machine == ([32]byte{}) || pub.Node == ([32]byte{}) {
		return nil, errors.New("agent enrollment: local identity required")
	}
	credential := cfg.PreAuthKey
	auth, err := NewEnrollAuthenticator(EnrollAuthenticatorConfig{
		Identity: cfg.Identity, PreAuthKey: credential,
		ControllerID: cfg.ControllerID, NetworkID: cfg.NetworkID,
		ClientOpID: cfg.ClientOpID, IncludeDiscoKey: true,
	})
	if err != nil {
		return nil, err
	}
	// AB-21: no reconnect loop or caller callback retains the credential.
	defer func() { auth.credential = preauthkey.Key{} }()
	client, err := newClient(ClientConfig{
		ControllerURL: cfg.ControllerURL, RootCAs: cfg.RootCAs,
		Proxy: cfg.Proxy, Authenticator: auth,
	}, false)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// ADR-046 initial value: a single 15 s budget also bounds dialing. Each
	// invocation owns and closes its connection; no worker goroutine is added.
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), controlproto.AuthHandshakeDeadline)
	defer cancel()
	conn, err := client.dialGRPCClient(ctx, nil)
	if err != nil {
		return nil, enrollmentError(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	stream, err := controlv1.NewControlServiceClient(conn).Connect(ctx)
	if err != nil {
		return nil, enrollmentError(ctx, err)
	}
	if _, err := client.runHandshakeSteps(ctx, stream); err != nil {
		return nil, enrollmentError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self := auth.EnrolledSelf()
	// P1-05 returns both allocated host addresses and an unexpired active
	// identity. The authenticator already checks node key, network and state.
	if self == nil || len(self.GetAddresses()) != 2 || self.GetNodeKeyExpiresUnixS() <= time.Now().Unix() {
		return nil, errors.New("agent enrollment: invalid committed identity validity or addresses")
	}
	return self, nil
}

func enrollmentError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sanitizeTransportError("agent enrollment", err)
}
