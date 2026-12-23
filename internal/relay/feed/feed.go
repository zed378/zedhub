// Package feed implements the relay side of the zedhub.relay.v1 state feed
// (P2-04, ADR-166). It fetches signed-token verification keys, compromised key
// IDs, and node revocation cutoffs from the controller over TLS 1.3 gRPC only.
package feed

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	"github.com/zed378/zedhub/internal/relaytoken"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	// DefaultExchangeDeadline bounds one complete FetchState exchange (P2-04 §13.8, initial value).
	DefaultExchangeDeadline = 10 * time.Second
	// FetchInterval is the nominal interval between successful fetches (ADR-166, §13.8, initial value).
	FetchInterval = 30 * time.Second
	// FetchJitterMax is 10 percent of FetchInterval (at most ±3 s).
	FetchJitterMax = FetchInterval / 10
	// BackoffInitial is the delay after the first failed fetch (initial value).
	BackoffInitial = 1 * time.Second
	// BackoffMax caps failure backoff so retries never wait longer than 30 s (initial value).
	BackoffMax = 30 * time.Second

	// FetchStateOK reports a fetch that the verifier accepted.
	FetchStateOK = "none"

	redactedText = "[REDACTED]"
)

// Fixed sentinel errors omit addresses, URLs, IDs, keys, and raw server text (AB-21).
var (
	ErrInvalidConfig    = errors.New("relay feed: invalid configuration")
	ErrAlreadyRunning   = errors.New("relay feed: client already running")
	ErrExchangeFailed   = errors.New("relay feed: exchange failed")
	ErrTLSPolicy        = errors.New("relay feed: tls 1.3 with http/2 required")
	ErrChallengeInvalid = errors.New("relay feed: challenge rejected")
	ErrStateInvalid     = errors.New("relay feed: state rejected")
	ErrMessageTooLarge  = errors.New("relay feed: message exceeds size limit")
	ErrUnauthenticated  = errors.New("relay feed: authentication refused")
)

// Signer signs only the canonical relay state feed challenge transcript (ADR-166).
// internal/relay/identity.Identity satisfies this interface directly.
type Signer interface {
	Sign(relayproto.ChallengeTranscriptParams) ([relayproto.SignatureSize]byte, error)
}

// Config configures a relay state feed Client.
type Config struct {
	RelayID          string
	ControllerID     string
	ControllerURL    string
	RootCAs          *x509.CertPool
	Signer           Signer
	Verifier         *relaytoken.Verifier
	Codec            encoding.CodecV2
	ExchangeDeadline time.Duration

	// Optional hooks for testing and sanitized observability (AB-21).
	Now         func() time.Time
	Wait        func(ctx context.Context, d time.Duration) error
	OnClockSkew func()
	// OnFetchState is called from Run when the outcome of a fetch differs from
	// the previous one: FetchStateOK, or a fixed failure category.
	OnFetchState func(category string)
	// OnStateUpdate is called after the Verifier accepted a fetched state, so
	// that open pairs are checked against it at once (ADR-166). It must not block.
	OnStateUpdate func()
}

// Client performs one FetchState exchange at a time over TLS 1.3 gRPC and
// updates its relaytoken.Verifier. State freshness (5 min, monotonic) is
// enforced solely by relaytoken.Verifier.
type Client struct {
	cfg      Config
	endpoint *control.ControllerEndpoint
	tlsCfg   *tls.Config

	mu              sync.Mutex
	running         bool
	clockSkewActive bool
}

// NewClient validates cfg and returns a fail-closed relay state feed Client.
func NewClient(cfg Config) (*Client, error) {
	ep, err := control.ParseControllerURL(cfg.ControllerURL)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	if err := controlproto.ValidateCanonicalUUID(cfg.RelayID); err != nil {
		return nil, ErrInvalidConfig
	}
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, relayproto.MaxControllerIDBytes); err != nil {
		return nil, ErrInvalidConfig
	}
	if cfg.Signer == nil || cfg.Verifier == nil || cfg.Codec == nil {
		return nil, ErrInvalidConfig
	}
	if cfg.ExchangeDeadline <= 0 {
		cfg.ExchangeDeadline = DefaultExchangeDeadline
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RootCAs != nil {
		// Clone caller pool so later external mutations cannot alter trust roots.
		cfg.RootCAs = cfg.RootCAs.Clone()
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		ServerName:         ep.Host,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: false,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != "h2" {
				return ErrTLSPolicy
			}
			return nil
		},
	}

	return &Client{
		cfg:      cfg,
		endpoint: ep,
		tlsCfg:   tlsCfg,
	}, nil
}

// String redacts endpoints, IDs, and signers from ordinary formatting (AB-21).
func (*Client) String() string { return redactedText }

// GoString redacts the client from Go-syntax formatting (AB-21).
func (*Client) GoString() string { return redactedText }

// Format redacts the client for every fmt verb (AB-21).
func (*Client) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redactedText) }

// LogValue redacts the client when passed to slog (AB-21).
func (*Client) LogValue() slog.Value { return slog.StringValue(redactedText) }

func (c *Client) acquireOwnership() (func(), error) {
	if c == nil {
		return nil, ErrInvalidConfig
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil, ErrAlreadyRunning
	}
	c.running = true
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			c.running = false
			c.mu.Unlock()
		})
	}, nil
}

// FetchOnce performs a single FetchState exchange within ExchangeDeadline.
func (c *Client) FetchOnce(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	release, err := c.acquireOwnership()
	if err != nil {
		return err
	}
	defer release()
	return c.fetchOnce(ctx)
}

// Run fetches immediately, then every 30 s with at most 10 percent jitter.
// After a failure it backs off starting at 1 s and capped at 30 s. It runs one
// exchange at a time and joins all goroutines before returning.
func (c *Client) Run(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidConfig
	}
	release, err := c.acquireOwnership()
	if err != nil {
		return err
	}
	defer release()

	failures := 0
	lastState := ""
	report := func(state string) {
		if state == lastState {
			return
		}
		lastState = state
		if c.cfg.OnFetchState != nil {
			c.cfg.OnFetchState(state)
		}
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := c.fetchOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var delay time.Duration
		if err == nil {
			failures = 0
			report(FetchStateOK)
			delay = nextFetchInterval()
		} else {
			report(errorCategory(err))
			delay = nextBackoff(failures)
			failures++
		}
		if waitErr := c.wait(ctx, delay); waitErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return waitErr
		}
	}
}

func (c *Client) wait(ctx context.Context, d time.Duration) error {
	if c.cfg.Wait != nil {
		return c.cfg.Wait(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) fetchOnce(ctx context.Context) error {
	exCtx, cancelEx := context.WithTimeout(ctx, c.cfg.ExchangeDeadline)
	defer cancelEx()

	// Strip caller metadata so accidental headers never leave the relay (AB-21).
	cleanCtx := metadata.NewOutgoingContext(exCtx, nil)

	conn, err := c.dialGRPCClient(cleanCtx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	streamCtx, cancelStream := context.WithCancel(cleanCtx)
	defer cancelStream()

	client := relayv1.NewRelayControlServiceClient(conn)
	stream, err := client.FetchState(streamCtx)
	if err != nil {
		return sanitizeRPCError(err)
	}

	type exchangeResult struct {
		controllerTimeUnixS int64
		err                 error
	}
	done := make(chan exchangeResult, 1)
	go func() {
		ctrlTime, exErr := c.runExchange(streamCtx, stream)
		done <- exchangeResult{controllerTimeUnixS: ctrlTime, err: exErr}
	}()

	var res exchangeResult
	select {
	case <-exCtx.Done():
		// Cancel releases any blocked Send/Recv; join before CloseSend so gRPC
		// never observes concurrent Send and CloseSend (AB-05).
		cancelStream()
		<-done
		_ = stream.CloseSend()
		return exCtx.Err()
	case res = <-done:
	}

	if res.err != nil {
		cancelStream()
		_ = stream.CloseSend()
		return res.err
	}

	c.updateClockSkew(res.controllerTimeUnixS)
	return nil
}

func (c *Client) runExchange(
	ctx context.Context,
	stream grpc.BidiStreamingClient[relayv1.FetchStateRequest, relayv1.FetchStateResponse],
) (int64, error) {
	hello := &relayv1.RelayHello{
		RelayId:      c.cfg.RelayID,
		MinimumMajor: relayproto.SupportedProtocolMajor,
		MaximumMajor: relayproto.SupportedProtocolMajor,
		MinimumMinor: relayproto.SupportedProtocolMinorMin,
		MaximumMinor: relayproto.SupportedProtocolMinorMax,
	}
	if err := sendOrRecvErr(stream, &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Hello{Hello: hello},
	}); err != nil {
		return 0, err
	}

	chalResp, err := stream.Recv()
	if err != nil {
		return 0, sanitizeRPCError(err)
	}
	if chalResp == nil || chalResp.GetState() != nil || chalResp.GetChallenge() == nil {
		return 0, ErrChallengeInvalid
	}
	if proto.Size(chalResp) > relayproto.MaxChallengeMessageBytes {
		return 0, ErrMessageTooLarge
	}
	ch := chalResp.GetChallenge()
	if err := relayproto.ValidateRelayChallenge(ch); err != nil {
		return 0, ErrChallengeInvalid
	}
	if ch.ControllerId != c.cfg.ControllerID {
		return 0, ErrChallengeInvalid
	}
	selectedVer, err := relayproto.ValidateVersionSelection(hello, ch)
	if err != nil {
		return 0, ErrChallengeInvalid
	}

	var nonce [relayproto.NonceSize]byte
	copy(nonce[:], ch.Nonce)
	sig, err := c.cfg.Signer.Sign(relayproto.ChallengeTranscriptParams{
		ControllerID:  c.cfg.ControllerID,
		RelayID:       c.cfg.RelayID,
		Nonce:         nonce,
		SelectedMajor: selectedVer.Major,
		SelectedMinor: selectedVer.Minor,
	})
	if err != nil {
		return 0, ErrExchangeFailed
	}

	if err := sendOrRecvErr(stream, &relayv1.FetchStateRequest{
		Payload: &relayv1.FetchStateRequest_Proof{
			Proof: &relayv1.RelayProof{Signature: sig[:]},
		},
	}); err != nil {
		return 0, err
	}
	if err := stream.CloseSend(); err != nil {
		return 0, sanitizeRPCError(err)
	}

	stateResp, err := stream.Recv()
	if err != nil {
		return 0, sanitizeRPCError(err)
	}
	if stateResp == nil || stateResp.GetChallenge() != nil || stateResp.GetState() == nil {
		return 0, ErrStateInvalid
	}
	if proto.Size(stateResp) > relayproto.MaxStateMessageBytes {
		return 0, ErrMessageTooLarge
	}
	st := stateResp.GetState()
	if err := relayproto.ValidateRelayState(st); err != nil {
		if errors.Is(err, relayproto.ErrMessageTooLarge) {
			return 0, ErrMessageTooLarge
		}
		return 0, ErrStateInvalid
	}
	tokenState, err := relayproto.ToRelayTokenState(st, c.cfg.RelayID, c.cfg.ControllerID)
	if err != nil {
		return 0, ErrStateInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// Verifier enforces monotonic 5 min freshness and refuses lower revisions
	// without disturbing the previously accepted state (ADR-166).
	if err := c.cfg.Verifier.SetState(tokenState); err != nil {
		return 0, ErrStateInvalid
	}
	if c.cfg.OnStateUpdate != nil {
		c.cfg.OnStateUpdate()
	}
	return st.ControllerTimeUnixS, nil
}

func sendOrRecvErr(
	stream grpc.BidiStreamingClient[relayv1.FetchStateRequest, relayv1.FetchStateResponse],
	msg *relayv1.FetchStateRequest,
) error {
	if err := stream.Send(msg); err != nil {
		if errors.Is(err, io.EOF) {
			if _, recvErr := stream.Recv(); recvErr != nil && !errors.Is(recvErr, io.EOF) {
				return sanitizeRPCError(recvErr)
			}
		}
		return sanitizeRPCError(err)
	}
	return nil
}

func (c *Client) updateClockSkew(controllerTimeUnixS int64) {
	skewed := clockSkewExceeded(controllerTimeUnixS, c.cfg.Now().UTC().Unix())
	c.mu.Lock()
	wasSkewed := c.clockSkewActive
	c.clockSkewActive = skewed
	c.mu.Unlock()
	if skewed && !wasSkewed && c.cfg.OnClockSkew != nil {
		c.cfg.OnClockSkew()
	}
}

func clockSkewExceeded(controllerUnixS, relayUnixS int64) bool {
	var diff uint64
	if controllerUnixS >= relayUnixS {
		diff = uint64(controllerUnixS) - uint64(relayUnixS) // #nosec G115 -- non-negative difference by branch
	} else {
		diff = uint64(relayUnixS) - uint64(controllerUnixS) // #nosec G115 -- non-negative difference by branch
	}
	return diff > uint64(relaytoken.MaxClockSkewSeconds)
}

func nextFetchInterval() time.Duration {
	// Uniform jitter in [-FetchJitterMax, +FetchJitterMax] (±10% of 30 s).
	span := int64(2*FetchJitterMax) + 1
	n, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return FetchInterval
	}
	return FetchInterval - FetchJitterMax + time.Duration(n.Int64())
}

func nextBackoff(failures int) time.Duration {
	if failures < 0 {
		failures = 0
	}
	shift := failures
	if shift > 5 {
		shift = 5
	}
	d := BackoffInitial << shift
	if d > BackoffMax {
		return BackoffMax
	}
	return d
}

func sanitizeRPCError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if isTypedTLSError(err) {
		return ErrTLSPolicy
	}
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.Canceled:
			return context.Canceled
		case codes.DeadlineExceeded:
			return context.DeadlineExceeded
		case codes.ResourceExhausted:
			return ErrMessageTooLarge
		case codes.Unauthenticated, codes.PermissionDenied:
			return ErrUnauthenticated
		}
	}
	return ErrExchangeFailed
}

func errorCategory(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, ErrTLSPolicy):
		return "tls"
	case errors.Is(err, ErrMessageTooLarge):
		return "oversized"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrChallengeInvalid):
		return "challenge"
	case errors.Is(err, ErrStateInvalid):
		return "state"
	default:
		return "failure"
	}
}

func isTypedTLSError(err error) bool {
	if errors.Is(err, ErrTLSPolicy) {
		return true
	}
	var alert *net.OpError
	if errors.As(err, &alert) && (alert.Op == "remote error" || alert.Op == "local error") {
		return true
	}
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	var record tls.RecordHeaderError
	return errors.As(err, &verification) ||
		errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostname) ||
		errors.As(err, &invalidCertificate) ||
		errors.As(err, &record)
}

type dialErrorBox struct {
	mu  sync.Mutex
	err error
}

func (b *dialErrorBox) record(err error) {
	b.mu.Lock()
	if b.err == nil {
		b.err = err
	}
	b.mu.Unlock()
}

func (b *dialErrorBox) get() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

type captureHandshakeCreds struct {
	credentials.TransportCredentials
	box *dialErrorBox
}

func (c captureHandshakeCreds) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, rawConn)
	if isTypedTLSError(err) {
		c.box.record(ErrTLSPolicy)
	}
	return conn, info, err
}

func (c captureHandshakeCreds) Clone() credentials.TransportCredentials {
	return captureHandshakeCreds{c.TransportCredentials.Clone(), c.box}
}

func (c *Client) dialGRPCClient(ctx context.Context) (*grpc.ClientConn, error) {
	target := c.endpoint.Authority()
	dialErrs := &dialErrorBox{}
	dialer := func(dialCtx context.Context, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: c.cfg.ExchangeDeadline}
		return d.DialContext(dialCtx, "tcp", addr)
	}

	cc, err := grpc.NewClient(
		"passthrough:///"+target,
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(captureHandshakeCreds{credentials.NewTLS(c.tlsCfg), dialErrs}),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(c.cfg.Codec),
			grpc.MaxCallRecvMsgSize(relayproto.MaxStateMessageBytes),
			grpc.MaxCallSendMsgSize(relayproto.MaxHelloMessageBytes),
		),
	)
	if err != nil {
		return nil, ErrExchangeFailed
	}

	cc.Connect()
	for {
		st := cc.GetState()
		if st == connectivity.Ready {
			return cc, nil
		}
		if st == connectivity.TransientFailure || st == connectivity.Shutdown {
			_ = cc.Close()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := dialErrs.get(); err != nil {
				return nil, err
			}
			return nil, ErrExchangeFailed
		}
		if !cc.WaitForStateChange(ctx, st) {
			_ = cc.Close()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, ErrExchangeFailed
		}
	}
}
