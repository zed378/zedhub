package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/bypass"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/diag"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Authenticator is the P1-07 / P1-05 client authentication seam. Client fails closed if nil.
type Authenticator interface {
	PrepareChallenge(ctx context.Context, selectedVer controlproto.ProtocolVersion) (*controlv1.IssueMachineChallengeRequest, error)
	SignChallenge(ctx context.Context, selectedVer controlproto.ProtocolVersion, ch *controlv1.MachineChallenge) (*controlv1.AgentMessage, error)
	OnAuthenticated(ctx context.Context, authMsg *controlv1.ControllerMessage) error
}

// NetmapHandler is the P1-08 client netmap consumption seam. Client fails closed if nil.
type NetmapHandler interface {
	BuildSubscribeRequest(ctx context.Context, selectedVer controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error)
	HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) error
}

// ClientState classifies sanitized control-client health without secrets (AB-21).
type ClientState string

const (
	StateDisconnected   ClientState = "disconnected"
	StateDialing        ClientState = "dialing"
	StateAuthenticating ClientState = "authenticating"
	StateConnected      ClientState = "connected"
	StateBackoff        ClientState = "backoff"
	StateTLSError       ClientState = "tls-error"
	StateDialFailed     ClientState = "dial-failed"
	StateStopped        ClientState = "stopped"
)

// ClientStatus exposes sanitized transport state for zedhub status (P1-11/P1-12).
type ClientStatus struct {
	State            ClientState
	BackoffRemaining time.Duration
	ConsecutiveFails int
}

// ErrClientAlreadyRunning is returned when Run or DialAndRunOnce is invoked
// concurrently on a Client that already owns an active stream or reconnect loop (AB-05).
var ErrClientAlreadyRunning = errors.New("agent control: client already running")

var errControlStreamClosed = errors.New("control stream closed by controller")
var errKeepaliveProtocolViolation = errors.New("keepalive protocol violation")
var errKeepaliveRateCap = errors.New("keepalive rate cap exceeded")
var errKeepaliveSilence = errors.New("control stream silent after keepalive")

// keepaliveSilenceLimit is how long a stream may stay silent without any
// controller message after carrying at least one Keepalive (ADR-189, P2-09 §07,
// §09, 3 keepalives of ADR-139, initial value).
const keepaliveSilenceLimit = 90 * time.Second

type keepaliveState struct{ received []time.Time }

func (s *keepaliveState) accept(subscriptionReady bool, now time.Time) error {
	if !subscriptionReady {
		return errKeepaliveProtocolViolation
	}
	cutoff := now.Add(-time.Minute)
	first := 0
	for first < len(s.received) && !s.received[first].After(cutoff) {
		first++
	}
	s.received = append(s.received[:0], s.received[first:]...)
	if len(s.received) >= controlproto.KeepaliveAgentMaxPerMinute {
		return errKeepaliveRateCap
	}
	s.received = append(s.received, now)
	return nil
}

// AttemptCategory returns a fixed diagnostic category for AB-21 observers.
// It never matches dependency text, including opaque gRPC dial failures.
func AttemptCategory(err error) string {
	if errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return "canceled"
	}
	if errors.Is(err, errKeepaliveRateCap) {
		return "keepalive_cap"
	}
	if errors.Is(err, errKeepaliveSilence) {
		return "keepalive_silence"
	}
	if errors.Is(err, controlproto.ErrUnsupportedVersion) {
		return "version_refused"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, errControlStreamClosed) {
		return "stream_closed"
	}
	if isTypedTLSError(err) {
		return "tls_error"
	}
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied:
		return "auth_failed"
	case codes.Unavailable:
		return "dial_failed"
	}
	if errors.Is(err, ErrControllerTooOld) {
		return "version_refused"
	}
	if errors.Is(err, ErrProxyConnectFailed) {
		return "dial_failed"
	}
	var local *sanitizedLocalError
	if errors.As(err, &local) && local.op == "dial control" {
		return "dial_failed"
	}
	var network *net.OpError
	if errors.As(err, &network) && network.Op == "dial" {
		return "dial_failed"
	}
	return "other"
}

// Fixed cancellation causes identify lifetime owners without dependency text
// or protocol data in apply diagnostics (P1-10, AB-21).
var (
	ErrCauseStreamClosed      = errors.New("cause_stream_closed")
	ErrCauseReconnect         = errors.New("cause_reconnect")
	ErrCauseApplyFailed       = errors.New("cause_apply_failed")
	ErrCauseShutdown          = errors.New("cause_shutdown")
	ErrCauseViewRevoked       = errors.New("cause_view_revoked")
	ErrCauseInstallerTeardown = errors.New("cause_installer_teardown")
	ErrCauseRequestCanceled   = errors.New("cause_request_canceled")
)

// ClientConfig configures the outbound TLS 1.3 gRPC control client.
type ClientConfig struct {
	ControllerURL     string
	RootCAs           *x509.CertPool
	Proxy             *ProxyConfig
	OfferHello        *controlv1.VersionHelloRequest
	HandshakeDeadline time.Duration // Defaults to 15s (ADR-046)
	DialTimeout       time.Duration // Defaults to 10s
	Authenticator     Authenticator
	NetmapHandler     NetmapHandler
	// Disco enables disco key registration and hints from protocol 1.1 on.
	Disco *DiscoConfig
	// Paths enables home relay and candidate publishing from protocol 1.1 on.
	Paths *PathsConfig
	// Routes offers the prefixes behind this node from protocol 1.5 on.
	Routes *RoutesConfig
	// Exit offers this node as an exit from protocol 1.6 on.
	Exit          *ExitConfig
	StateObserver func(ClientStatus)
	// AttemptObserver receives the already sanitized error that ended a connect
	// attempt, for operator diagnostics. It never sees credentials (AB-21).
	AttemptObserver func(error)
	// WaitBackoff optionally overrides the backoff timer wait in Run for tests.
	// When nil, Run sleeps using time.NewTimer(d) and cancels immediately on ctx.Done().
	WaitBackoff func(ctx context.Context, d time.Duration) error
}

// String redacts embedded authenticators and proxy credentials from formatting (AB-21).
func (ClientConfig) String() string { return diag.Redacted }

// GoString redacts embedded authenticators and proxy credentials in Go syntax (AB-21).
func (ClientConfig) GoString() string { return diag.Redacted }

// Format redacts embedded authenticators and proxy credentials for all fmt verbs (AB-21).
func (ClientConfig) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// LogValue redacts embedded authenticators and proxy credentials in slog (AB-21).
func (ClientConfig) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }

// Client manages one outbound TLS 1.3 Connect stream and full-jitter reconnect loop.
type Client struct {
	cfg      ClientConfig
	endpoint *ControllerEndpoint
	tlsCfg   *tls.Config

	mu              sync.Mutex
	running         bool
	status          ClientStatus
	tokenSession    *relayTokenSession
	discoSession    *discoSession
	pathsSession    *pathsSession
	active          *activeAttempt
	backoffCancel   context.CancelFunc
	backoffAuth     bool
	roamPending     bool
	roamJitter      func(time.Duration) time.Duration
	newSilenceTimer func(time.Duration) silenceTimer
	now             func() time.Time
}

// NewClient constructs a fail-closed TLS 1.3 control client.
func NewClient(cfg ClientConfig) (*Client, error) {
	return newClient(cfg, true)
}

// Enrollment ends at the committed result and never installs a netmap handler
// or transfers stream authority to the subsequent runtime connection (ADR-067).
func newClient(cfg ClientConfig, requireNetmap bool) (*Client, error) {
	ep, err := ParseControllerURL(cfg.ControllerURL)
	if err != nil {
		return nil, err
	}
	if cfg.Authenticator == nil {
		return nil, errors.New("agent control: authenticator required")
	}
	if requireNetmap && cfg.NetmapHandler == nil {
		return nil, errors.New("agent control: netmap handler required")
	}
	if cfg.HandshakeDeadline <= 0 {
		cfg.HandshakeDeadline = controlproto.AuthHandshakeDeadline
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.OfferHello == nil {
		cfg.OfferHello = &controlv1.VersionHelloRequest{
			MinimumMajor: controlproto.SupportedProtocolMajor,
			MaximumMajor: controlproto.SupportedProtocolMajor,
			MinimumMinor: controlproto.MinSupportedProtocolMinor,
			MaximumMinor: controlproto.MaxSupportedProtocolMinor,
		}
	} else {
		// Clone caller-provided OfferHello so later external mutations cannot alter
		// negotiated wire bounds after NewClient initialization.
		cfg.OfferHello = proto.Clone(cfg.OfferHello).(*controlv1.VersionHelloRequest)
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		ServerName:         ep.Host,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: false,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return errTLSPolicy
			}
			if cs.NegotiatedProtocol != "h2" {
				return errTLSPolicy
			}
			return nil
		},
	}

	return &Client{
		cfg:      cfg,
		endpoint: ep,
		tlsCfg:   tlsCfg,
		status:   ClientStatus{State: StateDisconnected},
	}, nil
}

// Endpoint returns the normalized controller HTTPS endpoint.
func (c *Client) Endpoint() *ControllerEndpoint {
	return c.endpoint
}

// Status returns a sanitized snapshot of current client state.
func (c *Client) Status() ClientStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// String omits endpoint and dependency-controlled fields (AB-21).
func (c *Client) String() string {
	return diag.Redacted
}

// GoString returns a secret-free representation of the client (AB-21).
func (c *Client) GoString() string { return c.String() }

// Format writes a secret-free representation for all fmt verbs (AB-21).
func (c *Client) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, c.String()) }

// LogValue returns a secret-free slog attribute group (AB-21).
func (c *Client) LogValue() slog.Value {
	if c == nil || c.endpoint == nil {
		return slog.StringValue(diag.Redacted)
	}
	st := c.Status()
	return slog.GroupValue(
		slog.String("state", string(st.State)),
		slog.Int("consecutive_fails", st.ConsecutiveFails),
	)
}

func (c *Client) setStatus(st ClientStatus) {
	c.mu.Lock()
	c.status = st
	c.mu.Unlock()
	if c.cfg.StateObserver != nil {
		c.cfg.StateObserver(st)
	}
}

func (c *Client) acquireRunOwnership() (func(), error) {
	if c == nil {
		return nil, errors.New("agent control: nil client")
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil, ErrClientAlreadyRunning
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

// Run executes the single-owner reconnect loop until ctx is cancelled, joining
// all transport work before returning (00-GO-STANDARDS.md).
func (c *Client) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("agent control: context required")
	}
	release, err := c.acquireRunOwnership()
	if err != nil {
		return err
	}
	defer release()

	attempt := 0
	for {
		if ctx.Err() != nil {
			c.clearRoamPending()
			c.setStatus(ClientStatus{State: StateStopped})
			return ctx.Err()
		}
		healthy, reset, err := c.dialAndRunOnceAttempt(ctx)
		if ctx.Err() != nil {
			c.clearRoamPending()
			c.setStatus(ClientStatus{State: StateStopped})
			return ctx.Err()
		}
		if err != nil && c.cfg.AttemptObserver != nil {
			c.cfg.AttemptObserver(err)
		}
		authBackoff := AttemptCategory(err) == "auth_failed"
		if reset && !authBackoff {
			// ADR-189 / AB-05: reset attempt counter and wait a random 0-1 s delay.
			attempt = 0
			if waitErr := c.waitRoamDelay(ctx); waitErr != nil {
				c.setStatus(ClientStatus{State: StateStopped})
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return waitErr
			}
			continue
		}
		if reset {
			c.clearRoamPending()
		}
		if err == nil || healthy {
			// P1-06 spec §05: reset backoff attempt counter after healthy stream establishment.
			attempt = 0
		}
		delay := NextBackoff(attempt)
		attempt++
		c.setStatus(ClientStatus{
			State:            StateBackoff,
			BackoffRemaining: delay,
			ConsecutiveFails: attempt,
		})
		roamed, waitErr := c.waitRoamOrBackoff(ctx, delay, authBackoff)
		if waitErr != nil {
			c.setStatus(ClientStatus{State: StateStopped})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return waitErr
		}
		if roamed {
			attempt = 0
			if waitErr := c.waitRoamDelay(ctx); waitErr != nil {
				c.setStatus(ClientStatus{State: StateStopped})
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return waitErr
			}
		}
	}
}

func (c *Client) waitBackoff(ctx context.Context, delay time.Duration) error {
	if c.cfg.WaitBackoff != nil {
		return c.cfg.WaitBackoff(ctx, delay)
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// DialAndRunOnce opens one TLS 1.3 gRPC Connect stream, runs hello + auth within
// the 15s handshake deadline, and streams validated netmaps until closure.
func (c *Client) DialAndRunOnce(ctx context.Context) error {
	if ctx == nil {
		return errors.New("agent control: context required")
	}
	release, err := c.acquireRunOwnership()
	if err != nil {
		return err
	}
	defer release()

	_, err = c.dialAndRunOnce(ctx)
	return err
}

// dialFailureState uses the same classifier as the control_attempt log line, so
// the state and the log cannot name different causes (ADR-157).
func dialFailureState(err error) ClientState {
	switch AttemptCategory(err) {
	case "tls_error":
		return StateTLSError
	case "canceled":
		return StateDisconnected
	default:
		return StateDialFailed
	}
}

func (c *Client) dialAndRunOnce(ctx context.Context) (bool, error) {
	healthy, _, err := c.dialAndRunOnceAttempt(ctx)
	return healthy, err
}

func (c *Client) dialAndRunOnceAttempt(ctx context.Context) (healthy bool, reset bool, retErr error) {
	c.setStatus(ClientStatus{State: StateDialing})

	// Strip any caller-context outgoing metadata so untrusted or accidental
	// headers never leave the agent on Connect.
	cleanCtx := metadata.NewOutgoingContext(ctx, nil)
	attemptCtx, cancelAttempt := context.WithCancelCause(cleanCtx)
	att := c.beginAttempt(cancelAttempt)
	defer func() {
		reset = c.attemptWasReset(att)
		c.finishAttempt(att)
		cancelAttempt(ErrCauseStreamClosed)
	}()

	conn, err := c.dialGRPCClient(attemptCtx, att)
	if err != nil {
		c.setStatus(ClientStatus{State: dialFailureState(err)})
		return false, false, sanitizeTransportError("dial control", err)
	}
	defer func() { _ = conn.Close() }()

	streamCtx, cancelStream := context.WithCancelCause(attemptCtx)
	streamCause := ErrCauseStreamClosed
	defer func() { cancelStream(streamCause) }()

	// Auth handshake deadline covers connect -> hello -> challenge -> proof/enroll (ADR-046, ADR-067).
	hsCtx, cancelHS := context.WithTimeout(streamCtx, c.cfg.HandshakeDeadline)
	defer cancelHS()

	client := controlv1.NewControlServiceClient(conn)
	stream, err := client.Connect(streamCtx)
	if err != nil {
		c.setStatus(ClientStatus{State: dialFailureState(err)})
		return false, false, sanitizeTransportError("open control stream", err)
	}

	c.setStatus(ClientStatus{State: StateAuthenticating})

	selectedVer, err := c.performHelloAndAuth(hsCtx, func() { cancelStream(ErrCauseReconnect) }, stream)
	cancelHS()
	if err != nil {
		cancelStream(ErrCauseReconnect)
		return false, false, err
	}

	subReq, err := c.cfg.NetmapHandler.BuildSubscribeRequest(streamCtx, selectedVer)
	if err != nil {
		cancelStream(ErrCauseReconnect)
		return false, false, sanitizeTransportError("build netmap subscription", err)
	}
	if subReq == nil {
		cancelStream(ErrCauseReconnect)
		return false, false, sanitizeTransportError("build netmap subscription", errors.New("nil netmap subscription request"))
	}
	// ADR-139: opt in only after the authentication proof has succeeded.
	subReq.AcceptsKeepalive = true
	if err := controlproto.ValidateSubscribeNetmapRequestForVersion(subReq, selectedVer.Minor); err != nil {
		cancelStream(ErrCauseReconnect)
		return false, false, sanitizeTransportError("validate netmap subscription", err)
	}
	if err := sendOrRecvErr(stream, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: subReq},
	}, "send netmap request"); err != nil {
		cancelStream(ErrCauseReconnect)
		return false, false, err
	}

	c.markAttemptConnected(att)
	c.setStatus(ClientStatus{State: StateConnected})

	var tokenSession *relayTokenSession
	var disco *discoSession
	var paths *pathsSession
	var routes, exit *offerSession
	var watchdog *silenceWatchdog
	defer func() {
		if watchdog != nil {
			watchdog.stopAndWait()
		}
		for _, offer := range []*offerSession{routes, exit} {
			if offer != nil {
				cancelStream(streamCause)
				<-offer.done
			}
		}
		if paths != nil {
			c.clearPathsSession(paths)
			cancelStream(streamCause)
			paths.closeAndWait()
		}
		if disco != nil {
			c.setDiscoSession(nil)
			cancelStream(streamCause)
			disco.closeAndWait()
		}
		if tokenSession != nil {
			c.clearTokenSession(tokenSession)
			cancelStream(streamCause)
			tokenSession.closeAndWait(ErrRelayTokenStreamClosed)
		}
	}()

	keepalives := keepaliveState{}
	subscriptionReady := false
	for {
		msg, err := stream.Recv()
		if err != nil {
			if watchdog != nil {
				watchdog.stopAndWait()
				if watchdog.hasFired() {
					return healthy, false, errKeepaliveSilence
				}
			}
			if errors.Is(err, io.EOF) {
				return healthy, false, errControlStreamClosed
			}
			return healthy, false, sanitizeTransportError("receive netmap", err)
		}
		if err := controlproto.ValidateControllerMessageForVersion(msg, selectedVer.Minor); err != nil {
			zeroRelayTokenResponse(msg.GetRelayTokenResponse())
			return healthy, false, sanitizeTransportError("invalid controller message", err)
		}
		if watchdog != nil {
			watchdog.reset()
		}
		if ka := msg.GetKeepalive(); ka != nil {
			if err := keepalives.accept(subscriptionReady, time.Now()); err != nil {
				return healthy, false, err
			}
			if watchdog == nil {
				watchdog = newSilenceWatchdog(keepaliveSilenceLimit, c.newSilenceTimer, func() {
					cancelStream(ErrCauseStreamClosed)
				})
			}
			continue
		}
		if resp := msg.GetRelayTokenResponse(); resp != nil {
			if selectedVer.Minor < 1 || !subscriptionReady || tokenSession == nil {
				zeroRelayTokenResponse(resp)
				return healthy, false, errUnexpectedRelayTokenResponse
			}
			if err := tokenSession.handleResponse(resp); err != nil {
				return healthy, false, err
			}
			continue
		}
		if isDiscoMessage(msg) {
			if err := disco.handle(msg); err != nil {
				return healthy, false, err
			}
			continue
		}
		if isPathMessage(msg) {
			if err := paths.handle(msg); err != nil {
				return healthy, false, err
			}
			continue
		}
		if resp := msg.GetSetAdvertisedRoutesResponse(); resp != nil {
			if err := routes.handle(c.cfg.Routes != nil && int(resp.GetAcceptedCount()) == len(c.cfg.Routes.Prefixes)); err != nil {
				return healthy, false, err
			}
			continue
		}
		if resp := msg.GetSetExitOfferResponse(); resp != nil {
			if err := exit.handle(resp.GetAccepted()); err != nil {
				return healthy, false, err
			}
			continue
		}
		env := msg.GetNetmap()
		if env == nil {
			return healthy, false, errors.New("unexpected non-netmap message after authentication")
		}
		// ADR-048: every envelope on the stream is bound to the negotiated session version.
		if env.GetProtocolMajor() != selectedVer.Major || env.GetProtocolMinor() != selectedVer.Minor {
			return healthy, false, errors.New("netmap protocol version mismatch")
		}
		// ADR-030: every stream starts with a full snapshot; retained state
		// from a preceding stream never authorizes resumable delta replay.
		if !subscriptionReady && env.GetSnapshot() == nil {
			return healthy, false, errors.New("initial netmap must be a snapshot")
		}
		if err := c.cfg.NetmapHandler.HandleNetmap(streamCtx, env); err != nil {
			streamCause = ErrCauseApplyFailed
			return healthy, false, sanitizeTransportError("handle netmap", err)
		}
		if !subscriptionReady && selectedVer.Minor >= 1 {
			shared := &serialSendStream{BidiStreamingClient: stream}
			tokenSession = newRelayTokenSession(shared, cancelStream)
			c.setTokenSession(tokenSession)
			if c.cfg.Disco != nil {
				disco = &discoSession{cfg: *c.cfg.Disco, stream: shared, cancelStream: cancelStream}
				disco.registerKey(time.Now(), c.setDiscoSession)
			}
			if c.cfg.Paths != nil {
				paths = newPathsSession(*c.cfg.Paths, shared, cancelStream)
				c.setPathsSession(paths)
				paths.notifyReady()
			}
			if c.cfg.Routes != nil && selectedVer.Minor >= controlproto.SubnetRoutesMinor {
				routes = sendOffer(c.cfg.Routes.message(), c.cfg.Routes.OnAnswer, shared, cancelStream)
			}
			if c.cfg.Exit != nil && selectedVer.Minor >= controlproto.ExitNodesMinor {
				exit = sendOffer(c.cfg.Exit.message(), c.cfg.Exit.OnAnswer, shared, cancelStream)
			}
		}
		if !subscriptionReady && c.cfg.Routes != nil && selectedVer.Minor < controlproto.SubnetRoutesMinor {
			reportOffer(c.cfg.Routes.OnAnswer, OfferUnsupported)
		}
		if !subscriptionReady && c.cfg.Exit != nil && selectedVer.Minor < controlproto.ExitNodesMinor {
			reportOffer(c.cfg.Exit.OnAnswer, OfferUnsupported)
		}
		healthy = true
		subscriptionReady = true
	}
}

func (c *Client) performHelloAndAuth(
	hsCtx context.Context,
	cancelStream context.CancelFunc,
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
) (controlproto.ProtocolVersion, error) {
	type stepResult struct {
		ver controlproto.ProtocolVersion
		err error
	}
	done := make(chan stepResult, 1)
	go func() {
		ver, err := c.runHandshakeSteps(hsCtx, stream)
		done <- stepResult{ver: ver, err: err}
	}()

	select {
	case <-hsCtx.Done():
		// ADR-046/067: cancellation releases a blocked Send; join its owner
		// before CloseSend, which gRPC forbids concurrently with Send (AB-05).
		cancelStream()
		<-done
		_ = stream.CloseSend()
		return controlproto.ProtocolVersion{}, hsCtx.Err()
	case res := <-done:
		return res.ver, res.err
	}
}

func (c *Client) runHandshakeSteps(
	ctx context.Context,
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
) (controlproto.ProtocolVersion, error) {
	if err := sendOrRecvErr(stream, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{Hello: c.cfg.OfferHello},
	}, "send hello"); err != nil {
		return controlproto.ProtocolVersion{}, err
	}

	helloMsg, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("receive hello", err)
	}
	if helloMsg == nil {
		return controlproto.ProtocolVersion{}, errors.New("unexpected nil hello message")
	}
	// Distinguish out-of-order non-hello frames from server version refusal (AB-10).
	if helloMsg.GetHello() == nil {
		zeroRelayTokenResponse(helloMsg.GetRelayTokenResponse())
		return controlproto.ProtocolVersion{}, errors.New("unexpected non-hello message during version negotiation")
	}
	selectedVer, err := controlproto.ValidateVersionHelloResponseForVersion(c.cfg.OfferHello, helloMsg.GetHello(), controlproto.MaxSupportedProtocolMinor)
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("negotiate version", err)
	}
	if err := controlproto.ValidateControllerMessageForVersion(helloMsg, selectedVer.Minor); err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("validate hello", err)
	}

	chalReq, err := c.cfg.Authenticator.PrepareChallenge(ctx, selectedVer)
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("prepare challenge", err)
	}
	if err := controlproto.ValidateIssueMachineChallengeRequest(chalReq); err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("validate challenge request", err)
	}
	if err := sendOrRecvErr(stream, &controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: chalReq},
	}, "send challenge request"); err != nil {
		return controlproto.ProtocolVersion{}, err
	}

	chalMsg, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("receive challenge", err)
	}
	if err := controlproto.ValidateControllerMessageForVersion(chalMsg, selectedVer.Minor); err != nil {
		zeroRelayTokenResponse(chalMsg.GetRelayTokenResponse())
		return controlproto.ProtocolVersion{}, sanitizeTransportError("validate challenge", err)
	}
	ch := chalMsg.GetChallenge()
	if ch == nil || ch.GetSelectedMajor() != selectedVer.Major || ch.GetSelectedMinor() != selectedVer.Minor {
		return controlproto.ProtocolVersion{}, errors.New("challenge missing or version mismatch")
	}

	proofMsg, err := c.cfg.Authenticator.SignChallenge(ctx, selectedVer, ch)
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("sign challenge", err)
	}
	if err := controlproto.ValidateAgentMessageForVersion(proofMsg, selectedVer.Minor); err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("validate proof", err)
	}
	if err := sendOrRecvErr(stream, proofMsg, "send proof"); err != nil {
		return controlproto.ProtocolVersion{}, err
	}

	authResp, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("receive auth result", err)
	}
	if err := controlproto.ValidateControllerMessageForVersion(authResp, selectedVer.Minor); err != nil {
		zeroRelayTokenResponse(authResp.GetRelayTokenResponse())
		return controlproto.ProtocolVersion{}, sanitizeTransportError("validate auth result", err)
	}
	if pending := authResp.GetEnrollPending(); pending != nil {
		if _, isEnroll := c.cfg.Authenticator.(*EnrollAuthenticator); !isEnroll {
			return controlproto.ProtocolVersion{}, errors.New("unexpected authentication response")
		}
		// ADR-046/067: a buffered response must not complete a canceled handshake.
		if err := ctx.Err(); err != nil {
			return controlproto.ProtocolVersion{}, err
		}
		return controlproto.ProtocolVersion{}, &PendingError{
			State:         pending.GetState(),
			UserCode:      pending.GetUserCode(),
			LoginOrigin:   pending.GetLoginOrigin(),
			ExpiresAtUnix: pending.GetExpiresAtUnixS(),
		}
	}
	if authResp.GetProofResult() == nil && authResp.GetEnrollResult() == nil {
		return controlproto.ProtocolVersion{}, errors.New("unexpected authentication response")
	}
	// ADR-046/067: a buffered response must not complete a canceled handshake.
	if err := ctx.Err(); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if err := c.cfg.Authenticator.OnAuthenticated(ctx, authResp); err != nil {
		return controlproto.ProtocolVersion{}, sanitizeTransportError("complete authentication", err)
	}
	if err := ctx.Err(); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	return selectedVer, nil
}

func sendOrRecvErr(
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
	msg *controlv1.AgentMessage,
	op string,
) error {
	if err := stream.Send(msg); err != nil {
		if errors.Is(err, io.EOF) {
			if _, recvErr := stream.Recv(); recvErr != nil && !errors.Is(recvErr, io.EOF) {
				return sanitizeTransportError(op, recvErr)
			}
		}
		return sanitizeTransportError(op, err)
	}
	return nil
}

type sanitizedLocalError struct {
	op  string
	err error
}

func (e *sanitizedLocalError) Error() string {
	return e.op + ": control transport error"
}

func (e *sanitizedLocalError) GoString() string { return e.Error() }

func (e *sanitizedLocalError) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, e.Error())
}

func (e *sanitizedLocalError) Unwrap() error { return e.err }

// sanitizeTransportError keeps typed error categories and gRPC status codes
// while stripping untrusted remote status strings, secrets, and control bytes (AB-21).
func sanitizeTransportError(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", op, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", op, context.DeadlineExceeded)
	}
	if errors.Is(err, ErrControllerTooOld) {
		return fmt.Errorf("%s: %w", op, ErrControllerTooOld)
	}
	if errors.Is(err, ErrProxyConnectFailed) {
		return fmt.Errorf("%s: %w", op, ErrProxyConnectFailed)
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.OK {
		return fmt.Errorf("%s: %w", op, status.Error(st.Code(), "control transport error"))
	}
	return &sanitizedLocalError{op: op, err: err}
}

// errTLSPolicy refuses a verified peer without TLS 1.3 or HTTP/2 ALPN (AB-10).
var errTLSPolicy = errors.New("tls 1.3 with http/2 required")

func isTypedTLSError(err error) bool {
	if errors.Is(err, errTLSPolicy) {
		return true
	}
	// crypto/tls reports an alert from either side as an OpError with one of
	// these operations; its alert type is not exported.
	var alert *net.OpError
	if errors.As(err, &alert) && (alert.Op == "remote error" || alert.Op == "local error") {
		return true
	}
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	var record tls.RecordHeaderError
	return errors.As(err, &verification) || errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalidCertificate) || errors.As(err, &record)
}

// dialErrorBox keeps the first typed failure of one dial. The dial ends at the
// first failure, so a retry that gRPC starts meanwhile must not replace it.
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

// captureHandshakeCreds retains typed TLS/x509 handshake failures that gRPC
// otherwise hides behind connectivity.TransientFailure (AB-10, AB-21).
type captureHandshakeCreds struct {
	credentials.TransportCredentials
	box *dialErrorBox
}

func (c captureHandshakeCreds) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, rawConn)
	if isTypedTLSError(err) {
		c.box.record(err)
	}
	return conn, info, err
}

func (c captureHandshakeCreds) Clone() credentials.TransportCredentials {
	return captureHandshakeCreds{c.TransportCredentials.Clone(), c.box}
}

func (c *Client) dialGRPCClient(ctx context.Context, att *activeAttempt) (*grpc.ClientConn, error) {
	target := c.endpoint.Authority()
	dialErrs := &dialErrorBox{}
	dialer := func(dialCtx context.Context, addr string) (net.Conn, error) {
		var (
			conn net.Conn
			err  error
		)
		if c.cfg.Proxy != nil {
			var raw net.Conn
			var onRaw func(net.Conn) bool
			if att != nil {
				onRaw = func(r net.Conn) bool {
					raw = r
					return c.attachAttemptConn(att, r)
				}
			}
			// ADR-050 / ADR-081: zero fallback to direct on proxy failure.
			conn, err = dialHTTPConnect(dialCtx, c.cfg.Proxy, addr, onRaw)
			if err != nil {
				if att != nil && raw != nil {
					c.detachAttemptConn(att, raw)
				}
				dialErrs.record(ErrProxyConnectFailed)
				return nil, err
			}
		} else {
			conn, err = bypass.Dialer(c.cfg.DialTimeout).DialContext(dialCtx, "tcp", addr)
			if err != nil {
				return nil, err
			}
		}
		if att == nil {
			return conn, nil
		}
		tc := c.wrapAttemptConn(att, conn)
		if tc == nil {
			_ = conn.Close()
			return nil, context.Canceled
		}
		return tc, nil
	}

	cc, err := grpc.NewClient(
		"passthrough:///"+target,
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(captureHandshakeCreds{credentials.NewTLS(c.tlsCfg), dialErrs}),
		grpc.WithDefaultCallOptions(
			grpc.ForceCodecV2(controlproto.BoundedCodec{}),
			grpc.MaxCallRecvMsgSize(controlproto.MaxControlMessageBytes),
			grpc.MaxCallSendMsgSize(controlproto.MaxControlMessageBytes),
		),
	)
	if err != nil {
		return nil, err
	}

	// Force immediate TLS 1.3 handshake verification within DialTimeout/ctx so
	// invalid certs, TLS 1.2 servers, or proxy errors fail closed before Connect().
	connectCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()
	cc.Connect()
	for {
		st := cc.GetState()
		if st == connectivity.Ready {
			return cc, nil
		}
		if st == connectivity.TransientFailure || st == connectivity.Shutdown {
			_ = cc.Close()
			// A stop can fail the handshake too; it is still a stop.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := dialErrs.get(); err != nil {
				return nil, err
			}
			return nil, errors.New("tls 1.3 control connection failed")
		}
		if !cc.WaitForStateChange(connectCtx, st) {
			_ = cc.Close()
			return nil, fmt.Errorf("control connection timed out: %w", connectCtx.Err())
		}
	}
}
