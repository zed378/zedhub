package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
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
	StateStopped        ClientState = "stopped"
)

// ClientStatus exposes sanitized transport state for zedhub status (P1-11/P1-12).
type ClientStatus struct {
	State            ClientState
	BackoffRemaining time.Duration
	ConsecutiveFails int
}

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
	StateObserver     func(ClientStatus)
}

// Client manages one outbound TLS 1.3 Connect stream and full-jitter reconnect loop.
type Client struct {
	cfg      ClientConfig
	endpoint *ControllerEndpoint
	tlsCfg   *tls.Config

	mu     sync.Mutex
	status ClientStatus
}

// NewClient constructs a fail-closed TLS 1.3 control client.
func NewClient(cfg ClientConfig) (*Client, error) {
	ep, err := ParseControllerURL(cfg.ControllerURL)
	if err != nil {
		return nil, err
	}
	if cfg.Authenticator == nil {
		return nil, errors.New("agent control: authenticator required")
	}
	if cfg.NetmapHandler == nil {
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
			MinimumMinor: controlproto.SupportedProtocolMinor,
			MaximumMinor: controlproto.SupportedProtocolMinor,
		}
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
				return errors.New("tls 1.3 required")
			}
			if cs.NegotiatedProtocol != "h2" {
				return errors.New("http/2 ALPN negotiation required")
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

func (c *Client) setStatus(st ClientStatus) {
	c.mu.Lock()
	c.status = st
	c.mu.Unlock()
	if c.cfg.StateObserver != nil {
		c.cfg.StateObserver(st)
	}
}

// Run executes the single-owner reconnect loop until ctx is cancelled, joining
// all transport work before returning (00-GO-STANDARDS.md).
func (c *Client) Run(ctx context.Context) error {
	attempt := 0
	for {
		if ctx.Err() != nil {
			c.setStatus(ClientStatus{State: StateStopped})
			return ctx.Err()
		}
		err := c.DialAndRunOnce(ctx)
		if ctx.Err() != nil {
			c.setStatus(ClientStatus{State: StateStopped})
			return ctx.Err()
		}
		if err == nil {
			attempt = 0
		}
		delay := NextBackoff(attempt)
		attempt++
		c.setStatus(ClientStatus{
			State:            StateBackoff,
			BackoffRemaining: delay,
			ConsecutiveFails: attempt,
		})
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			c.setStatus(ClientStatus{State: StateStopped})
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// DialAndRunOnce opens one TLS 1.3 gRPC Connect stream, runs hello + auth within
// the 15s handshake deadline, and streams validated netmaps until closure.
func (c *Client) DialAndRunOnce(ctx context.Context) error {
	c.setStatus(ClientStatus{State: StateDialing})

	conn, err := c.dialGRPCClient(ctx)
	if err != nil {
		c.setStatus(ClientStatus{State: StateTLSError})
		return err
	}
	defer func() { _ = conn.Close() }()

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	// Auth handshake deadline covers connect -> hello -> challenge -> proof/enroll (ADR-046, ADR-067).
	hsCtx, cancelHS := context.WithTimeout(streamCtx, c.cfg.HandshakeDeadline)
	defer cancelHS()

	client := controlv1.NewControlServiceClient(conn)
	stream, err := client.Connect(streamCtx)
	if err != nil {
		c.setStatus(ClientStatus{State: StateTLSError})
		return fmt.Errorf("open control stream: %w", err)
	}

	c.setStatus(ClientStatus{State: StateAuthenticating})

	selectedVer, err := c.performHelloAndAuth(hsCtx, cancelStream, stream)
	cancelHS()
	if err != nil {
		cancelStream()
		return err
	}

	subReq, err := c.cfg.NetmapHandler.BuildSubscribeRequest(streamCtx, selectedVer)
	if err != nil {
		cancelStream()
		return err
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_NetmapRequest{NetmapRequest: subReq},
	}); err != nil {
		if errors.Is(err, io.EOF) {
			if _, recvErr := stream.Recv(); recvErr != nil && !errors.Is(recvErr, io.EOF) {
				cancelStream()
				return recvErr
			}
		}
		cancelStream()
		return fmt.Errorf("send netmap request: %w", err)
	}

	c.setStatus(ClientStatus{State: StateConnected})

	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("control stream closed by controller")
			}
			return err
		}
		if err := controlproto.ValidateControllerMessage(msg); err != nil {
			return fmt.Errorf("invalid controller message: %w", err)
		}
		env := msg.GetNetmap()
		if env == nil {
			return errors.New("unexpected non-netmap message after authentication")
		}
		if err := c.cfg.NetmapHandler.HandleNetmap(streamCtx, env); err != nil {
			return err
		}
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
		_ = stream.CloseSend()
		cancelStream()
		<-done
		return controlproto.ProtocolVersion{}, hsCtx.Err()
	case res := <-done:
		return res.ver, res.err
	}
}

func (c *Client) runHandshakeSteps(
	ctx context.Context,
	stream grpc.BidiStreamingClient[controlv1.AgentMessage, controlv1.ControllerMessage],
) (controlproto.ProtocolVersion, error) {
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_Hello{Hello: c.cfg.OfferHello},
	}); err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("send hello: %w", err)
	}

	helloMsg, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("receive hello: %w", err)
	}
	if err := controlproto.ValidateControllerMessage(helloMsg); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	selectedVer, err := controlproto.ValidateVersionHelloResponse(c.cfg.OfferHello, helloMsg.GetHello())
	if err != nil {
		return controlproto.ProtocolVersion{}, err
	}

	chalReq, err := c.cfg.Authenticator.PrepareChallenge(ctx, selectedVer)
	if err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if err := controlproto.ValidateIssueMachineChallengeRequest(chalReq); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if err := stream.Send(&controlv1.AgentMessage{
		Payload: &controlv1.AgentMessage_ChallengeRequest{ChallengeRequest: chalReq},
	}); err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("send challenge request: %w", err)
	}

	chalMsg, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("receive challenge: %w", err)
	}
	if err := controlproto.ValidateControllerMessage(chalMsg); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	ch := chalMsg.GetChallenge()
	if ch == nil || ch.GetSelectedMajor() != selectedVer.Major || ch.GetSelectedMinor() != selectedVer.Minor {
		return controlproto.ProtocolVersion{}, errors.New("challenge missing or version mismatch")
	}

	proofMsg, err := c.cfg.Authenticator.SignChallenge(ctx, selectedVer, ch)
	if err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if err := controlproto.ValidateAgentMessage(proofMsg); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if err := stream.Send(proofMsg); err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("send proof: %w", err)
	}

	authResp, err := stream.Recv()
	if err != nil {
		return controlproto.ProtocolVersion{}, fmt.Errorf("receive auth result: %w", err)
	}
	if err := controlproto.ValidateControllerMessage(authResp); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	if authResp.GetProofResult() == nil && authResp.GetEnrollResult() == nil {
		return controlproto.ProtocolVersion{}, errors.New("unexpected authentication response")
	}
	if err := c.cfg.Authenticator.OnAuthenticated(ctx, authResp); err != nil {
		return controlproto.ProtocolVersion{}, err
	}
	return selectedVer, nil
}

func (c *Client) dialGRPCClient(ctx context.Context) (*grpc.ClientConn, error) {
	target := c.endpoint.Authority()
	dialer := func(dialCtx context.Context, addr string) (net.Conn, error) {
		if c.cfg.Proxy != nil {
			// ADR-050 / ADR-081: zero fallback to direct on proxy failure.
			return DialHTTPConnect(dialCtx, c.cfg.Proxy, addr)
		}
		d := &net.Dialer{Timeout: c.cfg.DialTimeout}
		return d.DialContext(dialCtx, "tcp", addr)
	}

	cc, err := grpc.NewClient(
		"passthrough:///"+target,
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(credentials.NewTLS(c.tlsCfg)),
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
			return nil, errors.New("tls 1.3 control connection failed")
		}
		if !cc.WaitForStateChange(connectCtx, st) {
			_ = cc.Close()
			return nil, fmt.Errorf("control connection timed out: %w", connectCtx.Err())
		}
	}
}
