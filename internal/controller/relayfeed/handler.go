package relayfeed

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/relayproto"
	relayv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/relay/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	errMsgUnauthenticated = "relay authentication failed"
	errMsgUnavailable     = "relay state unavailable"
	errMsgLimited         = "relay state feed capacity exhausted"
	errMsgDeadline        = "relay state feed deadline exceeded"
	errMsgCanceled        = "relay state feed canceled"
	errMsgMalformed       = "malformed relay feed message"
	errMsgVersion         = "unsupported feed version"
	errMsgFailed          = "relay state feed failed"
)

// Fixed non-zero Ed25519 public key used to run the same verification step for
// unknown, disabled, removed, or expired exchanges without storing a private key.
var dummyIdentityPubKey = func() [relayproto.PublicKeySize]byte {
	seed := sha256.Sum256([]byte("zedhub.relay.v1/dummy-identity-key/v1"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	var pub [relayproto.PublicKeySize]byte
	copy(pub[:], priv[ed25519.SeedSize:])
	return pub
}()

// Outcome is the fixed set of relay state feed events reported to Observer (AB-21).
type Outcome string

const (
	OutcomeSuccess         Outcome = "success"
	OutcomeUnauthenticated Outcome = "unauthenticated"
	OutcomeLimited         Outcome = "limited"
	OutcomeUnavailable     Outcome = "unavailable"
	OutcomeFailed          Outcome = "failed"
)

// Observer receives fixed outcome events only; no relay ID, address, key, or
// signature ever leaves the handler through this interface (AB-21).
type Observer interface {
	ObserveFetchState(outcome Outcome)
}

// Store is the narrow persistence contract required by Handler.
type Store interface {
	GetActiveRelay(ctx context.Context, relayID store.ID) (*store.Relay, error)
	ReadRelayState(ctx context.Context, nowUnix int64) (*store.RelayFeedState, error)
}

// Config configures a relay state feed Handler (ADR-166, P2-04 section 13.8).
type Config struct {
	ControllerID string
	Store        Store
	SourceIP     func(context.Context) (netip.Addr, bool)
	Observer     Observer
	// OnFetched reports a relay that proved its identity and got the state.
	OnFetched         func(relayID store.ID)
	Now               func() time.Time
	ExchangeTimeout   time.Duration
	ChallengeTTL      time.Duration
	MaxConcurrent     int
	GlobalRatePerSec  int
	PerSourcePerMin   int
	MaxTrackedSources int
}

// Handler implements relayv1.RelayControlServiceServer (ADR-166, P2-04 section 13.8).
type Handler struct {
	relayv1.UnimplementedRelayControlServiceServer

	controllerID    string
	store           Store
	sourceIP        func(context.Context) (netip.Addr, bool)
	observer        Observer
	onFetched       func(store.ID)
	now             func() time.Time
	exchangeTimeout time.Duration
	limiter         *limiter
	challenges      *challengeTracker
	nextStreamID    atomic.Uint64
}

// NewHandler validates cfg and builds a fail-closed relay state feed Handler.
func NewHandler(cfg Config) (*Handler, error) {
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, fmt.Errorf("relayfeed: invalid controller_id: %w", err)
	}
	if cfg.Store == nil {
		return nil, errors.New("relayfeed: store is required")
	}
	exchangeTimeout := cfg.ExchangeTimeout
	if exchangeTimeout == 0 {
		exchangeTimeout = DefaultExchangeTimeout
	}
	if exchangeTimeout < 0 || exchangeTimeout > DefaultExchangeTimeout {
		return nil, fmt.Errorf("relayfeed: exchange timeout must be in (0, %s]", DefaultExchangeTimeout)
	}
	challengeTTL := cfg.ChallengeTTL
	if challengeTTL == 0 {
		challengeTTL = DefaultChallengeTTL
	}
	if challengeTTL < 0 || challengeTTL > DefaultChallengeTTL {
		return nil, fmt.Errorf("relayfeed: challenge TTL must be in (0, %s]", DefaultChallengeTTL)
	}
	maxConcurrent := cfg.MaxConcurrent
	if maxConcurrent == 0 {
		maxConcurrent = DefaultMaxConcurrentExchanges
	}
	if maxConcurrent < 0 {
		return nil, errors.New("relayfeed: max concurrent must be positive")
	}
	globalRate := cfg.GlobalRatePerSec
	if globalRate == 0 {
		globalRate = DefaultGlobalRatePerSec
	}
	if globalRate < 0 {
		return nil, errors.New("relayfeed: global rate must be positive")
	}
	perSource := cfg.PerSourcePerMin
	if perSource == 0 {
		perSource = DefaultPerSourceRatePerMin
	}
	if perSource < 0 {
		return nil, errors.New("relayfeed: per-source rate must be positive")
	}
	maxSources := cfg.MaxTrackedSources
	if maxSources == 0 {
		maxSources = DefaultMaxTrackedSources
	}
	if maxSources < 0 {
		return nil, errors.New("relayfeed: max tracked sources must be positive")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Handler{
		controllerID:    cfg.ControllerID,
		store:           cfg.Store,
		sourceIP:        cfg.SourceIP,
		observer:        cfg.Observer,
		onFetched:       cfg.OnFetched,
		now:             nowFn,
		exchangeTimeout: exchangeTimeout,
		limiter: newLimiter(limiterConfig{
			maxConcurrent:     maxConcurrent,
			globalRatePerSec:  globalRate,
			perSourcePerMin:   perSource,
			maxTrackedSources: maxSources,
			now:               nowFn,
		}),
		challenges: newChallengeTracker(challengeTTL, DefaultMaxTrackedChallenges, nowFn),
	}, nil
}

// FetchState serves one relay state feed exchange: hello, challenge, proof,
// state, close. Unknown, disabled, and removed relays walk the same steps and
// verify against a fixed dummy key before returning the same Unauthenticated status.
func (h *Handler) FetchState(stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) error {
	outcome := OutcomeFailed
	defer func() {
		if h.observer != nil {
			h.observer.ObserveFetchState(outcome)
		}
	}()

	streamCtx := stream.Context()
	if err := streamCtx.Err(); err != nil {
		return h.contextStatus(streamCtx, streamCtx)
	}

	// Enforce separate relay-feed admission limits before reading or touching storage.
	var src netip.Addr
	var hasSrc bool
	if h.sourceIP != nil {
		src, hasSrc = h.sourceIP(streamCtx)
	}
	release, err := h.limiter.Acquire(src, hasSrc)
	if err != nil {
		outcome = OutcomeLimited
		return status.Error(codes.ResourceExhausted, errMsgLimited)
	}
	// The response is written after this method returns. The stream context ends
	// when that write has ended, so a relay that stops reading keeps its slot
	// until the server aborts the response (AB-05).
	context.AfterFunc(streamCtx, release)

	exchangeCtx, cancel := context.WithTimeout(streamCtx, h.exchangeTimeout)
	defer cancel()

	streamID := h.nextStreamID.Add(1)

	// Step 1: Read and validate hello, then negotiate feed version.
	helloReq, err := recvWithContext(exchangeCtx, stream)
	if err != nil {
		return h.recvStatus(exchangeCtx, streamCtx, err)
	}
	hello := helloReq.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}
	if err := relayproto.ValidateRelayHello(hello); err != nil {
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}
	selectedVer, err := relayproto.NegotiateVersion(hello)
	if err != nil {
		return status.Error(codes.FailedPrecondition, errMsgVersion)
	}
	relayID, err := store.ParseID(hello.GetRelayId())
	if err != nil {
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}

	// Lookup 1: Unknown, disabled, and removed relays all yield store.ErrNotFound
	// and continue through challenge issuance and dummy-key verification.
	relay1, err1 := h.store.GetActiveRelay(exchangeCtx, relayID)
	if err1 != nil && !errors.Is(err1, store.ErrNotFound) {
		if exchangeCtx.Err() != nil {
			return h.contextStatus(exchangeCtx, streamCtx)
		}
		outcome = OutcomeUnavailable
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}

	// Step 2: Issue and send a single-use, 30s random challenge.
	nonce, err := h.challenges.Issue(streamID, relayID, selectedVer)
	if err != nil {
		if errors.Is(err, errChallengeCapacity) {
			outcome = OutcomeLimited
			return status.Error(codes.ResourceExhausted, errMsgLimited)
		}
		return status.Error(codes.Internal, errMsgFailed)
	}
	if err := sendWithContext(exchangeCtx, stream, &relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_Challenge{
			Challenge: &relayv1.RelayChallenge{
				Nonce:         nonce[:],
				ControllerId:  h.controllerID,
				SelectedMajor: selectedVer.Major,
				SelectedMinor: selectedVer.Minor,
			},
		},
	}); err != nil {
		return h.sendStatus(exchangeCtx, streamCtx, err)
	}

	// Step 3: Read and validate proof.
	proofReq, err := recvWithContext(exchangeCtx, stream)
	if err != nil {
		return h.recvStatus(exchangeCtx, streamCtx, err)
	}
	proof := proofReq.GetProof()
	if proof == nil {
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}
	if err := relayproto.ValidateRelayProof(proof); err != nil {
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}

	claimErr := h.challenges.Claim(streamID, relayID, selectedVer, nonce)

	// Lookup 2: Re-read the active relay after proof arrival so a relay removed,
	// disabled, or re-keyed during the exchange receives nothing.
	relay2, err2 := h.store.GetActiveRelay(exchangeCtx, relayID)
	if err2 != nil && !errors.Is(err2, store.ErrNotFound) {
		if exchangeCtx.Err() != nil {
			return h.contextStatus(exchangeCtx, streamCtx)
		}
		outcome = OutcomeUnavailable
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}

	verifyKey := dummyIdentityPubKey
	keyOK := false
	if claimErr == nil && err1 == nil && err2 == nil &&
		relay1 != nil && relay2 != nil &&
		relay1.IdentityPubKey == relay2.IdentityPubKey &&
		relay2.IdentityPubKey != ([relayproto.PublicKeySize]byte{}) {
		verifyKey = relay2.IdentityPubKey
		keyOK = true
	}

	var sig [relayproto.SignatureSize]byte
	copy(sig[:], proof.GetSignature())
	sigErr := relayproto.VerifyChallenge(verifyKey, relayproto.ChallengeTranscriptParams{
		ControllerID:  h.controllerID,
		RelayID:       relayID.String(),
		Nonce:         nonce,
		SelectedMajor: selectedVer.Major,
		SelectedMinor: selectedVer.Minor,
	}, sig)
	if !keyOK || sigErr != nil {
		outcome = OutcomeUnauthenticated
		return status.Error(codes.Unauthenticated, errMsgUnauthenticated)
	}

	// Step 4: Read feed state and refuse revision 0 (no signing key or revocation stored).
	feedState, err := h.store.ReadRelayState(exchangeCtx, h.now().Unix())
	if err != nil {
		if exchangeCtx.Err() != nil {
			return h.contextStatus(exchangeCtx, streamCtx)
		}
		outcome = OutcomeUnavailable
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}
	if feedState == nil || feedState.Revision == 0 {
		outcome = OutcomeUnavailable
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}
	wireState, err := WireState(*feedState)
	if err != nil {
		outcome = OutcomeUnavailable
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}

	// Step 5: Send state once and end the call.
	if err := sendWithContext(exchangeCtx, stream, &relayv1.FetchStateResponse{
		Payload: &relayv1.FetchStateResponse_State{State: wireState},
	}); err != nil {
		return h.sendStatus(exchangeCtx, streamCtx, err)
	}
	outcome = OutcomeSuccess
	if h.onFetched != nil {
		h.onFetched(relayID)
	}
	return nil
}

type recvResult struct {
	msg *relayv1.FetchStateRequest
	err error
}

// recvWithContext runs one stream.Recv at a time in a goroutine feeding a
// buffered channel. Returning from FetchState on ctx.Done causes gRPC to cancel
// stream.Context(), unblocking Recv immediately without blocking the channel send.
func recvWithContext(ctx context.Context, stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse]) (*relayv1.FetchStateRequest, error) {
	ch := make(chan recvResult, 1)
	go func() {
		msg, err := stream.Recv()
		ch <- recvResult{msg: msg, err: err}
	}()
	select {
	case res := <-ch:
		return res.msg, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// sendWithContext runs one stream.Send in a goroutine feeding a buffered channel
// so a stalled client cannot block past exchangeCtx.
func sendWithContext(ctx context.Context, stream grpc.BidiStreamingServer[relayv1.FetchStateRequest, relayv1.FetchStateResponse], msg *relayv1.FetchStateResponse) error {
	ch := make(chan error, 1)
	go func() {
		ch <- stream.Send(msg)
	}()
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
	}
	if stream.Context().Err() != nil {
		// A relay may hang up as soon as it has the state. Send ends with the
		// stream, and its result says whether the message was accepted.
		return <-ch
	}
	return ctx.Err()
}

func (h *Handler) contextStatus(exchangeCtx, streamCtx context.Context) error {
	if errors.Is(exchangeCtx.Err(), context.DeadlineExceeded) && streamCtx.Err() == nil {
		return status.Error(codes.DeadlineExceeded, errMsgDeadline)
	}
	return status.Error(codes.Canceled, errMsgCanceled)
}

func (h *Handler) recvStatus(exchangeCtx, streamCtx context.Context, err error) error {
	if exchangeCtx.Err() != nil {
		return h.contextStatus(exchangeCtx, streamCtx)
	}
	if errors.Is(err, io.EOF) {
		return status.Error(codes.Canceled, errMsgCanceled)
	}
	switch status.Code(err) {
	case codes.Canceled:
		return status.Error(codes.Canceled, errMsgCanceled)
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, errMsgDeadline)
	case codes.ResourceExhausted:
		return status.Error(codes.ResourceExhausted, errMsgLimited)
	default:
		// AB-21: never echo gRPC/codec/peer text.
		return status.Error(codes.InvalidArgument, errMsgMalformed)
	}
}

func (h *Handler) sendStatus(exchangeCtx, streamCtx context.Context, err error) error {
	if exchangeCtx.Err() != nil {
		return h.contextStatus(exchangeCtx, streamCtx)
	}
	switch status.Code(err) {
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, errMsgDeadline)
	case codes.Canceled:
		return status.Error(codes.Canceled, errMsgCanceled)
	default:
		return status.Error(codes.Unavailable, errMsgUnavailable)
	}
}
