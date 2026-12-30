package transport

import (
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	// ADR-144 initial value; change only by a later ADR after measurement.
	streamJoinTimeout = 5 * time.Second

	// RelayTokenRequestsPerWindow limits RelayTokenRequest messages per stream
	// within RelayTokenRequestWindow (initial value, P2-04 section 9.4, ADR-164).
	RelayTokenRequestsPerWindow = 10
	// RelayTokenRequestWindow is the sliding window for RelayTokenRequestsPerWindow
	// (initial value, P2-04 section 9.4, ADR-164).
	RelayTokenRequestWindow = 60 * time.Second
	// RelayTokenIssuerDeadline bounds a single IssueRelayTokens call
	// (initial value, P2-04, ADR-164).
	RelayTokenIssuerDeadline = 5 * time.Second
)

// ErrQueueOverflow indicates a slow subscriber exceeded ADR-046 queue bounds (AB-05).
var ErrQueueOverflow = errors.New("subscriber outbound queue overflow")

// ProofAdmissionGate is invoked by the P1-07 challenge handler after atomically
// consuming a pending attempt and before running Ed25519 verification (ADR-060).
type ProofAdmissionGate func(machinePubKey [controlproto.Ed25519PublicKeySize]byte) (release func(), err error)

// IssueChallengeInput carries validated challenge-request fields and optional
// ADR-049/ADR-084 trusted source metadata.
type IssueChallengeInput struct {
	StreamID        uint64
	SelectedVersion controlproto.ProtocolVersion
	Request         *controlv1.IssueMachineChallengeRequest
	TrustedSource   netip.Addr
	HasSource       bool
}

// VerifyProofInput carries a validated AUTHENTICATE proof submission bound to one stream.
type VerifyProofInput struct {
	StreamID        uint64
	SelectedVersion controlproto.ProtocolVersion
	Proof           *controlv1.ProveMachineChallengeRequest
}

// VerifyEnrollInput carries a validated ENROLL submission bound to one stream.
type VerifyEnrollInput struct {
	StreamID        uint64
	SelectedVersion controlproto.ProtocolVersion
	Enroll          *controlv1.EnrollRequest
}

// AuthenticatedSession identifies a stream-scoped session promoted after P1-07 proof (ADR-048, ADR-067).
type AuthenticatedSession struct {
	StreamID        uint64
	AttemptID       [controlproto.AttemptIDSize]byte
	MachinePubKey   [controlproto.Ed25519PublicKeySize]byte
	NetworkID       string
	NodeID          string
	SelectedVersion controlproto.ProtocolVersion
}

// EnrollAuthResult holds the committed public identity returned on ENROLL (ADR-032, ADR-067).
// Pending is set instead of both if the device has to wait or was refused
// (ADR-206). It gives no session.
type EnrollAuthResult struct {
	Pending *controlv1.EnrollPending
	Session *AuthenticatedSession
	Self    *controlv1.SelfNode
}

// ChallengeHandler is the P1-07 / P1-05 seam. Connect fails closed if nil.
type ChallengeHandler interface {
	IssueChallenge(ctx context.Context, in IssueChallengeInput) (*controlv1.MachineChallenge, error)
	VerifyAndConsumeProof(ctx context.Context, in VerifyProofInput, admit ProofAdmissionGate) (*AuthenticatedSession, error)
	VerifyAndEnroll(ctx context.Context, in VerifyEnrollInput, admit ProofAdmissionGate) (*EnrollAuthResult, error)
}

// NetmapStreamer is the P1-08 seam. Connect fails closed if nil.
type NetmapStreamer interface {
	StreamNetmap(ctx context.Context, session *AuthenticatedSession, req *controlv1.SubscribeNetmapRequest, sender *SubscriberSender) error
}

// KeyRotator stores the new keys of an authenticated node (ADR-208). A
// ChallengeHandler that lacks it refuses every rotation.
type KeyRotator interface {
	RotateNodeKey(ctx context.Context, session *AuthenticatedSession, req *controlv1.RotateNodeKeyRequest) (*controlv1.SelfNode, error)
}

// RelayTokenIssuer issues protocol 1.1 per-pair relay admission tokens (ADR-164, P2-04).
// Implementations must never log tokens, relay IDs, or peer IDs (AB-21).
type RelayTokenIssuer interface {
	IssueRelayTokens(ctx context.Context, networkID, sourceNodeID store.ID, leaseExpiresUnix int64, req *controlv1.RelayTokenRequest) (*controlv1.RelayTokenResponse, error)
}

// StreamRegistry bounds total active Connect streams (250) and per-node active
// netmap streams (1), and supports immediate node stream revocation (ADR-046, ADR-048).
type StreamRegistry struct {
	mu         sync.Mutex
	maxStreams int
	active     int
	byNode     map[string]activeNodeStream
	seen       map[string]time.Time
	admission  *AdmissionController
}

type activeNodeStream struct {
	streamID uint64
	cancel   context.CancelFunc
	hints    chan sideMessage
}

// NewStreamRegistry creates a StreamRegistry bounded by maxStreams (defaults to 250).
func NewStreamRegistry(maxStreams int, admission *AdmissionController) *StreamRegistry {
	if maxStreams <= 0 {
		maxStreams = controlproto.MaxControllerStreams
	}
	return &StreamRegistry{
		maxStreams: maxStreams,
		byNode:     make(map[string]activeNodeStream),
		seen:       make(map[string]time.Time),
		admission:  admission,
	}
}

func (r *StreamRegistry) acquireStream() (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active >= r.maxStreams {
		if r.admission != nil {
			r.admission.recordStreamRejected()
		}
		return nil, ErrAdmissionExhausted
	}
	r.active++
	if r.admission != nil {
		r.admission.updateStreamGauge(r.active)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			// Under the lock, or a late update leaves an old value in the gauge.
			r.mu.Lock()
			defer r.mu.Unlock()
			r.active--
			if r.admission != nil {
				r.admission.updateStreamGauge(r.active)
			}
		})
	}, nil
}

// bindNode makes streamID the only stream of nodeID and ends the previous one,
// which a node that lost its network cannot close itself (ADR-190). Callers must
// have verified the machine-key proof first, or anyone could end a stream (AB-02).
func (r *StreamRegistry) bindNode(nodeID string, streamID uint64, cancel context.CancelFunc) func() {
	r.mu.Lock()
	old, replaced := r.byNode[nodeID]
	r.byNode[nodeID] = activeNodeStream{streamID: streamID, cancel: cancel}
	r.mu.Unlock()
	if replaced {
		if r.admission != nil {
			r.admission.recordStreamReplaced()
		}
		old.cancel()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if cur, ok := r.byNode[nodeID]; ok && cur.streamID == streamID {
				r.unbindLocked(nodeID)
			}
			r.mu.Unlock()
		})
	}
}

// RevokeNodeStream immediately cancels any active Connect stream for nodeID (ADR-048, ADR-067).
func (r *StreamRegistry) RevokeNodeStream(nodeID string) bool {
	r.mu.Lock()
	entry, ok := r.byNode[nodeID]
	if ok {
		r.unbindLocked(nodeID)
	}
	r.mu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
	return ok
}

// RevokeStream cancels only the named stream, so stale subscriber work cannot
// revoke a replacement stream for the same node (ADR-048, ADR-067, AB-13).
func (r *StreamRegistry) RevokeStream(nodeID string, streamID uint64) bool {
	r.mu.Lock()
	entry, ok := r.byNode[nodeID]
	if ok && entry.streamID == streamID {
		r.unbindLocked(nodeID)
	} else {
		ok = false
	}
	r.mu.Unlock()
	if ok && entry.cancel != nil {
		entry.cancel()
	}
	return ok
}

// RevokeAll cancels all bound node streams (used during shutdown).
func (r *StreamRegistry) RevokeAll() {
	r.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(r.byNode))
	for k, v := range r.byNode {
		cancels = append(cancels, v.cancel)
		r.unbindLocked(k)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
}

type queuedEnvelope struct {
	msg      *controlv1.ControllerMessage
	wireSize int
}

type subscriberQueue struct {
	mu                sync.Mutex
	cond              *sync.Cond
	selectedMinor     uint32
	lastSnapshotLease atomic.Int64
	maxEntries        int
	maxBytes          int
	entries           []queuedEnvelope
	queuedBytes       int
	closed            bool
	changed           chan struct{} // consumed by the keepalive timer only
	ready             chan struct{} // consumed by the protocol 1.1 writer only
}

func (q *subscriberQueue) enqueueMessage(msg *controlv1.ControllerMessage, overflowCloses bool) (bool, error) {
	if err := controlproto.ValidateControllerMessageForVersion(msg, q.selectedMinor); err != nil {
		return false, err
	}
	wireSize := proto.Size(msg)
	if wireSize > controlproto.MaxControlMessageBytes {
		return false, controlproto.ErrMessageTooLarge
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false, context.Canceled
	}
	// ADR-139: keepalives must not consume spare capacity behind pending netmaps.
	if !overflowCloses && len(q.entries) > 0 {
		return false, nil
	}
	if len(q.entries)+1 > q.maxEntries || q.queuedBytes+wireSize > q.maxBytes {
		if !overflowCloses {
			return false, nil
		}
		q.entries = nil
		q.queuedBytes = 0
		q.closed = true
		q.cond.Broadcast()
		return false, ErrQueueOverflow
	}
	if env := msg.GetNetmap(); env != nil && env.GetSnapshot() != nil && env.GetLeaseExpiresUnixS() > 0 {
		// Record the snapshot lease before waking the writer so a fast client that
		// receives the snapshot and immediately requests tokens sees the lease (ADR-164).
		q.lastSnapshotLease.Store(env.GetLeaseExpiresUnixS())
	}
	q.entries = append(q.entries, queuedEnvelope{msg: msg, wireSize: wireSize})
	q.queuedBytes += wireSize
	q.cond.Signal()
	q.notifyChangedLocked()
	q.notifyReadyLocked()
	return true, nil
}

func (q *subscriberQueue) LastSnapshotLease() int64 {
	return q.lastSnapshotLease.Load()
}

func newSubscriberQueue(maxEntries, maxBytes int) *subscriberQueue {
	q := &subscriberQueue{
		maxEntries: maxEntries,
		maxBytes:   maxBytes,
		changed:    make(chan struct{}, 1),
		ready:      make(chan struct{}, 1),
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *subscriberQueue) Enqueue(env *controlv1.NetmapEnvelope) error {
	if err := controlproto.ValidateNetmapEnvelopeForVersion(env, q.selectedMinor); err != nil {
		return err
	}
	msg := &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Netmap{Netmap: env},
	}
	wireSize := proto.Size(msg)
	if wireSize > controlproto.MaxControlMessageBytes {
		return controlproto.ErrMessageTooLarge
	}
	if env.GetDelta() != nil && wireSize > controlproto.MaxSerializedDeltaBytes {
		return controlproto.ErrDeltaTooLarge
	}

	_, err := q.enqueueMessage(msg, true)
	return err
}

func (q *subscriberQueue) tryDequeue() (*controlv1.ControllerMessage, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.entries) == 0 {
		return nil, false
	}
	item := q.entries[0]
	q.entries[0] = queuedEnvelope{}
	q.entries = q.entries[1:]
	if len(q.entries) == 0 {
		q.entries = nil
	}
	q.queuedBytes -= item.wireSize
	q.notifyChangedLocked()
	return item.msg, true
}

func (q *subscriberQueue) EnqueueKeepalive() (bool, error) {
	return q.enqueueMessage(&controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Keepalive{Keepalive: &controlv1.Keepalive{}},
	}, false)
}

func (q *subscriberQueue) Dequeue(ctx context.Context) (*controlv1.ControllerMessage, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	// ADR-046/AB-05: cancellation must release an idle writer even when no
	// producer will enqueue another message or close the queue.
	stop := context.AfterFunc(ctx, func() {
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer stop()
	for len(q.entries) == 0 && !q.closed && ctx.Err() == nil {
		q.cond.Wait()
	}
	if len(q.entries) == 0 {
		return nil, false
	}
	item := q.entries[0]
	q.entries[0] = queuedEnvelope{}
	q.entries = q.entries[1:]
	if len(q.entries) == 0 {
		q.entries = nil
	}
	q.queuedBytes -= item.wireSize
	q.notifyChangedLocked()
	return item.msg, true
}

func (q *subscriberQueue) Close() {
	q.mu.Lock()
	q.entries = nil
	q.queuedBytes = 0
	q.closed = true
	q.cond.Broadcast()
	q.notifyChangedLocked()
	q.notifyReadyLocked()
	q.mu.Unlock()
}

func (q *subscriberQueue) notifyChangedLocked() {
	select {
	case q.changed <- struct{}{}:
	default:
	}
}

// notifyReadyLocked wakes the writer. It is separate from changed because one
// buffered signal shared by two consumers could be taken by the keepalive timer
// and leave a queued netmap unsent.
func (q *subscriberQueue) notifyReadyLocked() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// SubscriberSender exposes bounded outbound netmap queueing to P1-08 (ADR-046).
type SubscriberSender struct {
	queue     *subscriberQueue
	admission *AdmissionController
	cancel    context.CancelFunc
	markSent  func()
}

// Send queues one validated NetmapEnvelope. Overflow closes the slow stream
// immediately and releases queued references.
func (s *SubscriberSender) Send(env *controlv1.NetmapEnvelope) error {
	err := s.queue.Enqueue(env)
	if errors.Is(err, ErrQueueOverflow) {
		if s.admission != nil {
			s.admission.recordQueueOverflow()
		}
		s.cancel()
		return status.Error(codes.ResourceExhausted, "subscriber queue overflow")
	}
	if err != nil {
		s.cancel()
		return err
	}
	if s.markSent != nil {
		s.markSent()
	}
	return nil
}

type controlService struct {
	controlv1.UnimplementedControlServiceServer
	admission         *AdmissionController
	registry          *StreamRegistry
	challengeHandler  ChallengeHandler
	netmapStreamer    NetmapStreamer
	relayTokenIssuer  RelayTokenIssuer
	disco             DiscoService
	routes            RouteService
	paths             PathService
	hints             *hintLimiter
	handshakeDeadline time.Duration
	writeDeadline     time.Duration
	keepaliveInterval time.Duration
	now               func() time.Time
	joinTimeout       time.Duration
	nextStreamID      atomic.Uint64
}

type relayTokenGate struct {
	mu            sync.Mutex
	now           func() time.Time
	inFlight      bool
	lastRequestID uint64
	reqTimes      []time.Time
}

func newRelayTokenGate(now func() time.Time) *relayTokenGate {
	if now == nil {
		now = time.Now
	}
	return &relayTokenGate{now: now}
}

func (g *relayTokenGate) admit(requestID uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inFlight {
		return status.Error(codes.ResourceExhausted, "control stream failed")
	}
	if requestID == 0 || requestID <= g.lastRequestID {
		return status.Error(codes.InvalidArgument, "control stream failed")
	}
	now := g.now()
	cutoff := now.Add(-RelayTokenRequestWindow)
	keep := g.reqTimes[:0]
	for _, t := range g.reqTimes {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	g.reqTimes = keep
	if len(g.reqTimes) >= RelayTokenRequestsPerWindow {
		return status.Error(codes.ResourceExhausted, "control stream failed")
	}
	g.reqTimes = append(g.reqTimes, now)
	g.lastRequestID = requestID
	g.inFlight = true
	return nil
}

func (g *relayTokenGate) release() {
	g.mu.Lock()
	g.inFlight = false
	g.mu.Unlock()
}

func emptyRelayTokenResponse(req *controlv1.RelayTokenRequest) *controlv1.RelayTokenResponse {
	results := make([]*controlv1.RelayTokenResult, len(req.GetDestNodeIds()))
	for i, id := range req.GetDestNodeIds() {
		results[i] = &controlv1.RelayTokenResult{DestNodeId: id}
	}
	return &controlv1.RelayTokenResponse{
		RequestId: req.GetRequestId(),
		RelayId:   req.GetRelayId(),
		Results:   results,
	}
}

type streamWorkerTracker struct {
	mu     sync.Mutex
	active int
	done   chan struct{}
}

func newStreamWorkerTracker() *streamWorkerTracker {
	done := make(chan struct{})
	close(done)
	return &streamWorkerTracker{done: done}
}

func (t *streamWorkerTracker) start() {
	t.mu.Lock()
	if t.active == 0 {
		t.done = make(chan struct{})
	}
	t.active++
	t.mu.Unlock()
}

func (t *streamWorkerTracker) finish() {
	t.mu.Lock()
	t.active--
	if t.active == 0 {
		close(t.done)
	}
	t.mu.Unlock()
}

func (t *streamWorkerTracker) doneChan() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.done
}

type streamRecvResult struct {
	msg *controlv1.AgentMessage
	err error
}

func (s *controlService) Connect(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) error {
	releaseStream, err := s.registry.acquireStream()
	if err != nil {
		return status.Error(codes.ResourceExhausted, "controller stream capacity reached")
	}
	defer releaseStream()

	streamID := s.nextStreamID.Add(1)
	streamCtx, cancelStream := context.WithCancel(stream.Context())
	defer cancelStream()

	srcAddr, hasSource := sourceFromContext(streamCtx)
	recvCh, recvDone := startStreamReaderWithDone(stream)
	sendWorkers := newStreamWorkerTracker()
	issuerWorkers := newStreamWorkerTracker()
	defer func() {
		cancelStream()
		limitResponse(stream.Context(), min(s.writeDeadline, finalWriteTimeout))
		// ADR-148 (amends ADR-144): gRPC cancels the RPC context only after Connect returns, so
		// Send and Recv are released then. Joining inside the handler would
		// always wait out the bound; the bounded joiner runs after return.
		sendDone := sendWorkers.doneChan()
		issuerDone := issuerWorkers.doneChan()
		go s.joinStreamWorkersAll(recvDone, sendDone, issuerDone)
	}()
	var selectedVer controlproto.ProtocolVersion
	sendWithDeadline := func(ctx context.Context, msg *controlv1.ControllerMessage) error {
		return s.sendWithDeadlineTrackedVersion(ctx, stream, msg, sendWorkers, selectedVer.Minor)
	}

	// Non-resetting authentication handshake deadline measured from stream start (ADR-046, ADR-067).
	// authCtx puts handler, database and send work under the same deadline (ADR-046).
	authCtx, cancelAuth := context.WithTimeout(streamCtx, s.handshakeDeadline)
	defer cancelAuth()
	authExpired := func() bool {
		return errors.Is(authCtx.Err(), context.DeadlineExceeded) && streamCtx.Err() == nil
	}
	deadlineErr := func() error {
		s.admission.recordHandshakeTimeout()
		return status.Error(codes.DeadlineExceeded, "authentication handshake deadline exceeded")
	}
	authFailure := func(err error) error {
		if authExpired() {
			return deadlineErr()
		}
		// AB-05: capacity signals are fixed texts the challenge handler owns and
		// agents back off on. Every other error is reduced to a category (AB-21).
		if st, ok := err.(interface{ GRPCStatus() *status.Status }); ok {
			if sv := st.GRPCStatus(); sv.Code() == codes.ResourceExhausted && len(sv.Details()) == 0 && publicCapacityMessages[sv.Message()] {
				return err
			}
		}
		return publicStreamError(err)
	}

	recvPreProof := func() (*controlv1.AgentMessage, error) {
		select {
		case <-streamCtx.Done():
			return nil, status.Error(codes.Canceled, "stream closed")
		case <-authCtx.Done():
			if authExpired() {
				return nil, deadlineErr()
			}
			return nil, status.Error(codes.Canceled, "stream closed")
		case res, ok := <-recvCh:
			if !ok {
				return nil, status.Error(codes.Canceled, "stream closed")
			}
			if res.err != nil {
				return nil, handshakeReceiveError(res.err)
			}
			return res.msg, nil
		}
	}

	// Step 1: Admit and validate VersionHelloRequest BEFORE parsing or challenge (ADR-060, ADR-083, ADR-167).
	helloMsg, err := s.recvAdmittedHello(streamCtx, recvPreProof, srcAddr, hasSource)
	if err != nil {
		return err
	}
	selectedVer, err = controlproto.NegotiateVersionForVersion(helloMsg.GetHello(), controlproto.MaxSupportedProtocolMinor)
	if err != nil {
		return status.Error(codes.FailedPrecondition, "unsupported protocol version")
	}
	if err := sendWithDeadline(authCtx, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Hello{
			Hello: &controlv1.VersionHelloResponse{
				SelectedMajor: selectedVer.Major,
				SelectedMinor: selectedVer.Minor,
			},
		},
	}); err != nil {
		return authFailure(err)
	}

	// Step 2: Admit and validate IssueMachineChallengeRequest (ADR-060, ADR-067).
	chalReq, err := s.recvAdmittedChallengeRequest(streamCtx, recvPreProof, srcAddr, hasSource, selectedVer.Minor)
	if err != nil {
		return err
	}
	if s.challengeHandler == nil {
		return status.Error(codes.FailedPrecondition, "authentication handler unavailable")
	}
	var machinePub [controlproto.Ed25519PublicKeySize]byte
	copy(machinePub[:], chalReq.GetMachinePublicKey())
	if err := s.admission.AdmitChallengeIdentity(machinePub); err != nil {
		return status.Error(codes.ResourceExhausted, "challenge identity rate exhausted")
	}
	challenge, err := s.challengeHandler.IssueChallenge(authCtx, IssueChallengeInput{
		StreamID:        streamID,
		SelectedVersion: selectedVer,
		Request:         chalReq,
		TrustedSource:   srcAddr,
		HasSource:       hasSource,
	})
	if err != nil {
		return authFailure(err)
	}
	if err := controlproto.ValidateMachineChallengeForVersion(challenge, selectedVer.Minor); err != nil {
		return status.Error(codes.Internal, "invalid challenge generated")
	}
	if err := sendWithDeadline(authCtx, &controlv1.ControllerMessage{
		Payload: &controlv1.ControllerMessage_Challenge{Challenge: challenge},
	}); err != nil {
		return authFailure(err)
	}

	// Step 3: Receive Proof or Enroll matching the stream-bound operation (ADR-067, ADR-167).
	authMsg, err := recvPreProof()
	if err != nil {
		return err
	}
	if err := controlproto.ValidateAgentMessageForVersion(authMsg, selectedVer.Minor); err != nil {
		return status.Error(codes.InvalidArgument, "malformed proof submission")
	}

	session, postAuthMsg, err := s.authenticateStream(authCtx, streamID, selectedVer, chalReq, challenge, authMsg)
	if err != nil {
		return authFailure(err)
	}
	// A handler that returns late is refused; a committed enrollment is recovered by retry (ADR-032).
	if authExpired() {
		return deadlineErr()
	}
	if err := sendWithDeadline(authCtx, postAuthMsg); err != nil {
		return authFailure(err)
	}
	cancelAuth()
	if session == nil {
		// The device waits for a user. It holds no stream meanwhile and asks again.
		return nil
	}

	// Step 4: Require P1-08 NetmapStreamer and bind 1 active stream per node (ADR-046, ADR-190).
	if s.netmapStreamer == nil {
		return status.Error(codes.FailedPrecondition, "netmap delivery unavailable")
	}
	defer s.registry.bindNode(session.NodeID, streamID, cancelStream)()

	// Wait for SubscribeNetmapRequest; any second hello or wrong message closes immediately.
	var netmapReq *controlv1.SubscribeNetmapRequest
	select {
	case <-streamCtx.Done():
		return status.Error(codes.Canceled, "stream closed")
	case res, ok := <-recvCh:
		if !ok {
			return status.Error(codes.Canceled, "stream closed")
		}
		if res.err != nil {
			return handshakeReceiveError(res.err)
		}
		if err := controlproto.ValidateAgentMessageForVersion(res.msg, selectedVer.Minor); err != nil {
			return status.Error(codes.InvalidArgument, "malformed netmap subscription")
		}
		if rotate := res.msg.GetRotateNodeKey(); rotate != nil {
			return s.rotateNodeKey(streamCtx, session, rotate, sendWithDeadline)
		}
		req := res.msg.GetNetmapRequest()
		if req == nil {
			return status.Error(codes.FailedPrecondition, "expected netmap subscription")
		}
		netmapReq = req
	}

	var sessionNetID, sessionNodeID store.ID
	if selectedVer.Minor >= 1 {
		sessionNetID, err = store.ParseID(session.NetworkID)
		if err != nil {
			return status.Error(codes.PermissionDenied, "control stream failed")
		}
		sessionNodeID, err = store.ParseID(session.NodeID)
		if err != nil {
			return status.Error(codes.PermissionDenied, "control stream failed")
		}
	}

	queue := newSubscriberQueue(controlproto.MaxSubscriberQueueEntries, controlproto.MaxSubscriberQueueBytes)
	queue.selectedMinor = selectedVer.Minor
	defer queue.Close()

	var wg sync.WaitGroup
	nowFn := time.Now
	if s.now != nil {
		nowFn = s.now
	}
	idle := newSendIdleTracker(nowFn)

	var tokenGate *relayTokenGate
	var discoReqs, routeReqs, exitReqs *discoGate
	var pathReqs *pathGate
	var replyCh, hintCh chan sideMessage
	readerErrCh := make(chan error, 1)
	if selectedVer.Minor >= 1 {
		tokenGate = newRelayTokenGate(nowFn)
		// One slot for each kind of reply that may wait: token, disco, home relay, candidates, routes, exit offer.
		replyCh = make(chan sideMessage, 6)
		hintCh = make(chan sideMessage, hintQueueSize)
		discoReqs = &discoGate{now: nowFn}
		routeReqs = &discoGate{now: nowFn}
		exitReqs = &discoGate{now: nowFn}
		pathReqs = &pathGate{now: nowFn}
		s.registry.acceptHints(session.NodeID, streamID, hintCh)
	}

	// Watch incoming stream messages: P1 closes on any message after SubscribeNetmapRequest;
	// P2 (1.1) accepts RelayTokenRequest (ADR-164), the disco messages (ADR-173, ADR-175)
	// and the path messages (ADR-180).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-streamCtx.Done():
				return
			case res, ok := <-recvCh:
				if !ok {
					cancelStream()
					queue.Close()
					return
				}
				if selectedVer.Minor < 1 {
					// P1 allows only one SubscribeNetmapRequest; any further message (including a
					// second hello) ends the stream immediately (ADR-067).
					cancelStream()
					queue.Close()
					return
				}
				if res.err != nil {
					if res.err != io.EOF {
						readerErrCh <- res.err
					}
					cancelStream()
					queue.Close()
					return
				}
				if err := controlproto.ValidateAgentMessageForVersion(res.msg, selectedVer.Minor); err != nil {
					readerErrCh <- status.Error(codes.InvalidArgument, "control stream failed")
					cancelStream()
					queue.Close()
					return
				}
				if res.msg.GetSetDiscoKey() != nil || res.msg.GetCallMeMaybeRequest() != nil {
					if err := discoReqs.admit(res.msg.GetSetDiscoKey() != nil); err != nil {
						readerErrCh <- err
						cancelStream()
						queue.Close()
						return
					}
					select {
					case replyCh <- sideMessage{msg: s.answerDisco(streamCtx, sessionNetID, sessionNodeID, res.msg), taken: discoReqs.release}:
					case <-streamCtx.Done():
						return
					}
					continue
				}
				if req := res.msg.GetSetExitOffer(); req != nil {
					if err := exitReqs.admit(true); err != nil {
						readerErrCh <- err
						cancelStream()
						queue.Close()
						return
					}
					select {
					case replyCh <- sideMessage{msg: s.answerExitOffer(streamCtx, sessionNetID, sessionNodeID, req), taken: exitReqs.release}:
					case <-streamCtx.Done():
						return
					}
					continue
				}
				if req := res.msg.GetSetAdvertisedRoutes(); req != nil {
					// Each request writes to the database, so it has the limit of a disco key.
					if err := routeReqs.admit(true); err != nil {
						readerErrCh <- err
						cancelStream()
						queue.Close()
						return
					}
					select {
					case replyCh <- sideMessage{msg: s.answerRoutes(streamCtx, sessionNetID, sessionNodeID, req), taken: routeReqs.release}:
					case <-streamCtx.Done():
						return
					}
					continue
				}
				if res.msg.GetSetHomeRelay() != nil || res.msg.GetPublishCandidates() != nil {
					// Before the first snapshot the hub has no view to check against.
					err := status.Error(codes.FailedPrecondition, "control stream failed")
					release := func() {}
					if queue.LastSnapshotLease() > 0 {
						release, err = pathReqs.admit(res.msg)
					}
					if err != nil {
						readerErrCh <- err
						cancelStream()
						queue.Close()
						return
					}
					select {
					case replyCh <- sideMessage{msg: s.answerPath(sessionNetID, sessionNodeID, streamID, res.msg), taken: release}:
					case <-streamCtx.Done():
						return
					}
					continue
				}
				tokReq := res.msg.GetRelayTokenRequest()
				if tokReq == nil {
					readerErrCh <- status.Error(codes.FailedPrecondition, "control stream failed")
					cancelStream()
					queue.Close()
					return
				}
				lease := queue.LastSnapshotLease()
				if lease <= 0 {
					readerErrCh <- status.Error(codes.FailedPrecondition, "control stream failed")
					cancelStream()
					queue.Close()
					return
				}
				if err := tokenGate.admit(tokReq.GetRequestId()); err != nil {
					readerErrCh <- err
					cancelStream()
					queue.Close()
					return
				}
				issuerWorkers.start()
				go func(req *controlv1.RelayTokenRequest, leaseExpires int64) {
					defer issuerWorkers.finish()
					var resp *controlv1.RelayTokenResponse
					if s.relayTokenIssuer == nil {
						resp = emptyRelayTokenResponse(req)
					} else {
						issueCtx, cancelIssue := context.WithTimeout(streamCtx, RelayTokenIssuerDeadline)
						issued, issueErr := s.relayTokenIssuer.IssueRelayTokens(issueCtx, sessionNetID, sessionNodeID, leaseExpires, req)
						cancelIssue()
						if issueErr != nil || controlproto.ValidateRelayTokenResponseMatchesRequest(req, issued) != nil {
							resp = emptyRelayTokenResponse(req)
						} else {
							resp = issued
						}
					}
					if streamCtx.Err() != nil {
						tokenGate.release()
						return
					}
					msg := &controlv1.ControllerMessage{
						Payload: &controlv1.ControllerMessage_RelayTokenResponse{
							RelayTokenResponse: resp,
						},
					}
					select {
					case replyCh <- sideMessage{msg: msg, taken: tokenGate.release}:
					case <-streamCtx.Done():
						tokenGate.release()
					}
				}(tokReq, lease)
			}
		}
	}()
	if netmapReq.GetAcceptsKeepalive() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			interval := s.keepaliveInterval
			if interval <= 0 {
				interval = controlproto.KeepaliveInterval
			}
			runKeepalive(streamCtx, queue, idle, interval, s.admission.recordKeepaliveSkipped)
		}()
	}

	writerErrCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		send := func(msg *controlv1.ControllerMessage) bool {
			if err := sendWithDeadline(streamCtx, msg); err != nil {
				cancelStream()
				queue.Close()
				writerErrCh <- err
				return false
			}
			return true
		}
		sendSide := func(side sideMessage) bool {
			// Release the in-flight slot before Send so an honest client that
			// receives this response and immediately sends the next request
			// cannot race ahead of the release (ADR-164).
			if side.taken != nil {
				side.taken()
			}
			if !send(side.msg) {
				return false
			}
			idle.Mark()
			return true
		}
		// On 1.0 both side channels are nil and never become ready.
		for {
			select {
			case <-streamCtx.Done():
				writerErrCh <- nil
				return
			case side := <-replyCh:
				if !sendSide(side) {
					return
				}
				continue
			case side := <-hintCh:
				if !sendSide(side) {
					return
				}
				continue
			default:
			}
			if msg, ok := queue.tryDequeue(); ok {
				if !send(msg) {
					return
				}
				continue
			}
			if selectedVer.Minor < 1 {
				msg, ok := queue.Dequeue(streamCtx)
				if !ok {
					writerErrCh <- nil
					return
				}
				if !send(msg) {
					return
				}
				continue
			}
			select {
			case <-streamCtx.Done():
				writerErrCh <- nil
				return
			case side := <-replyCh:
				if !sendSide(side) {
					return
				}
			case side := <-hintCh:
				if !sendSide(side) {
					return
				}
			case <-queue.ready:
			}
		}
	}()

	sender := &SubscriberSender{
		queue:     queue,
		admission: s.admission,
		cancel:    cancelStream,
		markSent:  idle.Mark,
	}
	streamErr := s.netmapStreamer.StreamNetmap(streamCtx, session, netmapReq, sender)
	cancelStream()
	queue.Close()
	wg.Wait()

	// The reader cancels the stream after a protocol violation, so its error is
	// the cause and the streamer's cancellation only the effect.
	select {
	case rErr := <-readerErrCh:
		return publicStreamError(rErr)
	default:
	}
	if streamErr != nil {
		return publicStreamError(streamErr)
	}
	select {
	case wErr := <-writerErrCh:
		return wErr
	default:
		return nil
	}
}

func (s *controlService) recvAdmittedHello(ctx context.Context, recv func() (*controlv1.AgentMessage, error), src netip.Addr, hasSrc bool) (*controlv1.AgentMessage, error) {
	rel, err := s.admission.AdmitHelloChallenge(src, hasSrc)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted, "hello admission exhausted")
	}
	defer rel()

	msg, err := recv()
	if err != nil {
		return nil, err
	}
	if err := controlproto.ValidateAgentMessageForVersion(msg, controlproto.MaxSupportedProtocolMinor); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed hello")
	}
	if msg.GetHello() == nil {
		return nil, status.Error(codes.FailedPrecondition, "expected hello message")
	}
	return msg, nil
}

func (s *controlService) recvAdmittedChallengeRequest(ctx context.Context, recv func() (*controlv1.AgentMessage, error), src netip.Addr, hasSrc bool, minor uint32) (*controlv1.IssueMachineChallengeRequest, error) {
	rel, err := s.admission.AdmitHelloChallenge(src, hasSrc)
	if err != nil {
		return nil, status.Error(codes.ResourceExhausted, "challenge admission exhausted")
	}
	defer rel()

	msg, err := recv()
	if err != nil {
		return nil, err
	}
	if err := controlproto.ValidateAgentMessageForVersion(msg, minor); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed challenge request")
	}
	req := msg.GetChallengeRequest()
	if req == nil {
		return nil, status.Error(codes.FailedPrecondition, "expected challenge request")
	}
	return req, nil
}

func (s *controlService) authenticateStream(
	ctx context.Context,
	streamID uint64,
	selectedVer controlproto.ProtocolVersion,
	chalReq *controlv1.IssueMachineChallengeRequest,
	challenge *controlv1.MachineChallenge,
	authMsg *controlv1.AgentMessage,
) (*AuthenticatedSession, *controlv1.ControllerMessage, error) {
	gate := func(key [controlproto.Ed25519PublicKeySize]byte) (func(), error) {
		rel, err := s.admission.AcquireProofVerification(key)
		if err != nil {
			return nil, status.Error(codes.ResourceExhausted, "proof verification budget exhausted")
		}
		return rel, nil
	}

	switch chalReq.GetOperation() {
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
		proof := authMsg.GetProof()
		if proof == nil {
			return nil, nil, status.Error(codes.FailedPrecondition, "expected proof message")
		}
		if !proofMatchesChallenge(proof, chalReq, challenge, selectedVer) {
			return nil, nil, status.Error(codes.PermissionDenied, "proof context mismatch")
		}
		session, err := s.challengeHandler.VerifyAndConsumeProof(ctx, VerifyProofInput{
			StreamID:        streamID,
			SelectedVersion: selectedVer,
			Proof:           proof,
		}, gate)
		if err != nil {
			return nil, nil, err
		}
		if session == nil || session.StreamID != streamID {
			return nil, nil, status.Error(codes.PermissionDenied, "invalid session binding")
		}
		return session, &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_ProofResult{
				ProofResult: &controlv1.MachineChallengeProofResponse{},
			},
		}, nil

	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
		enroll := authMsg.GetEnroll()
		if enroll == nil || enroll.GetProof() == nil {
			return nil, nil, status.Error(codes.FailedPrecondition, "expected enroll message")
		}
		if !proofMatchesChallenge(enroll.GetProof(), chalReq, challenge, selectedVer) {
			return nil, nil, status.Error(codes.PermissionDenied, "enroll proof context mismatch")
		}
		res, err := s.challengeHandler.VerifyAndEnroll(ctx, VerifyEnrollInput{
			StreamID:        streamID,
			SelectedVersion: selectedVer,
			Enroll:          enroll,
		}, gate)
		if err != nil {
			return nil, nil, err
		}
		if res != nil && res.Pending != nil && res.Session == nil && res.Self == nil && selectedVer.Minor >= 3 {
			return nil, &controlv1.ControllerMessage{
				Payload: &controlv1.ControllerMessage_EnrollPending{EnrollPending: res.Pending},
			}, nil
		}
		if res == nil || res.Session == nil || res.Self == nil || res.Session.StreamID != streamID {
			return nil, nil, status.Error(codes.PermissionDenied, "invalid enroll session binding")
		}
		return res.Session, &controlv1.ControllerMessage{
			Payload: &controlv1.ControllerMessage_EnrollResult{
				EnrollResult: &controlv1.EnrollResponse{Self: res.Self},
			},
		}, nil

	default:
		return nil, nil, status.Error(codes.InvalidArgument, "unsupported operation")
	}
}

func proofMatchesChallenge(
	proof *controlv1.ProveMachineChallengeRequest,
	chalReq *controlv1.IssueMachineChallengeRequest,
	challenge *controlv1.MachineChallenge,
	ver controlproto.ProtocolVersion,
) bool {
	if proof == nil || chalReq == nil || challenge == nil {
		return false
	}
	return equalBytes(proof.GetAttemptId(), challenge.GetAttemptId()) &&
		equalBytes(proof.GetMachinePublicKey(), chalReq.GetMachinePublicKey()) &&
		proof.GetOperation() == chalReq.GetOperation() &&
		proof.GetNetworkId() == chalReq.GetNetworkId() &&
		proof.GetNodeId() == chalReq.GetNodeId() &&
		proof.GetSelectedMajor() == ver.Major &&
		proof.GetSelectedMinor() == ver.Minor
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *controlService) sendWithDeadline(ctx context.Context, stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage], msg *controlv1.ControllerMessage) error {
	return s.sendWithDeadlineTracked(ctx, stream, msg, nil)
}

func (s *controlService) sendWithDeadlineTracked(ctx context.Context, stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage], msg *controlv1.ControllerMessage, tracker *streamWorkerTracker) error {
	return s.sendWithDeadlineTrackedVersion(ctx, stream, msg, tracker, controlproto.SupportedProtocolMinor)
}

func (s *controlService) sendWithDeadlineTrackedVersion(ctx context.Context, stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage], msg *controlv1.ControllerMessage, tracker *streamWorkerTracker, minor uint32) error {
	if err := controlproto.ValidateControllerMessageForVersion(msg, minor); err != nil {
		return status.Error(codes.Internal, "invalid outbound control message")
	}
	errCh := make(chan error, 1)
	if tracker != nil {
		tracker.start()
	}
	go func() {
		if tracker != nil {
			defer tracker.finish()
		}
		errCh <- stream.Send(msg)
	}()
	timer := time.NewTimer(s.writeDeadline)
	defer timer.Stop()
	select {
	case err := <-errCh:
		if err == nil && msg.GetKeepalive() != nil {
			s.admission.recordKeepaliveSent()
		}
		return publicStreamError(err)
	case <-timer.C:
		s.admission.recordWriteTimeout()
		return status.Error(codes.DeadlineExceeded, "stream write deadline exceeded")
	case <-ctx.Done():
		return status.Error(codes.Canceled, "stream context canceled")
	}
}

func (s *controlService) joinStreamWorkers(recvDone, sendDone <-chan struct{}) {
	s.joinStreamWorkersAll(recvDone, sendDone)
}

func (s *controlService) joinStreamWorkersAll(doneChs ...<-chan struct{}) {
	pending := make([]<-chan struct{}, 0, len(doneChs))
	for _, ch := range doneChs {
		if ch != nil {
			pending = append(pending, ch)
		}
	}
	if len(pending) == 0 {
		return
	}
	timeout := s.joinTimeout
	if timeout <= 0 {
		timeout = streamJoinTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	// Wait on each worker channel against the single shared deadline.
	timedOut := false
	for _, ch := range pending {
		if timedOut {
			select {
			case <-ch:
			default:
				s.reportStreamJoinTimeout()
			}
			continue
		}
		select {
		case <-ch:
		case <-timer.C:
			timedOut = true
			select {
			case <-ch:
			default:
				s.reportStreamJoinTimeout()
			}
		}
	}
}

func (s *controlService) reportStreamJoinTimeout() {
	if s.admission != nil {
		s.admission.recordStreamJoinTimeout()
	}
	log.Print("controller event component=zedhub-controller event=transport_error outcome=failure reason=failure")
}

// publicCapacityMessages are the fixed ResourceExhausted texts of internal/controller/challenge.
var publicCapacityMessages = map[string]bool{
	"challenge capacity reached":          true,
	"proof verification budget exhausted": true,
	"too many open requests":              true,
}

// publicStreamError preserves failure classes without exposing dependency errors,
// status details, or raw netmaps to the remote peer (P1-08, AB-21).
func publicStreamError(err error) error {
	if err == nil {
		return nil
	}
	// ADR-125: a clean receive EOF is a successful close, not a service fault.
	// Preserve only the sentinel; wrapped diagnostics still need AB-21 redaction.
	if err == io.EOF {
		return io.EOF
	}
	code := status.Code(err)
	switch {
	case errors.Is(err, context.Canceled):
		code = codes.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		code = codes.DeadlineExceeded
	case code == codes.Unknown:
		code = codes.Internal
	}
	return status.Error(code, "control stream failed")
}

// clientClosedError reports a client half-close before the netmap subscription.
// ADR-150: the peer sees Canceled with a fixed message, while errors.Is(io.EOF)
// keeps the ADR-125 eof category for the stream observer.
type clientClosedError struct{}

func (clientClosedError) Error() string { return "stream closed by client" }

func (clientClosedError) Unwrap() error { return io.EOF }

func (e clientClosedError) GRPCStatus() *status.Status {
	return status.New(codes.Canceled, e.Error())
}

func handshakeReceiveError(err error) error {
	if err == io.EOF {
		return clientClosedError{}
	}
	return err
}

func startStreamReader(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) <-chan streamRecvResult {
	ch, _ := startStreamReaderWithDone(stream)
	return ch
}

func startStreamReaderWithDone(stream grpc.BidiStreamingServer[controlv1.AgentMessage, controlv1.ControllerMessage]) (<-chan streamRecvResult, <-chan struct{}) {
	ch := make(chan streamRecvResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(ch)
		for {
			msg, err := stream.Recv()
			select {
			// AB-21: Recv diagnostics can carry raw peer input at any stream stage.
			case ch <- streamRecvResult{msg: msg, err: publicStreamError(err)}:
				if err != nil {
					return
				}
			case <-stream.Context().Done():
				return
			}
		}
	}()
	return ch, done
}
