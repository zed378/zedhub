// Package netmap implements controller-side per-node P1 netmap compilation,
// transactional outbox polling (ADR-070), snapshot-to-delta sequencer cutover
// (ADR-030, ADR-051), and the transport.NetmapStreamer seam.
package netmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/dnsconf"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	// DefaultPollInterval is the ADR-070 controller outbox poll interval (initial value).
	DefaultPollInterval = 1 * time.Second
	// DefaultLeaseDuration is the ADR-045 / ADR-051 maximum offline snapshot lease (initial value).
	DefaultLeaseDuration = 24 * time.Hour
	// DefaultKeyExpiryMargin is the ADR-045 / ADR-051 node-key expiry skew margin (initial value).
	DefaultKeyExpiryMargin = 5 * time.Minute

	outboxPollBatchLimit = 200
	// filterMinor is the first protocol 1.x that carries a policy filter (ADR-202).
	filterMinor = 2
	// ADR-103: retry bounds are initial values until measured.
	outboxRetryMin = time.Second
	outboxRetryMax = 30 * time.Second
)

// HubConfig configures the controller netmap compiler and outbox poller.
type HubConfig struct {
	Repo         store.Repository
	Registry     *transport.StreamRegistry
	Now          func() time.Time
	PollInterval time.Duration
	// HistoryEpoch is the durable serve-start base (ADR-114), not a wire epoch.
	// The hub reserves the low 32 bits for distinct subscription histories.
	HistoryEpoch uint64
	NewTicker    func(time.Duration) (<-chan time.Time, func())
	// OnPoll gets the result of each poll that a shutdown did not interrupt.
	OnPoll func(error)
}

// Hub compiles per-node minimal reciprocal views (ADR-029), sequences snapshot-to-delta
// cutovers (ADR-030, ADR-051), and polls committed outbox events (ADR-070).
type Hub struct {
	repo         store.Repository
	registry     streamRevoker
	now          func() time.Time
	pollInterval time.Duration
	newTicker    func(time.Duration) (<-chan time.Time, func())
	onPoll       func(error)

	epochMu      sync.Mutex
	historyEpoch uint64
	epochUsed    bool

	subsMu sync.Mutex
	subs   map[store.ID]*subscriberState
	// subsMu serializes admission with failure cancellation (ADR-103).
	pollUnavailable bool
	// pathsChanged names the networks with a path change that peers do not have
	// yet. Guarded by subsMu, as is subscriberState.paths.
	pathsChanged map[store.ID]struct{}

	pollMu        sync.Mutex
	lastPolledPos int64
	posInit       bool
}

var _ transport.NetmapStreamer = (*Hub)(nil)

type streamRevoker interface {
	RevokeStream(string, uint64) bool
}

type subscriberState struct {
	networkID     store.ID
	nodeID        store.ID
	streamID      uint64
	protocolMajor uint32
	protocolMinor uint32
	sender        *transport.SubscriberSender
	sendFn        func(*controlv1.NetmapEnvelope) error
	cancel        context.CancelFunc
	paths         publishedPaths

	mu                 sync.Mutex
	historyEpoch       uint64
	seq                uint64
	highWaterCommitPos int64
	policyRevision     uint64
	lastView           *controlv1.NetmapSnapshot
	overlay            []netip.Prefix
	initialized        bool

	// floorPos and floorSet are guarded by Hub.subsMu so OutboxFloor never
	// acquires sub.mu (which would invert the sub.mu -> subsMu lock order).
	floorPos int64
	floorSet bool
}

// NewHub constructs a fail-closed controller netmap Hub.
// Call NewHubContext for process-owned startup (ADR-114); this compatibility
// entry point has no caller cancellation or deadline.
func NewHub(cfg HubConfig) (*Hub, error) {
	return NewHubContext(context.Background(), cfg)
}

// NewHubContext keeps initial repository reads under the startup owner's
// cancellation and deadline, just like epoch reservation (ADR-114).
func NewHubContext(ctx context.Context, cfg HubConfig) (*Hub, error) {
	if cfg.Repo == nil {
		return nil, errors.New("controller netmap: repository required")
	}
	now := cfg.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = DefaultPollInterval
	}
	newTicker := cfg.NewTicker
	if newTicker == nil {
		newTicker = func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		}
	}
	if cfg.HistoryEpoch == 0 || cfg.HistoryEpoch > math.MaxUint32 {
		// ADR-114 / AB-10: never wrap the durable base or use a random fallback.
		return nil, errors.New("controller netmap: invalid history epoch base")
	}
	epoch := cfg.HistoryEpoch<<32 | 1
	h := &Hub{
		repo:         cfg.Repo,
		now:          now,
		pollInterval: pollInterval,
		newTicker:    newTicker,
		onPoll:       cfg.OnPoll,
		historyEpoch: epoch,
		subs:         make(map[store.ID]*subscriberState),
		pathsChanged: make(map[store.ID]struct{}),
	}
	if cfg.Registry != nil {
		h.registry = cfg.Registry
	}
	if err := h.ensureInitialCommitPos(ctx); err != nil {
		// AB-21: startup reads must not expose raw repository diagnostics either.
		switch {
		case errors.Is(err, context.Canceled):
			return nil, context.Canceled
		case errors.Is(err, context.DeadlineExceeded):
			return nil, context.DeadlineExceeded
		default:
			return nil, fmt.Errorf("controller netmap initial outbox cursor: %w", store.ErrStorage)
		}
	}
	return h, nil
}

// Run owns the polling schedule, including bounded ADR-103 recovery, until canceled.
func (h *Hub) Run(ctx context.Context) error {
	defer h.setPollUnavailable(true)
	delay, retry := h.pollInterval, outboxRetryMin
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		tickCh, stop := h.newTicker(delay)
		select {
		case <-ctx.Done():
			stop()
			return ctx.Err()
		case <-tickCh:
			stop()
		}
		if err := h.PollOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			delay = retry
			retry = min(retry*2, outboxRetryMax)
		} else {
			delay, retry = h.pollInterval, outboxRetryMin
		}
	}
}

// PollOnce reads newly committed outbox events and dispatches compiled deltas to
// matching active subscribers in commit order.
func (h *Hub) PollOnce(ctx context.Context) (pollErr error) {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	defer func() {
		h.setPollUnavailable(pollErr != nil)
		if h.onPoll != nil && ctx.Err() == nil {
			h.onPoll(pollErr)
		}
		if pollErr != nil {
			if ctx.Err() != nil {
				pollErr = ctx.Err()
			} else {
				// AB-21: repository diagnostics may contain credentials or raw data.
				pollErr = fmt.Errorf("controller netmap outbox poll: %w", store.ErrStorage)
			}
		}
	}()

	if err := h.pollOutboxLocked(ctx); err != nil {
		return err
	}
	h.dispatchPathChanges(ctx)
	return nil
}

func (h *Hub) pollOutboxLocked(ctx context.Context) error {
	if err := h.ensureInitialCommitPosLocked(ctx); err != nil {
		return err
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		events, err := h.repo.ListOutboxEventsAfter(ctx, h.lastPolledPos, outboxPollBatchLimit)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		h.dispatchEvents(ctx, events)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h.lastPolledPos = max(h.lastPolledPos, events[len(events)-1].CommitPos)
		if len(events) < outboxPollBatchLimit {
			return nil
		}
	}
}

func (h *Hub) setPollUnavailable(unavailable bool) {
	h.subsMu.Lock()
	defer h.subsMu.Unlock()
	h.pollUnavailable = unavailable
	if unavailable {
		for id, sub := range h.subs {
			if sub.cancel != nil {
				sub.cancel()
			}
			// ADR-103: recovery requires a fresh subscription, never a stale view.
			delete(h.subs, id)
		}
	}
}

// OutboxFloor returns the lowest outbox commit position that a live reader
// still needs: the poller, every active subscriber, and any subscription
// between its snapshot and catch-up. It returns (0, false) while the floor is
// not known.
func (h *Hub) OutboxFloor() (int64, bool) {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	if !h.posInit {
		return 0, false
	}
	floor := h.lastPolledPos

	h.subsMu.Lock()
	defer h.subsMu.Unlock()
	if h.pollUnavailable {
		return 0, false
	}
	for _, sub := range h.subs {
		if !sub.floorSet {
			return 0, false
		}
		if sub.floorPos < floor {
			floor = sub.floorPos
		}
	}
	return floor, true
}

func (h *Hub) ensureInitialCommitPos(ctx context.Context) error {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	return h.ensureInitialCommitPosLocked(ctx)
}

func (h *Hub) ensureInitialCommitPosLocked(ctx context.Context) error {
	if h.posInit {
		return nil
	}
	pos, err := h.repo.LatestOutboxCommitPos(ctx)
	if err != nil {
		return err
	}
	h.lastPolledPos = pos
	h.posInit = true
	return nil
}

// StreamNetmap authenticates the recipient/network binding, performs atomic snapshot
// cutover under the recipient's sequencer, and holds the stream open for deltas.
func (h *Hub) StreamNetmap(
	ctx context.Context,
	session *transport.AuthenticatedSession,
	req *controlv1.SubscribeNetmapRequest,
	sender *transport.SubscriberSender,
) error {
	if session == nil || sender == nil {
		return status.Error(codes.FailedPrecondition, "netmap session missing")
	}
	// ADR-048 / ADR-083 / ADR-167: netmap streaming must match the stream's negotiated hello version.
	if session.SelectedVersion.Major != controlproto.SupportedProtocolMajor ||
		session.SelectedVersion.Minor < controlproto.MinSupportedProtocolMinor ||
		session.SelectedVersion.Minor > controlproto.MaxSupportedProtocolMinor {
		return status.Error(codes.FailedPrecondition, "unsupported session protocol version")
	}
	if err := controlproto.ValidateSubscribeNetmapRequestForVersion(req, session.SelectedVersion.Minor); err != nil {
		return status.Error(codes.InvalidArgument, "invalid netmap subscription")
	}
	if req.GetProtocolMajor() != session.SelectedVersion.Major ||
		req.GetProtocolMinor() != session.SelectedVersion.Minor {
		return status.Error(codes.FailedPrecondition, "subscription protocol version mismatch")
	}
	netID, err := store.ParseID(session.NetworkID)
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid session network_id")
	}
	nodeID, err := store.ParseID(session.NodeID)
	if err != nil {
		return status.Error(codes.InvalidArgument, "invalid session node_id")
	}

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()

	sub := &subscriberState{
		networkID:     netID,
		nodeID:        nodeID,
		streamID:      session.StreamID,
		protocolMajor: session.SelectedVersion.Major,
		protocolMinor: session.SelectedVersion.Minor,
		sender:        sender,
		cancel:        cancelSub,
	}

	// Hold the per-view sequencer lock across registration, snapshot read, and catch-up
	// delta delivery so no outbox commit after HighWaterCommitPos is lost or reordered (ADR-051).
	sub.mu.Lock()
	h.subsMu.Lock()
	if h.pollUnavailable {
		h.subsMu.Unlock()
		sub.mu.Unlock()
		return status.Error(codes.Unavailable, "netmap outbox unavailable")
	}
	// ADR-030/067: a new authenticated subscription compiles a fresh snapshot,
	// never an exact replay. Allocate its history under registration ordering so
	// seq=1 cannot reuse a prior envelope identity, even after an apply failure.
	epoch, err := h.claimEpoch()
	if err != nil {
		h.subsMu.Unlock()
		sub.mu.Unlock()
		return err
	}
	sub.historyEpoch = epoch
	prev := h.subs[nodeID]
	h.subs[nodeID] = sub
	h.subsMu.Unlock()
	if prev != nil && prev.cancel != nil {
		prev.cancel()
	}

	defer func() {
		h.subsMu.Lock()
		if cur, ok := h.subs[nodeID]; ok && cur == sub {
			delete(h.subs, nodeID)
		}
		h.subsMu.Unlock()
	}()

	initErr := h.initializeSubscriberLocked(subCtx, sub)
	sub.mu.Unlock()
	if initErr != nil {
		return initErr
	}

	<-subCtx.Done()
	return nil
}

func (h *Hub) initializeSubscriberLocked(ctx context.Context, sub *subscriberState) error {
	snapInput, err := h.repo.ReadNetworkSnapshotForNode(ctx, sub.networkID, sub.nodeID)
	if err != nil {
		return mapStoreNetmapError(err)
	}
	now := h.now().UTC()
	nowUnix := now.Unix()
	// ADR-203: the version decides what the view contains, so a change of it needs
	// a new policy revision.
	contents := store.NetmapContents{Filter: sub.protocolMinor >= filterMinor, Routes: sub.protocolMinor >= controlproto.SubnetRoutesMinor, Exits: sub.protocolMinor >= controlproto.ExitNodesMinor}
	if contents != snapInput.Sent {
		if err := h.repo.SetNodeNetmapContents(ctx, sub.networkID, sub.nodeID, contents, nowUnix); err != nil {
			return mapStoreNetmapError(err)
		}
		if snapInput, err = h.repo.ReadNetworkSnapshotForNode(ctx, sub.networkID, sub.nodeID); err != nil {
			return mapStoreNetmapError(err)
		}
	}
	if snapInput.Recipient.Node.State != store.NodeStateActive {
		return status.Error(codes.PermissionDenied, "node membership is not active")
	}
	if !snapInput.Recipient.ActiveKey.Usable(nowUnix) {
		return status.Error(codes.PermissionDenied, "node key expired")
	}

	snapMsg, err := compileSnapshotViewForVersion(snapInput, nowUnix, sub.protocolMinor)
	if err != nil {
		return err
	}
	h.addPaths(snapMsg, sub.networkID, sub.protocolMinor)
	issued, expires, err := computeSnapshotLease(nowUnix, snapInput.Recipient.ActiveKey.ExpiresAt)
	if err != nil {
		return err
	}

	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:     sub.protocolMajor,
		ProtocolMinor:     sub.protocolMinor,
		NetworkId:         sub.networkID.String(),
		RecipientNodeId:   sub.nodeID.String(),
		HistoryEpoch:      sub.historyEpoch,
		Seq:               1,
		BaseSeq:           0,
		PolicyRevision:    snapInput.PolicyRevision,
		GeneratedUnixNs:   now.UnixNano(),
		LeaseIssuedUnixS:  issued,
		LeaseExpiresUnixS: expires,
		Payload: &controlv1.NetmapEnvelope_Snapshot{
			Snapshot: snapMsg,
		},
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, sub.protocolMinor); err != nil {
		return status.Error(codes.FailedPrecondition, "compiled snapshot failed P1 bounds")
	}
	if err := sub.sendEnvelope(env); err != nil {
		return err
	}

	sub.seq = 1
	sub.highWaterCommitPos = snapInput.HighWaterCommitPos
	sub.policyRevision = snapInput.PolicyRevision
	sub.lastView = snapMsg
	sub.overlay = overlayPrefixes(snapInput.Network)
	sub.initialized = true
	h.subsMu.Lock()
	sub.floorPos = snapInput.HighWaterCommitPos
	sub.floorSet = true
	h.subsMu.Unlock()

	// Catch up any commits committed between ReadNetworkSnapshotForNode and poller observation.
	for {
		catchup, err := h.repo.ListOutboxAfter(ctx, sub.networkID, sub.highWaterCommitPos, outboxPollBatchLimit)
		if err != nil {
			return mapStoreNetmapError(err)
		}
		if len(catchup) == 0 {
			break
		}
		if err := h.applyEventsToSubscriberLocked(ctx, sub, catchup); err != nil {
			return err
		}
		if len(catchup) < outboxPollBatchLimit {
			break
		}
	}
	return nil
}

// dispatchEvents applies one poll batch, in commit order, to its subscribers.
func (h *Hub) dispatchEvents(ctx context.Context, events []store.OutboxEvent) {
	byNetwork := make(map[store.ID][]store.OutboxEvent)
	for _, ev := range events {
		byNetwork[ev.NetworkID] = append(byNetwork[ev.NetworkID], ev)
	}
	h.subsMu.Lock()
	targets := make([]*subscriberState, 0, len(h.subs))
	for _, sub := range h.subs {
		if len(byNetwork[sub.networkID]) > 0 {
			targets = append(targets, sub)
		}
	}
	h.subsMu.Unlock()

	for _, sub := range targets {
		if ctx.Err() != nil {
			return
		}
		sub.mu.Lock()
		if !sub.initialized {
			sub.mu.Unlock()
			continue
		}
		if err := h.applyEventsToSubscriberLocked(ctx, sub, byNetwork[sub.networkID]); err != nil {
			sub.initialized = false
			sub.cancel()
		}
		sub.mu.Unlock()
	}
}

// applyEventsToSubscriberLocked combines a batch into one read and at most one
// delta (ADR-154). One read for each commit made a revocation wait 10 s behind
// 245 new grants. ADR-051/067: a revocation of the subscriber itself is never
// combined, because the state read may show the node active again.
func (h *Hub) applyEventsToSubscriberLocked(ctx context.Context, sub *subscriberState, events []store.OutboxEvent) error {
	if len(events) == 0 {
		return nil
	}
	for _, ev := range events {
		if ev.CommitPos > sub.highWaterCommitPos && revokesNode(ev, sub.nodeID) {
			return h.applyEventToSubscriberLocked(ctx, sub, ev)
		}
	}
	return h.applyEventToSubscriberLocked(ctx, sub, events[len(events)-1])
}

func revokesNode(ev store.OutboxEvent, nodeID store.ID) bool {
	return ev.ScopeNodeID != nil && *ev.ScopeNodeID == nodeID &&
		(ev.ChangeKind == "node.state.disabled" || ev.ChangeKind == "node.state.removed" || ev.ChangeKind == "node.state.expired")
}

func (h *Hub) applyEventToSubscriberLocked(ctx context.Context, sub *subscriberState, ev store.OutboxEvent) error {
	h.subsMu.Lock()
	current := h.subs[sub.nodeID]
	h.subsMu.Unlock()
	// ADR-051/067: a captured dispatch target cannot act on a replacement
	// whose fresh snapshot may already cover this event and later commits.
	if current != nil && current != sub {
		return status.Error(codes.Canceled, "netmap subscription replaced")
	}
	if ev.CommitPos <= sub.highWaterCommitPos {
		return nil
	}

	// If the event explicitly disabled, expired, or removed the subscriber itself,
	// terminate the active stream immediately without disclosing peers (ADR-032, ADR-048).
	if revokesNode(ev, sub.nodeID) {
		sub.highWaterCommitPos = ev.CommitPos
		h.revokeSubscriber(sub)
		return status.Error(codes.PermissionDenied, "node membership revoked")
	}

	snapInput, err := h.repo.ReadNetworkSnapshotForNode(ctx, sub.networkID, sub.nodeID)
	if err != nil {
		if errors.Is(err, store.ErrInvalidTransition) || errors.Is(err, store.ErrNotFound) {
			sub.highWaterCommitPos = ev.CommitPos
			h.revokeSubscriber(sub)
			return status.Error(codes.PermissionDenied, "node membership is not active")
		}
		return mapStoreNetmapError(err)
	}

	now := h.now().UTC()
	nowUnix := now.Unix()
	// ADR-045 / AB-13: subtract the margin from a positive expiry so an
	// extreme wall clock cannot wrap the cutoff and preserve expired authority.
	expiryMargin := int64(DefaultKeyExpiryMargin / time.Second)
	if snapInput.Recipient.Node.State != store.NodeStateActive ||
		snapInput.Recipient.ActiveKey.ExpiresAt <= expiryMargin ||
		snapInput.Recipient.ActiveKey.ExpiresAt-expiryMargin <= nowUnix {
		sub.highWaterCommitPos = ev.CommitPos
		h.revokeSubscriber(sub)
		return status.Error(codes.PermissionDenied, "node membership inactive or key expired")
	}

	nextSnap, err := compileSnapshotViewForVersion(snapInput, nowUnix, sub.protocolMinor)
	if err != nil {
		return err
	}
	h.addPaths(nextSnap, sub.networkID, sub.protocolMinor)
	rev := snapInput.PolicyRevision
	if rev < sub.policyRevision {
		return status.Error(codes.Internal, "policy revision regression")
	}
	if err := checkRelayMapSuccessor(sub.lastView.GetRelayMap(), nextSnap.GetRelayMap()); err != nil {
		return err
	}
	// ADR-051/067: a read-ahead snapshot must not skip queued revocations
	// of this stream, even if membership has since become active again.
	sub.highWaterCommitPos = ev.CommitPos
	if err := h.sendDeltaLocked(sub, nextSnap, rev, now); err != nil {
		return err
	}
	h.subsMu.Lock()
	if sub.floorSet && sub.floorPos < ev.CommitPos {
		sub.floorPos = ev.CommitPos
	}
	h.subsMu.Unlock()
	return nil
}

// sendDeltaLocked sends the difference between the last sent view and nextSnap.
func (h *Hub) sendDeltaLocked(sub *subscriberState, nextSnap *controlv1.NetmapSnapshot, rev uint64, now time.Time) error {
	// The policy of a network never ends (ADR-201). A delta could not say that it did.
	if sub.lastView.GetPolicyFilter() != nil && nextSnap.GetPolicyFilter() == nil {
		return status.Error(codes.Aborted, "policy filter disappeared")
	}
	delta := compileDelta(sub.lastView, nextSnap)
	if delta == nil {
		// ADR-051: unchanged content still establishes the committed revision
		// floor for later regression and same-revision authorization checks.
		sub.policyRevision = rev
		return nil
	}

	// ADR-030: never wrap uint64 sequence in place; rollover starts a fresh history_epoch on reconnect.
	if sub.seq == math.MaxUint64 {
		h.rotateEpoch(sub.historyEpoch)
		return status.Error(codes.Aborted, "sequence epoch rollover")
	}

	nextSeq := sub.seq + 1
	if rev == sub.policyRevision {
		prevAuth, errPrev := netmapdigest.AuthorizationDigestForVersion(sub.lastView, sub.protocolMinor)
		nextAuth, errNext := netmapdigest.AuthorizationDigestForVersion(nextSnap, sub.protocolMinor)
		if errPrev != nil || errNext != nil || prevAuth != nextAuth {
			// ADR-051: never emit a delta that alters effective authorization under the same revision.
			return status.Error(codes.Aborted, "policy changed without revision increment")
		}
		if discoKeysChanged(sub.lastView, nextSnap) {
			return status.Error(codes.Aborted, "disco key changed without revision increment")
		}
	}

	env := &controlv1.NetmapEnvelope{
		ProtocolMajor:   sub.protocolMajor,
		ProtocolMinor:   sub.protocolMinor,
		NetworkId:       sub.networkID.String(),
		RecipientNodeId: sub.nodeID.String(),
		HistoryEpoch:    sub.historyEpoch,
		Seq:             nextSeq,
		BaseSeq:         sub.seq,
		PolicyRevision:  rev,
		GeneratedUnixNs: now.UnixNano(),
		Payload: &controlv1.NetmapEnvelope_Delta{
			Delta: delta,
		},
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, sub.protocolMinor); err != nil {
		return status.Error(codes.FailedPrecondition, "compiled delta failed P1 bounds")
	}
	if err := sub.sendEnvelope(env); err != nil {
		return err
	}

	sub.seq = nextSeq
	sub.policyRevision = rev
	sub.lastView = nextSnap
	return nil
}

func (h *Hub) revokeSubscriber(sub *subscriberState) {
	if h.registry == nil {
		return
	}
	h.subsMu.Lock()
	defer h.subsMu.Unlock()
	// ADR-144 / AB-13: transport registration may advance before hub cleanup.
	// Scope cancellation to this authenticated RPC, never its replacement.
	if h.subs[sub.nodeID] == sub {
		h.registry.RevokeStream(sub.nodeID.String(), sub.streamID)
	}
}

func (h *Hub) currentEpoch() uint64 {
	h.epochMu.Lock()
	defer h.epochMu.Unlock()
	return h.historyEpoch
}

func (h *Hub) claimEpoch() (uint64, error) {
	h.epochMu.Lock()
	defer h.epochMu.Unlock()
	if h.epochUsed {
		if h.historyEpoch&math.MaxUint32 == math.MaxUint32 {
			// ADR-114, AB-10: exhaustion must never enter the next durable base.
			return 0, status.Error(codes.ResourceExhausted, "netmap history exhausted")
		}
		h.historyEpoch++
	}
	h.epochUsed = true
	return h.historyEpoch, nil
}

func (h *Hub) rotateEpoch(oldEpoch uint64) {
	h.epochMu.Lock()
	defer h.epochMu.Unlock()
	if h.historyEpoch == oldEpoch {
		if h.historyEpoch&math.MaxUint32 < math.MaxUint32 {
			h.historyEpoch++
			h.epochUsed = false
		} else {
			h.epochUsed = true
		}
	}
}

func compileSnapshotView(in *store.NetmapSnapshotInput, nowUnix int64) (*controlv1.NetmapSnapshot, error) {
	return compileSnapshotViewForVersion(in, nowUnix, controlproto.SupportedProtocolMinor)
}

func compileSnapshotViewForVersion(in *store.NetmapSnapshotInput, nowUnix int64, minor uint32) (*controlv1.NetmapSnapshot, error) {
	if in == nil {
		return nil, status.Error(codes.Internal, "missing snapshot input")
	}
	v4 := netip.AddrFrom4(in.Recipient.Allocation.IPv4).String() + "/32"
	v6 := netip.AddrFrom16(in.Recipient.Allocation.IPv6).String() + "/128"
	self := &controlv1.SelfNode{
		NodeId:              in.Recipient.Node.NodeID.String(),
		NetworkId:           in.Recipient.Node.NetworkID.String(),
		LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
		NodePublicKey:       append([]byte(nil), in.Recipient.ActiveKey.NodePubKey[:]...),
		Addresses:           []string{v4, v6},
		NodeKeyExpiresUnixS: in.Recipient.ActiveKey.ExpiresAt,
	}

	if minor >= controlproto.DNSMinor {
		self.NodeName = dnsLabel(in.Recipient.Node.Name)
	}

	peers := make([]*controlv1.PeerView, 0, len(in.Peers))
	grants := make([]*controlv1.InboundEchoGrant, 0, len(in.Peers))
	var filter *controlv1.PolicyFilter
	if in.PolicyActive && minor >= filterMinor {
		filter = &controlv1.PolicyFilter{}
	}
	// ADR-214, ADR-216: an older agent gets the rest of its view without these.
	withRoutes := filter != nil && minor >= controlproto.SubnetRoutesMinor
	withExits := filter != nil && minor >= controlproto.ExitNodesMinor
	echoOnly := true
	for _, p := range in.Peers {
		if p.Node.NetworkID != in.Recipient.Node.NetworkID {
			return nil, status.Error(codes.Internal, "cross-network peer in snapshot input")
		}
		if p.Node.NodeID == in.Recipient.Node.NodeID {
			return nil, status.Error(codes.Internal, "self node in snapshot peers")
		}
		if p.Node.State != store.NodeStateActive || !p.ActiveKey.Usable(nowUnix) {
			continue
		}
		// ADR-029: minimal reciprocal view includes only peers with a permission.
		if !p.HasPermission(withRoutes, withExits) {
			continue
		}
		echoOnly = echoOnly && isEchoPair(p.Inbound) && isEchoPair(p.Outbound)
		p4 := netip.AddrFrom4(p.Allocation.IPv4).String() + "/32"
		p6 := netip.AddrFrom16(p.Allocation.IPv6).String() + "/128"
		var endpoints []string
		if p.Node.Endpoint != "" {
			endpoints = []string{p.Node.Endpoint}
		}
		view := &controlv1.PeerView{
			NodeId:              p.Node.NodeID.String(),
			NodePublicKey:       append([]byte(nil), p.ActiveKey.NodePubKey[:]...),
			AllowedIps:          []string{p4, p6},
			Endpoints:           endpoints,
			LifecycleState:      controlv1.NodeLifecycleState_NODE_LIFECYCLE_STATE_ACTIVE,
			NodeKeyExpiresUnixS: p.ActiveKey.ExpiresAt,
			MayInitiateEcho:     p.MayInitiateEcho,
		}
		// ADR-167: a 1.0 stream never carries the field.
		if minor >= controlproto.DNSMinor {
			view.NodeName = dnsLabel(p.Node.Name)
		}
		if minor >= 1 && p.ActiveKey.DiscoPubKey != nil {
			view.DiscoPublicKey = append([]byte(nil), p.ActiveKey.DiscoPubKey[:]...)
		}
		peers = append(peers, view)
		if filter != nil {
			filter.InboundRules = appendRules(filter.InboundRules, view.NodeId, p.Inbound)
			filter.OutboundRules = appendRules(filter.OutboundRules, view.NodeId, p.Outbound)
			if withRoutes {
				for _, r := range p.Routes {
					view.Routes = append(view.Routes, r.String())
				}
				filter.InboundRouteRules = appendRouteRules(filter.InboundRouteRules, view.NodeId, p.RoutesIn)
				filter.OutboundRouteRules = appendRouteRules(filter.OutboundRouteRules, view.NodeId, p.RoutesOut)
			}
			if withExits {
				filter.InboundExitRules = appendRules(filter.InboundExitRules, view.NodeId, p.ExitsIn)
				filter.OutboundExitRules = appendRules(filter.OutboundExitRules, view.NodeId, p.ExitsOut)
			}
		} else if p.InboundGrantID != nil {
			grants = append(grants, &controlv1.InboundEchoGrant{
				GrantId:      p.InboundGrantID.String(),
				SourceNodeId: p.Node.NodeID.String(),
				SourceIps:    []string{p4, p6},
			})
		}
	}

	if in.PolicyActive && filter == nil && !echoOnly {
		// ADR-202: an agent that cannot be told all its rules gets none.
		peers, grants = nil, nil
	}
	if len(peers) > controlproto.MaxPeersPerView {
		return nil, status.Error(codes.FailedPrecondition, "peer count exceeds P1 maximum")
	}
	if len(grants) > controlproto.MaxInboundGrantsPerView {
		return nil, status.Error(codes.FailedPrecondition, "inbound grant count exceeds P1 maximum")
	}

	slices.SortFunc(peers, func(a, b *controlv1.PeerView) int {
		return strings.Compare(a.GetNodeId(), b.GetNodeId())
	})
	slices.SortFunc(grants, func(a, b *controlv1.InboundEchoGrant) int {
		if c := strings.Compare(a.GetSourceNodeId(), b.GetSourceNodeId()); c != 0 {
			return c
		}
		return strings.Compare(a.GetGrantId(), b.GetGrantId())
	})
	// The rules of one peer are in order already.
	for _, rules := range [][]*controlv1.PolicyRule{filter.GetInboundRules(), filter.GetOutboundRules(), filter.GetInboundExitRules(), filter.GetOutboundExitRules()} {
		slices.SortStableFunc(rules, func(a, b *controlv1.PolicyRule) int {
			return strings.Compare(a.GetPeerNodeId(), b.GetPeerNodeId())
		})
	}
	for _, rules := range [][]*controlv1.RouteRule{filter.GetInboundRouteRules(), filter.GetOutboundRouteRules()} {
		slices.SortStableFunc(rules, func(a, b *controlv1.RouteRule) int {
			return strings.Compare(a.GetPeerNodeId(), b.GetPeerNodeId())
		})
	}

	var relayMap *controlv1.RelayMap
	// ADR-167: protocol 1.0 never carries relay_map so Phase 1 agents and digests stay unchanged.
	if minor >= 1 {
		var err error
		relayMap, err = compileRelayMap(in.RelayMap)
		if err != nil {
			return nil, err
		}
	}

	snap := &controlv1.NetmapSnapshot{
		Self:          self,
		Peers:         peers,
		InboundGrants: grants,
		RelayMap:      relayMap,
		PolicyFilter:  filter,
	}
	if minor >= controlproto.DNSMinor {
		snap.DnsConfig = compileDNSConfig(in)
	}
	return snap, nil
}

// dnsLabel leaves a name out that is not a DNS label. It is never rewritten,
// because two nodes could then share it (ADR-209).
func dnsLabel(name string) string {
	if !dnsconf.ValidLabel(name) {
		return ""
	}
	return name
}

func compileDNSConfig(in *store.NetmapSnapshotInput) *controlv1.DnsConfig {
	if in.DNS == nil {
		return nil
	}
	cfg := &controlv1.DnsConfig{
		BaseDomain:  in.DNS.BaseDomain,
		NetworkName: in.DNS.NetworkName,
	}
	// The stored text need not be in the canonical form that agents check.
	for _, p := range overlayPrefixes(in.Network) {
		cfg.OverlayPrefixes = append(cfg.OverlayPrefixes, p.String())
	}
	for _, r := range in.DNS.SplitRoutes {
		cfg.SplitRoutes = append(cfg.SplitRoutes, &controlv1.SplitDnsRoute{Domain: r.Domain, Servers: r.Servers})
	}
	return cfg
}

// isEchoPair tells whether protocol 1.0 and 1.1 can express the permissions of
// one direction: ping in both address families or nothing.
func isEchoPair(perms []store.PeerPermission) bool {
	return len(perms) == 0 || len(perms) == 2 && perms[0].Protocol == "echo" && perms[1].Protocol == "echo" && perms[0].IPv6 != perms[1].IPv6
}

func appendRules(rules []*controlv1.PolicyRule, peerID string, perms []store.PeerPermission) []*controlv1.PolicyRule {
	for _, p := range perms {
		r := &controlv1.PolicyRule{PeerNodeId: peerID, Family: controlv1.AddressFamily_ADDRESS_FAMILY_IPV4}
		if p.IPv6 {
			r.Family = controlv1.AddressFamily_ADDRESS_FAMILY_IPV6
		}
		r.Protocol, r.DestinationPorts = ruleProtocol(p.Protocol), rulePorts(p.Ports)
		rules = append(rules, r)
	}
	return rules
}

func appendRouteRules(rules []*controlv1.RouteRule, peerID string, perms []store.RoutePermission) []*controlv1.RouteRule {
	for _, p := range perms {
		rules = append(rules, &controlv1.RouteRule{
			PeerNodeId: peerID, DestinationPrefix: p.Destination.String(),
			Protocol: ruleProtocol(p.Protocol), DestinationPorts: rulePorts(p.Ports),
		})
	}
	return rules
}

// ruleProtocol leaves an unknown protocol unspecified, which the validation refuses.
func ruleProtocol(name string) controlv1.RuleProtocol {
	switch name {
	case "echo":
		return controlv1.RuleProtocol_RULE_PROTOCOL_ECHO
	case "tcp":
		return controlv1.RuleProtocol_RULE_PROTOCOL_TCP
	case "udp":
		return controlv1.RuleProtocol_RULE_PROTOCOL_UDP
	}
	return controlv1.RuleProtocol_RULE_PROTOCOL_UNSPECIFIED
}

func rulePorts(spans []store.PortSpan) []*controlv1.PortRange {
	var out []*controlv1.PortRange
	for _, x := range spans {
		out = append(out, &controlv1.PortRange{FromPort: uint32(x.From), ToPort: uint32(x.To)})
	}
	return out
}

// checkRelayMapSuccessor refuses to send a relay map that is older than the last
// one on the stream, or that differs under the same revision. The authorization
// digest does not cover the relay map, so this check stands alone (ADR-171).
func checkRelayMapSuccessor(prev, next *controlv1.RelayMap) error {
	if prev == nil {
		return nil
	}
	if next == nil || next.GetRevision() < prev.GetRevision() {
		return status.Error(codes.Internal, "relay map revision regression")
	}
	if next.GetRevision() == prev.GetRevision() && !proto.Equal(prev, next) {
		return status.Error(codes.Aborted, "relay map changed without revision increment")
	}
	return nil
}

// discoKeysChanged reports whether a peer that is in both views has another disco
// key. The authorization digest does not cover these keys (ADR-174).
func discoKeysChanged(prev, next *controlv1.NetmapSnapshot) bool {
	keys := make(map[string][]byte, len(prev.GetPeers()))
	for _, p := range prev.GetPeers() {
		keys[p.GetNodeId()] = p.GetDiscoPublicKey()
	}
	for _, p := range next.GetPeers() {
		if old, ok := keys[p.GetNodeId()]; ok && !bytes.Equal(old, p.GetDiscoPublicKey()) {
			return true
		}
	}
	return false
}

// compileRelayMap builds a validated protocol 1.1 RelayMap containing only public
// connection metadata (no identity key or internal fields). Revision 0 means no
// relay was ever configured, so nil is returned (P2-04 section 9.3, ADR-167).
func compileRelayMap(view *store.RelayMapView) (*controlv1.RelayMap, error) {
	if view == nil || view.Revision == 0 {
		return nil, nil
	}
	if len(view.Relays) > controlproto.MaxEnabledRelays {
		return nil, status.Error(codes.FailedPrecondition, "relay count exceeds maximum")
	}
	entries := make([]*controlv1.RelayEntry, 0, len(view.Relays))
	for _, r := range view.Relays {
		if !r.Enabled || r.RemovedAt != nil {
			continue
		}
		var addrs []string
		if r.IPv4Addr != nil {
			addrs = append(addrs, netip.AddrFrom4(*r.IPv4Addr).String())
		}
		if r.IPv6Addr != nil {
			addrs = append(addrs, netip.AddrFrom16(*r.IPv6Addr).String())
		}
		entries = append(entries, &controlv1.RelayEntry{
			RelayId:       r.RelayID.String(),
			Hostname:      r.Hostname,
			TlsServerName: r.TLSServerName,
			TcpPort:       uint32(r.TCPPort),
			UdpRelayPort:  uint32(r.UDPRelayPort),
			UdpStunPort:   uint32(r.UDPSTUNPort),
			Addresses:     addrs,
		})
	}
	slices.SortFunc(entries, func(a, b *controlv1.RelayEntry) int {
		return strings.Compare(a.GetRelayId(), b.GetRelayId())
	})
	rm := &controlv1.RelayMap{
		Revision: view.Revision,
		Relays:   entries,
	}
	if err := controlproto.ValidateRelayMap(rm); err != nil {
		return nil, status.Error(codes.FailedPrecondition, "compiled relay map failed bounds")
	}
	return rm, nil
}

func computeSnapshotLease(issuedUnix, nodeKeyExpiresUnix int64) (int64, int64, error) {
	if issuedUnix <= 0 {
		issuedUnix = 1
	}
	margin := int64(DefaultKeyExpiryMargin / time.Second)
	if nodeKeyExpiresUnix <= margin {
		return 0, 0, status.Error(codes.PermissionDenied, "node key within 5m expiry margin")
	}
	keyCutoff := nodeKeyExpiresUnix - margin
	if keyCutoff <= issuedUnix {
		return 0, 0, status.Error(codes.PermissionDenied, "node key within 5m expiry margin")
	}
	expires := keyCutoff
	// ADR-045 / AB-13: compare positive cutoffs before adding the lease so
	// an extreme wall clock cannot overflow an otherwise valid key cutoff.
	leaseSeconds := int64(DefaultLeaseDuration / time.Second)
	if keyCutoff-issuedUnix > leaseSeconds {
		expires = issuedUnix + leaseSeconds
	}
	return issuedUnix, expires, nil
}

func compileDelta(prev, next *controlv1.NetmapSnapshot) *controlv1.NetmapDelta {
	var delta controlv1.NetmapDelta
	changed := false

	if !proto.Equal(prev.GetSelf(), next.GetSelf()) {
		delta.SelfUpdate = proto.Clone(next.GetSelf()).(*controlv1.SelfNode)
		changed = true
	}

	prevByID := make(map[string]*controlv1.PeerView, len(prev.GetPeers()))
	for _, p := range prev.GetPeers() {
		prevByID[p.GetNodeId()] = p
	}
	nextByID := make(map[string]*controlv1.PeerView, len(next.GetPeers()))
	for _, p := range next.GetPeers() {
		nextByID[p.GetNodeId()] = p
		oldP, ok := prevByID[p.GetNodeId()]
		// Hard rule 16: proto.Equal preserves compatibility for additive PeerView fields.
		if !ok || !proto.Equal(oldP, p) {
			delta.UpsertPeers = append(delta.UpsertPeers, proto.Clone(p).(*controlv1.PeerView))
			changed = true
		}
	}
	for id := range prevByID {
		if _, ok := nextByID[id]; !ok {
			delta.RemovePeerIds = append(delta.RemovePeerIds, id)
			changed = true
		}
	}
	slices.Sort(delta.RemovePeerIds)
	slices.SortFunc(delta.UpsertPeers, func(a, b *controlv1.PeerView) int {
		return strings.Compare(a.GetNodeId(), b.GetNodeId())
	})

	if !grantsSliceEqual(prev.GetInboundGrants(), next.GetInboundGrants()) {
		grantsCopy := make([]*controlv1.InboundEchoGrant, len(next.GetInboundGrants()))
		for i, g := range next.GetInboundGrants() {
			grantsCopy[i] = proto.Clone(g).(*controlv1.InboundEchoGrant)
		}
		delta.FilterUpdate = &controlv1.InboundFilterUpdate{
			ReplaceAll: true,
			Grants:     grantsCopy,
		}
		changed = true
	}

	if !proto.Equal(prev.GetPolicyFilter(), next.GetPolicyFilter()) && next.GetPolicyFilter() != nil {
		delta.PolicyFilterUpdate = proto.Clone(next.GetPolicyFilter()).(*controlv1.PolicyFilter)
		changed = true
	}
	if !proto.Equal(prev.GetRelayMap(), next.GetRelayMap()) && next.GetRelayMap() != nil {
		delta.RelayMapUpdate = proto.Clone(next.GetRelayMap()).(*controlv1.RelayMap)
		changed = true
	}
	if !proto.Equal(prev.GetDnsConfig(), next.GetDnsConfig()) {
		// An empty configuration turns DNS off (ADR-209).
		delta.DnsConfigUpdate = &controlv1.DnsConfig{}
		if next.GetDnsConfig() != nil {
			delta.DnsConfigUpdate = proto.Clone(next.GetDnsConfig()).(*controlv1.DnsConfig)
		}
		changed = true
	}

	if !changed {
		return nil
	}
	return &delta
}

func grantsSliceEqual(a, b []*controlv1.InboundEchoGrant) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func mapStoreNetmapError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "stream canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "netmap read timed out")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrInvalidTransition):
		return status.Error(codes.PermissionDenied, "node membership is not active")
	case errors.Is(err, store.ErrBusy):
		return status.Error(codes.Unavailable, "controller storage busy")
	default:
		return status.Error(codes.Internal, "netmap compilation failed")
	}
}

func (sub *subscriberState) sendEnvelope(env *controlv1.NetmapEnvelope) error {
	if sub.sendFn != nil {
		return sub.sendFn(env)
	}
	return sub.sender.Send(env)
}
