// Package netmap implements the agent-side P1 netmap receiver, validator,
// sequence state machine, monotonic lease tracker, and control.NetmapHandler seam
// (P1-08, ADR-030, ADR-045, ADR-051, ADR-088, ADR-090).
package netmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/agent/control"
	"github.com/zed378/zedhub/internal/controlproto"
	"github.com/zed378/zedhub/internal/netmapdigest"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	// MaxSnapshotLease is the ADR-045 / ADR-051 offline lease ceiling (initial value).
	MaxSnapshotLease = 24 * time.Hour
	// NodeKeyExpiryMargin is the ADR-045 / ADR-051 early stop margin before key expiry (initial value).
	NodeKeyExpiryMargin = 5 * time.Minute
)

var (
	// ErrIdentityMismatch indicates an envelope targeted a different network, node, or key.
	ErrIdentityMismatch = errors.New("agent netmap: recipient or key identity mismatch")
	// ErrSequenceDivergence indicates a gap, stale seq, wrong base_seq, or epoch mismatch requiring resync.
	ErrSequenceDivergence = errors.New("agent netmap: sequence or epoch divergence")
	// ErrConflictingDuplicate indicates identical (epoch, seq) with a different envelope digest.
	ErrConflictingDuplicate = errors.New("agent netmap: conflicting duplicate envelope")
	// ErrPolicyRevisionConflict indicates a revision regression or same revision with altered effective policy.
	ErrPolicyRevisionConflict = errors.New("agent netmap: policy revision integrity conflict")
	// ErrLeaseExpired indicates the monotonic offline snapshot lease or key window expired.
	ErrLeaseExpired = errors.New("agent netmap: snapshot lease expired")
	// ErrMissingNodeID indicates the local node_id has not been bound via configuration or enrollment.
	ErrMissingNodeID = errors.New("agent netmap: local node_id not bound")
)

// CandidateView contains a validated, materialized view ready for SG-16 deny-barrier application.
type CandidateView struct {
	SourceEnvelope    *controlv1.NetmapEnvelope
	EffectiveView     *controlv1.NetmapSnapshot
	ProtocolMinor     uint32
	EnvelopeDigest    [32]byte
	AuthDigest        [32]byte
	HistoryEpoch      uint64
	Seq               uint64
	PolicyRevision    uint64
	IsSnapshot        bool
	LeaseIssuedUnixS  int64
	LeaseExpiresUnixS int64
	LeaseDuration     time.Duration
	MonotonicDeadline time.Time
	// BaseDeadline and PeerExpiry are described at admission.View (ADR-205).
	BaseDeadline time.Time
	PeerExpiry   bool
}

// ViewApplier is the P1-09 / P1-10 data-plane installation seam.
type ViewApplier interface {
	ApplyView(ctx context.Context, view CandidateView) error
	OnIntegrityError(ctx context.Context, err error)
}

// StatusSnapshot exposes sanitized synchronization metadata for zedhub status (AB-21).
type StatusSnapshot struct {
	HasInstalled      bool
	HistoryEpoch      uint64
	Seq               uint64
	PolicyRevision    uint64
	RevisionFloor     uint64
	LeaseIssuedUnixS  int64
	LeaseExpiresUnixS int64
	LeaseExpired      bool
	PeerCount         int
	InboundGrantCount int
}

// AuthorizedPeer is a copied installed peer projection for local diagnostics and
// echo selection (ADR-055, ADR-099, AB-12). The key is public, for handshake lookup.
type AuthorizedPeer struct {
	NodeID            string
	Name              string // Empty before protocol 1.4.
	NodePublicKey     [controlproto.WireGuardPublicKeySize]byte
	DiscoPublicKey    [controlproto.DiscoPublicKeySize]byte // Zero when the peer has none.
	Addresses         []netip.Addr
	EchoAddresses     []netip.Addr
	MayInitiateEcho   bool
	LeaseExpiresUnixS int64
}

// SetEchoAddresses projects a validated filter onto this peer's assigned
// addresses. The legacy flag cannot express one family alone (ADR-202).
func (p *AuthorizedPeer) SetEchoAddresses(filter *controlv1.PolicyFilter) {
	p.EchoAddresses = nil
	if filter == nil {
		if p.MayInitiateEcho {
			p.EchoAddresses = slices.Clone(p.Addresses)
		}
		return
	}
	var v4, v6 bool
	for _, rule := range filter.GetOutboundRules() {
		if rule.GetPeerNodeId() != p.NodeID || rule.GetProtocol() != controlv1.RuleProtocol_RULE_PROTOCOL_ECHO {
			continue
		}
		switch rule.GetFamily() {
		case controlv1.AddressFamily_ADDRESS_FAMILY_IPV4:
			v4 = true
		case controlv1.AddressFamily_ADDRESS_FAMILY_IPV6:
			v6 = true
		}
	}
	for _, addr := range p.Addresses {
		if v4 && addr.Is4() || v6 && addr.Is6() {
			p.EchoAddresses = append(p.EchoAddresses, addr)
		}
	}
}

// ReceiverConfig configures an agent netmap Receiver.
type ReceiverConfig struct {
	NetworkID            string
	NodeID               string
	SelfNodePubKey       [controlproto.WireGuardPublicKeySize]byte
	InitialRevisionFloor uint64
	Applier              ViewApplier
	MonoNow              func() time.Time
	WallNow              func() time.Time
	OnLeaseExpired       func()
	// OnOtherSelfKey gets the node key of a current snapshot that is not
	// SelfNodePubKey. The snapshot is refused all the same. The call holds the
	// receiver lock, so it must not block (ADR-208).
	OnOtherSelfKey func(nodePublicKey [controlproto.WireGuardPublicKeySize]byte)
}

// Receiver implements control.NetmapHandler with strict P1 bounds, ADR-088 digests,
// ADR-030 sequencing, ADR-051 policy-revision integrity, and ADR-045 monotonic leases.
type Receiver struct {
	networkID      string
	selfNodePubKey [controlproto.WireGuardPublicKeySize]byte
	applier        ViewApplier
	monoNow        func() time.Time
	wallNow        func() time.Time
	onLeaseExpired func()
	onOtherSelfKey func([controlproto.WireGuardPublicKeySize]byte)

	nodeIDMu sync.RWMutex
	nodeID   string

	versionMu      sync.Mutex
	hasStreamMinor bool
	streamMinor    uint32

	applyMu             contextMutex
	hasInstalled        bool
	installedEpoch      uint64
	installedSeq        uint64
	installedRevision   uint64
	revisionFloor       uint64
	installedEnvDigest  [32]byte
	installedAuthDigest [32]byte
	installedView       *controlv1.NetmapSnapshot
	sourceSnapshot      *controlv1.NetmapEnvelope
	leaseIssuedUnixS    int64
	leaseExpiresUnixS   int64
	monoDeadline        time.Time
	// ADR-205, protocol 1.3: installedView keeps every peer that the controller
	// sent, effectiveView only those whose key is still valid. baseDeadline is
	// zero on older versions, where the first expiry ends the whole view.
	effectiveView  *controlv1.NetmapSnapshot
	baseDeadline   time.Time
	peerCutoffs    map[string]peerCutoff
	installedMinor uint32
	leaseExpired   bool
	peersAvailable bool
	peerDeadline   time.Time
	expiredView    *viewReplayFence
	// ADR-171: the last relay map accepted in relayMapEpoch. It outlives lease
	// expiry and 1.0 snapshots, which carry no map, but not Detach.
	lastRelayMap  *controlv1.RelayMap
	relayMapEpoch uint64
	// ADR-174: the disco key of each peer in the last accepted 1.1 view, with the
	// history epoch and policy revision of that view. The zero key means none.
	discoKeys     map[string][controlproto.DiscoPublicKeySize]byte
	discoEpoch    uint64
	discoRevision uint64

	statusMu sync.RWMutex
	status   StatusSnapshot
}

// ADR-030/051: expiration releases view data, but not the replay fences that
// prevent older histories or changed policy at the same revision (AB-10/13).
type viewReplayFence struct {
	epoch, seq, revision  uint64
	envDigest, authDigest [32]byte
}

func (r *Receiver) replayFenceLocked() *viewReplayFence {
	if !r.hasInstalled {
		return r.expiredView
	}
	return &viewReplayFence{
		r.installedEpoch,
		r.installedSeq,
		r.installedRevision,
		r.installedEnvDigest,
		r.installedAuthDigest,
	}
}

// relayMapConflictsLocked reports whether next is older than the last relay map
// accepted in the same history epoch, or has its revision with other content.
// The authorization digest does not cover the relay map (ADR-171).
func (r *Receiver) relayMapConflictsLocked(epoch uint64, next *controlv1.RelayMap) bool {
	prev := r.lastRelayMap
	if next == nil || prev == nil || epoch != r.relayMapEpoch {
		return false
	}
	if next.GetRevision() != prev.GetRevision() {
		return next.GetRevision() < prev.GetRevision()
	}
	return !proto.Equal(canonicalRelayMap(next), prev)
}

func (r *Receiver) rememberRelayMapLocked(epoch uint64, m *controlv1.RelayMap) {
	if m != nil {
		r.lastRelayMap, r.relayMapEpoch = canonicalRelayMap(m), epoch
	}
}

// canonicalRelayMap copies m with sorted addresses, whose order has no meaning.
// Relay entries are already in relay_id order (controlproto.ValidateRelayMap).
func canonicalRelayMap(m *controlv1.RelayMap) *controlv1.RelayMap {
	out := proto.Clone(m).(*controlv1.RelayMap)
	for _, e := range out.GetRelays() {
		slices.Sort(e.Addresses)
	}
	return out
}

// discoKeysConflictLocked reports whether a peer's disco key changed without a
// higher policy revision. The authorization digest does not cover these keys
// (ADR-174). A 1.0 view carries none, so it is neither checked nor remembered.
func (r *Receiver) discoKeysConflictLocked(minor uint32, epoch, revision uint64, peers []*controlv1.PeerView) bool {
	if minor < 1 || epoch != r.discoEpoch || revision > r.discoRevision {
		return false
	}
	for _, p := range peers {
		var next [controlproto.DiscoPublicKeySize]byte
		copy(next[:], p.GetDiscoPublicKey())
		if prev, known := r.discoKeys[p.GetNodeId()]; known && prev != next {
			return true
		}
	}
	return false
}

func (r *Receiver) rememberDiscoKeysLocked(minor uint32, epoch, revision uint64, peers []*controlv1.PeerView) {
	if minor < 1 {
		return
	}
	r.discoKeys = make(map[string][controlproto.DiscoPublicKeySize]byte, len(peers))
	for _, p := range peers {
		var key [controlproto.DiscoPublicKeySize]byte
		copy(key[:], p.GetDiscoPublicKey())
		r.discoKeys[p.GetNodeId()] = key
	}
	r.discoEpoch, r.discoRevision = epoch, revision
}

func (r *Receiver) clearInstalledLocked() {
	r.hasInstalled, r.peersAvailable = false, false
	r.installedView, r.effectiveView, r.sourceSnapshot = nil, nil, nil
	r.baseDeadline, r.peerCutoffs = time.Time{}, nil
	r.installedEpoch, r.installedSeq, r.installedRevision = 0, 0, 0
	r.installedEnvDigest, r.installedAuthDigest = [32]byte{}, [32]byte{}
	r.leaseIssuedUnixS, r.leaseExpiresUnixS = 0, 0
	r.monoDeadline, r.peerDeadline = time.Time{}, time.Time{}
}

func (r *Receiver) expireInstalledLocked() {
	r.expiredView = r.replayFenceLocked()
	r.clearInstalledLocked()
	r.leaseExpired = true
}

var _ control.NetmapHandler = (*Receiver)(nil)

// NewReceiver constructs a fail-closed agent netmap Receiver.
func NewReceiver(cfg ReceiverConfig) (*Receiver, error) {
	if err := controlproto.ValidateCanonicalUUID(cfg.NetworkID); err != nil {
		return nil, fmt.Errorf("agent netmap network_id: %w", err)
	}
	if cfg.NodeID != "" {
		if err := controlproto.ValidateCanonicalUUID(cfg.NodeID); err != nil {
			return nil, fmt.Errorf("agent netmap node_id: %w", err)
		}
	}
	if cfg.Applier == nil {
		return nil, errors.New("agent netmap: view applier required")
	}
	monoNow := cfg.MonoNow
	if monoNow == nil {
		monoNow = time.Now
	}
	wallNow := cfg.WallNow
	if wallNow == nil {
		wallNow = func() time.Time { return time.Now().UTC() }
	}
	return &Receiver{
		networkID:      cfg.NetworkID,
		nodeID:         cfg.NodeID,
		selfNodePubKey: cfg.SelfNodePubKey,
		revisionFloor:  cfg.InitialRevisionFloor,
		applier:        cfg.Applier,
		monoNow:        monoNow,
		wallNow:        wallNow,
		onLeaseExpired: cfg.OnLeaseExpired,
		onOtherSelfKey: cfg.OnOtherSelfKey,
		status: StatusSnapshot{
			RevisionFloor: cfg.InitialRevisionFloor,
		},
	}, nil
}

// SetNodeID binds the local canonical node UUID after ENROLL completes.
func (r *Receiver) SetNodeID(nodeID string) error {
	if err := controlproto.ValidateCanonicalUUID(nodeID); err != nil {
		return err
	}
	r.nodeIDMu.Lock()
	r.nodeID = nodeID
	r.nodeIDMu.Unlock()
	return nil
}

func (r *Receiver) currentNodeID() (string, error) {
	r.nodeIDMu.RLock()
	id := r.nodeID
	r.nodeIDMu.RUnlock()
	if id == "" {
		return "", ErrMissingNodeID
	}
	return id, nil
}

// Status returns a sanitized copy of synchronization state without secrets or raw envelopes.
func (r *Receiver) Status() StatusSnapshot {
	r.statusMu.RLock()
	defer r.statusMu.RUnlock()
	return r.status
}

// SeedRevisionFloor loads protected installation metadata after installer start
// and before starting the control writer (ADR-089, ADR-109). It grants no
// authority: only a fresh full snapshot may install a detached receiver. Like
// Detach, it must not be called synchronously from an applier callback.
func (r *Receiver) SeedRevisionFloor(floor uint64) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	if r.hasInstalled || floor < r.revisionFloor {
		return ErrPolicyRevisionConflict
	}
	r.revisionFloor = floor
	r.updateStatusLocked()
	return nil
}

// AuthorizedPeers returns only successfully installed, still-valid peers, in
// node-ID order. Every call owns its slices (AB-12, AB-13). It deliberately
// excludes endpoints, raw envelopes and all secret material (AB-21).
func (r *Receiver) AuthorizedPeers() []AuthorizedPeer {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	if !r.hasInstalled || !r.peersAvailable || r.leaseExpired {
		return nil
	}
	if !r.monoNow().Before(r.peerDeadline) {
		// Only the lease monitor can take a single peer out (ADR-205).
		if r.baseDeadline.IsZero() {
			r.peersAvailable = false
		}
		return nil
	}
	peers := make([]AuthorizedPeer, 0, len(r.effectiveView.GetPeers()))
	for _, installed := range r.effectiveView.GetPeers() {
		peer := AuthorizedPeer{NodeID: installed.GetNodeId(), MayInitiateEcho: installed.GetMayInitiateEcho(), LeaseExpiresUnixS: r.leaseExpiresUnixS}
		copy(peer.NodePublicKey[:], installed.GetNodePublicKey())
		copy(peer.DiscoPublicKey[:], installed.GetDiscoPublicKey())
		for _, address := range installed.GetAllowedIps() {
			prefix, err := netip.ParsePrefix(address)
			if err != nil {
				r.peersAvailable = false
				return nil
			}
			peer.Addresses = append(peer.Addresses, prefix.Addr())
		}
		peer.SetEchoAddresses(r.installedView.GetPolicyFilter())
		peers = append(peers, peer)
	}
	return peers
}

// RelayMap returns a defensive copy of the current protocol 1.1 relay map from
// the installed, still-valid view, or nil if none is installed, the view was
// invalidated, or the lease has expired (P2-04 §§9.3, 11, AB-12).
// Note: relaying, tokens, and the relay feed are part of an unreleased phase.
func (r *Receiver) RelayMap() *controlv1.RelayMap {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	if !r.hasInstalled || !r.peersAvailable || r.leaseExpired || !r.monoNow().Before(r.monoDeadline) {
		return nil
	}
	rm := r.installedView.GetRelayMap()
	if rm == nil {
		return nil
	}
	return proto.Clone(rm).(*controlv1.RelayMap)
}

// Detach discards volatile authorization after runtime down or device isolation
// (ADR-057, AB-12). Call after stopping the control writer and before teardown;
// it does not perform host operations. A new full snapshot is required to install
// again, and the revision floor survives. Applier callbacks must not call this
// synchronously because they already execute under the installation lock.
// Use DetachContext when cleanup must honor the ADR-098 shutdown deadline.
func (r *Receiver) Detach() {
	_ = r.DetachContext(context.Background())
}

// DetachContext discards volatile authorization within the caller's existing
// shutdown budget (ADR-098). A timeout changes no state and proves no cleanup:
// the caller must retain ownership until control writers stop. Like Detach,
// this must never be called synchronously from an applier callback.
func (r *Receiver) DetachContext(ctx context.Context) error {
	if err := r.applyMu.LockContext(ctx); err != nil {
		return err
	}
	defer r.applyMu.Unlock()
	r.clearInstalledLocked()
	r.expiredView = nil
	r.lastRelayMap, r.relayMapEpoch = nil, 0
	r.discoKeys, r.discoEpoch, r.discoRevision = nil, 0, 0
	r.leaseExpired = false
	r.versionMu.Lock()
	r.hasStreamMinor = false
	r.streamMinor = 0
	r.versionMu.Unlock()
	r.updateStatusLocked()
	return nil
}

// ADR-045: capture key cutoffs in the same clock domain as the snapshot lease,
// so wall-clock rewinds cannot prolong peer disclosure between monitor ticks.
func (r *Receiver) updatePeerDeadlineLocked(monoNow time.Time, wallNow int64, snapshot bool) {
	if !r.baseDeadline.IsZero() {
		r.peerDeadline, r.peersAvailable = r.monoDeadline, true
		return
	}
	deadline := r.monoDeadline
	if !snapshot && r.peerDeadline.Before(deadline) {
		deadline = r.peerDeadline
	}
	for _, peer := range r.installedView.GetPeers() {
		remaining := min(remainingKeyLease(peer.GetNodeKeyExpiresUnixS(), wallNow), remainingKeyLease(peer.GetNodeKeyExpiresUnixS(), r.leaseIssuedUnixS))
		if cutoff := monoNow.Add(remaining); cutoff.Before(deadline) {
			deadline = cutoff
		}
	}
	r.peerDeadline, r.peersAvailable = deadline, true
}

// BuildSubscribeRequest returns the in-stream SubscribeNetmapRequest carrying
// diagnostic-only last-observed epoch/seq (ADR-030, ADR-067).
func (r *Receiver) BuildSubscribeRequest(_ context.Context, selectedVer controlproto.ProtocolVersion) (*controlv1.SubscribeNetmapRequest, error) {
	if selectedVer.Major != controlproto.SupportedProtocolMajor ||
		selectedVer.Minor < controlproto.MinSupportedProtocolMinor ||
		selectedVer.Minor > controlproto.MaxSupportedProtocolMinor {
		return nil, controlproto.ErrUnsupportedVersion
	}
	r.versionMu.Lock()
	r.hasStreamMinor = true
	r.streamMinor = selectedVer.Minor
	r.versionMu.Unlock()
	st := r.Status()
	return &controlv1.SubscribeNetmapRequest{
		ProtocolMajor:    selectedVer.Major,
		ProtocolMinor:    selectedVer.Minor,
		LastHistoryEpoch: st.HistoryEpoch,
		LastSeq:          st.Seq,
	}, nil
}

func (r *Receiver) resolveEnvelopeMinor(env *controlv1.NetmapEnvelope) (uint32, error) {
	envMinor := env.GetProtocolMinor()
	if envMinor < controlproto.MinSupportedProtocolMinor || envMinor > controlproto.MaxSupportedProtocolMinor {
		return 0, fmt.Errorf("%w: unsupported envelope minor version", controlproto.ErrUnsupportedVersion)
	}
	r.versionMu.Lock()
	hasStream := r.hasStreamMinor
	streamMinor := r.streamMinor
	r.versionMu.Unlock()
	if hasStream && envMinor != streamMinor {
		return 0, fmt.Errorf("%w: envelope minor does not match negotiated stream", controlproto.ErrUnsupportedVersion)
	}
	return envMinor, nil
}

// HandleNetmap validates one NetmapEnvelope, verifies sequence/epoch/digest/revision/lease
// invariants, and invokes the ViewApplier behind the SG-16 deny barrier.
func (r *Receiver) HandleNetmap(ctx context.Context, env *controlv1.NetmapEnvelope) (resultErr error) {
	if err := r.applyMu.LockContext(ctx); err != nil {
		return err
	}
	defer func() {
		// A rejected update never leaves a stale local peer directory visible
		// while authentication/resynchronization or installation recovers (AB-12).
		if resultErr != nil {
			r.peersAvailable = false
		}
		r.applyMu.Unlock()
	}()
	expectedNodeID, err := r.currentNodeID()
	if err != nil {
		return err
	}
	minor, err := r.resolveEnvelopeMinor(env)
	if err != nil {
		return err
	}
	if err := controlproto.ValidateStrictP1NetmapEnvelopeForVersion(env, minor); err != nil {
		return err
	}
	if env.GetHistoryEpoch() == 0 {
		// ADR-114 / docs/PROTOCOL/01-NETMAP.md: controller boot history_epoch starts at 1;
		// zero violates persisted agent state invariants (state.ErrCorruptRecord).
		return fmt.Errorf("%w: history_epoch must be >= 1", controlproto.ErrInvalidField)
	}
	if env.GetNetworkId() != r.networkID || env.GetRecipientNodeId() != expectedNodeID {
		return ErrIdentityMismatch
	}

	envDigest, err := netmapdigest.EnvelopeDigestForVersion(env, minor)
	if err != nil {
		return err
	}

	// ADR-030 duplicates remain no-ops only while the ADR-045 lease is valid (AB-13).
	if fence := r.replayFenceLocked(); fence != nil && env.GetHistoryEpoch() == fence.epoch && env.GetSeq() == fence.seq {
		if envDigest == fence.envDigest {
			if r.leaseExpired || !r.monoNow().Before(r.leaseEndLocked()) {
				r.expireInstalledLocked()
				r.applier.OnIntegrityError(ctx, ErrLeaseExpired)
				r.updateStatusLocked()
				return ErrLeaseExpired
			}
			return nil
		}
		r.applier.OnIntegrityError(ctx, ErrConflictingDuplicate)
		return ErrConflictingDuplicate
	}

	switch p := env.GetPayload().(type) {
	case *controlv1.NetmapEnvelope_Snapshot:
		return r.handleSnapshotLocked(ctx, env, p.Snapshot, envDigest, expectedNodeID, minor)
	case *controlv1.NetmapEnvelope_Delta:
		return r.handleDeltaLocked(ctx, env, p.Delta, envDigest, expectedNodeID, minor)
	default:
		return controlproto.ErrMalformedMessage
	}
}

func (r *Receiver) handleSnapshotLocked(
	ctx context.Context,
	env *controlv1.NetmapEnvelope,
	snap *controlv1.NetmapSnapshot,
	envDigest [32]byte,
	expectedNodeID string,
	minor uint32,
) error {
	// A fresh snapshot may reset sequencing only when the controller starts a
	// new history epoch; within one epoch, accepting an older sequence rolls the
	// installed view back (ADR-030, AB-10).
	fence := r.replayFenceLocked()
	if fence != nil && env.GetHistoryEpoch() == fence.epoch && env.GetSeq() < fence.seq {
		return fmt.Errorf("%w: snapshot sequence regressed", ErrSequenceDivergence)
	}
	if selfKey := snap.GetSelf().GetNodePublicKey(); !bytes.Equal(selfKey, r.selfNodePubKey[:]) {
		if r.onOtherSelfKey != nil && len(selfKey) == controlproto.WireGuardPublicKeySize {
			r.onOtherSelfKey([controlproto.WireGuardPublicKeySize]byte(selfKey))
		}
		return ErrIdentityMismatch
	}
	if env.GetPolicyRevision() < r.revisionFloor {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}
	// A higher revision never makes an older history epoch current (ADR-030, AB-10).
	if fence != nil && env.GetHistoryEpoch() < fence.epoch {
		return fmt.Errorf("%w: snapshot history_epoch regressed", ErrSequenceDivergence)
	}
	if r.relayMapConflictsLocked(env.GetHistoryEpoch(), snap.GetRelayMap()) ||
		r.discoKeysConflictLocked(minor, env.GetHistoryEpoch(), env.GetPolicyRevision(), snap.GetPeers()) {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}

	authDigest, err := netmapdigest.AuthorizationDigestForVersion(snap, minor)
	if err != nil {
		return err
	}
	// Fail closed on equal policy_revision with a different digest. The digest
	// leaves out the relay map, so this also holds across a 1.0 <-> 1.1 change
	// (ADR-171).
	if fence != nil && env.GetPolicyRevision() == fence.revision && authDigest != fence.authDigest {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}

	monoNow := r.monoNow()
	wallNow := r.wallNow().UTC().Unix()
	perPeer := minor >= peerExpiryMinor
	keyExpiry := earliestKeyExpiry(snap)
	if perPeer {
		keyExpiry = snap.GetSelf().GetNodeKeyExpiresUnixS()
	}
	leaseDur, monoDeadline, err := computeMonotonicLease(
		monoNow,
		wallNow,
		env.GetLeaseIssuedUnixS(),
		env.GetLeaseExpiresUnixS(),
		keyExpiry,
	)
	if err != nil {
		r.applier.OnIntegrityError(ctx, err)
		return err
	}

	effective := proto.Clone(snap).(*controlv1.NetmapSnapshot)
	canonicalizeSnapshot(effective)
	full := effective
	var baseDeadline time.Time
	var cutoffs map[string]peerCutoff
	if perPeer {
		baseDeadline = monoDeadline
		cutoffs = peerCutoffs(full, nil, monoNow, wallNow, env.GetLeaseIssuedUnixS())
		effective, monoDeadline = withoutExpiredPeers(full, cutoffs, baseDeadline, monoNow)
		leaseDur = monoDeadline.Sub(monoNow)
	}
	srcClone := proto.Clone(env).(*controlv1.NetmapEnvelope)

	if env.GetPolicyRevision() > r.revisionFloor {
		r.revisionFloor = env.GetPolicyRevision()
	}

	cand := CandidateView{
		SourceEnvelope:    srcClone,
		EffectiveView:     effective,
		ProtocolMinor:     minor,
		EnvelopeDigest:    envDigest,
		AuthDigest:        authDigest,
		HistoryEpoch:      env.GetHistoryEpoch(),
		Seq:               env.GetSeq(),
		PolicyRevision:    env.GetPolicyRevision(),
		IsSnapshot:        true,
		LeaseIssuedUnixS:  env.GetLeaseIssuedUnixS(),
		LeaseExpiresUnixS: env.GetLeaseExpiresUnixS(),
		LeaseDuration:     leaseDur,
		MonotonicDeadline: monoDeadline,
		BaseDeadline:      baseDeadline,
	}
	if err := r.applier.ApplyView(ctx, cand); err != nil {
		r.updateStatusLocked()
		return err
	}

	r.hasInstalled = true
	r.installedEpoch = env.GetHistoryEpoch()
	r.installedSeq = env.GetSeq()
	r.installedRevision = env.GetPolicyRevision()
	r.installedEnvDigest = envDigest
	r.installedAuthDigest = authDigest
	r.installedView, r.effectiveView = full, effective
	r.baseDeadline, r.peerCutoffs, r.installedMinor = baseDeadline, cutoffs, minor
	r.rememberRelayMapLocked(env.GetHistoryEpoch(), full.GetRelayMap())
	r.rememberDiscoKeysLocked(minor, env.GetHistoryEpoch(), env.GetPolicyRevision(), full.GetPeers())
	r.sourceSnapshot = srcClone
	r.leaseIssuedUnixS = env.GetLeaseIssuedUnixS()
	r.leaseExpiresUnixS = env.GetLeaseExpiresUnixS()
	r.monoDeadline = monoDeadline
	r.leaseExpired = false
	r.expiredView = nil
	r.updatePeerDeadlineLocked(monoNow, wallNow, true)
	_ = expectedNodeID
	r.updateStatusLocked()
	return nil
}

func (r *Receiver) handleDeltaLocked(
	ctx context.Context,
	env *controlv1.NetmapEnvelope,
	delta *controlv1.NetmapDelta,
	envDigest [32]byte,
	expectedNodeID string,
	minor uint32,
) error {
	if !r.hasInstalled {
		return fmt.Errorf("%w: delta before initial snapshot", ErrSequenceDivergence)
	}
	if env.GetHistoryEpoch() != r.installedEpoch {
		return fmt.Errorf("%w: history_epoch mismatch", ErrSequenceDivergence)
	}
	if env.GetBaseSeq() != r.installedSeq || env.GetSeq() != r.installedSeq+1 {
		return fmt.Errorf("%w: non-consecutive delta", ErrSequenceDivergence)
	}
	if env.GetPolicyRevision() < r.installedRevision || env.GetPolicyRevision() < r.revisionFloor {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}
	if !r.peersAvailable {
		return fmt.Errorf("%w: fresh snapshot required after peer view invalidation", ErrSequenceDivergence)
	}

	monoNow := r.monoNow()
	if r.leaseExpired || !monoNow.Before(r.leaseEndLocked()) {
		r.expireInstalledLocked()
		r.applier.OnIntegrityError(ctx, ErrLeaseExpired)
		r.updateStatusLocked()
		return ErrLeaseExpired
	}

	if r.relayMapConflictsLocked(env.GetHistoryEpoch(), delta.GetRelayMapUpdate()) ||
		r.discoKeysConflictLocked(minor, env.GetHistoryEpoch(), env.GetPolicyRevision(), delta.GetUpsertPeers()) {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}

	candidate, err := materializeDeltaForVersion(r.installedView, delta, r.networkID, expectedNodeID, r.selfNodePubKey, minor)
	if err != nil {
		return err
	}
	authDigest, err := netmapdigest.AuthorizationDigestForVersion(candidate, minor)
	if err != nil {
		return err
	}
	if env.GetPolicyRevision() == r.installedRevision && authDigest != r.installedAuthDigest {
		r.applier.OnIntegrityError(ctx, ErrPolicyRevisionConflict)
		return ErrPolicyRevisionConflict
	}

	// ADR-045 / ADR-051: a delta can never extend the snapshot lease or key expiry deadline.
	perPeer := !r.baseDeadline.IsZero()
	candidateDeadline := r.leaseEndLocked()
	wallNow := r.wallNow().UTC().Unix()
	keyExpiry := earliestKeyExpiry(candidate)
	if perPeer {
		keyExpiry = candidate.GetSelf().GetNodeKeyExpiresUnixS()
	}
	keyRem := remainingKeyLease(keyExpiry, wallNow)
	if keyRem <= 0 {
		r.expireInstalledLocked()
		r.applier.OnIntegrityError(ctx, ErrLeaseExpired)
		r.updateStatusLocked()
		return ErrLeaseExpired
	}
	if tightDeadline := monoNow.Add(keyRem); tightDeadline.Before(candidateDeadline) {
		candidateDeadline = tightDeadline
	}
	effective := candidate
	var baseDeadline time.Time
	var cutoffs map[string]peerCutoff
	if perPeer {
		baseDeadline = candidateDeadline
		cutoffs = peerCutoffs(candidate, r.peerCutoffs, monoNow, wallNow, r.leaseIssuedUnixS)
		effective, candidateDeadline = withoutExpiredPeers(candidate, cutoffs, baseDeadline, monoNow)
	}

	if env.GetPolicyRevision() > r.revisionFloor {
		r.revisionFloor = env.GetPolicyRevision()
	}

	cand := CandidateView{
		SourceEnvelope:    proto.Clone(r.sourceSnapshot).(*controlv1.NetmapEnvelope),
		EffectiveView:     effective,
		ProtocolMinor:     minor,
		EnvelopeDigest:    envDigest,
		AuthDigest:        authDigest,
		HistoryEpoch:      env.GetHistoryEpoch(),
		Seq:               env.GetSeq(),
		PolicyRevision:    env.GetPolicyRevision(),
		IsSnapshot:        false,
		LeaseIssuedUnixS:  r.leaseIssuedUnixS,
		LeaseExpiresUnixS: r.leaseExpiresUnixS,
		LeaseDuration:     candidateDeadline.Sub(monoNow),
		MonotonicDeadline: candidateDeadline,
		BaseDeadline:      baseDeadline,
	}
	if err := r.applier.ApplyView(ctx, cand); err != nil {
		r.updateStatusLocked()
		return err
	}

	r.installedSeq = env.GetSeq()
	r.installedRevision = env.GetPolicyRevision()
	r.installedEnvDigest = envDigest
	r.installedAuthDigest = authDigest
	r.installedView, r.effectiveView = candidate, effective
	r.baseDeadline, r.peerCutoffs, r.installedMinor = baseDeadline, cutoffs, minor
	r.rememberRelayMapLocked(env.GetHistoryEpoch(), candidate.GetRelayMap())
	r.rememberDiscoKeysLocked(minor, env.GetHistoryEpoch(), env.GetPolicyRevision(), candidate.GetPeers())
	r.monoDeadline = candidateDeadline
	r.updatePeerDeadlineLocked(monoNow, wallNow, false)
	r.updateStatusLocked()
	return nil
}

// CheckLease checks monotonic lease validity and invokes OnIntegrityError and
// OnLeaseExpired once if the installed lease has expired (ADR-045).
func (r *Receiver) CheckLease(ctx context.Context) bool {
	if err := r.applyMu.LockContext(ctx); err != nil {
		return false
	}
	defer r.applyMu.Unlock()
	if !r.hasInstalled || r.leaseExpired {
		return !r.leaseExpired
	}
	monoNow := r.monoNow()
	if r.peerExpiryDueLocked(monoNow) {
		if r.removeExpiredPeersLocked(ctx, monoNow) == nil {
			return true
		}
		// Fail closed as on the end of the lease: a new snapshot is needed.
	} else if monoNow.Before(r.monoDeadline) {
		return true
	}
	r.endViewLocked(ctx)
	return false
}

func (r *Receiver) endViewLocked(ctx context.Context) {
	r.expireInstalledLocked()
	r.applier.OnIntegrityError(ctx, ErrLeaseExpired)
	r.updateStatusLocked()
	if r.onLeaseExpired != nil {
		r.onLeaseExpired()
	}
}

// RunLeaseMonitor periodically checks monotonic lease validity until ctx is canceled.
func (r *Receiver) RunLeaseMonitor(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			r.CheckLease(ctx)
		}
	}
}

func (r *Receiver) updateStatusLocked() {
	peerCount := 0
	grantCount := 0
	if r.effectiveView != nil {
		peerCount = len(r.effectiveView.GetPeers())
		grantCount = len(r.effectiveView.GetInboundGrants())
	}
	st := StatusSnapshot{
		HasInstalled:      r.hasInstalled,
		HistoryEpoch:      r.installedEpoch,
		Seq:               r.installedSeq,
		PolicyRevision:    r.installedRevision,
		RevisionFloor:     r.revisionFloor,
		LeaseIssuedUnixS:  r.leaseIssuedUnixS,
		LeaseExpiresUnixS: r.leaseExpiresUnixS,
		LeaseExpired:      r.leaseExpired,
		PeerCount:         peerCount,
		InboundGrantCount: grantCount,
	}
	r.statusMu.Lock()
	r.status = st
	r.statusMu.Unlock()
}

// ADR-045 / AB-13: one cutoff covers every key the barrier installs, so an
// expired peer cannot leave duplicate suppression live after gate expiry.
func earliestKeyExpiry(snap *controlv1.NetmapSnapshot) int64 {
	expiry := snap.GetSelf().GetNodeKeyExpiresUnixS()
	for _, peer := range snap.GetPeers() {
		expiry = min(expiry, peer.GetNodeKeyExpiresUnixS())
	}
	return expiry
}

func computeMonotonicLease(
	monoNow time.Time,
	wallNowUnix int64,
	issuedUnix int64,
	expiresUnix int64,
	keyExpiresUnix int64,
) (time.Duration, time.Time, error) {
	if issuedUnix <= 0 || expiresUnix <= issuedUnix {
		return 0, time.Time{}, ErrLeaseExpired
	}
	// Bound seconds before duration conversion: extreme clocks/key expiries
	// must not wrap into renewed authority (ADR-045, AB-13).
	maxDur := min(remainingLease(expiresUnix, issuedUnix), remainingLease(expiresUnix, wallNowUnix),
		remainingKeyLease(keyExpiresUnix, issuedUnix), remainingKeyLease(keyExpiresUnix, wallNowUnix))
	if maxDur <= 0 {
		return 0, time.Time{}, ErrLeaseExpired
	}
	return maxDur, monoNow.Add(maxDur), nil
}

func remainingKeyLease(expiry, now int64) time.Duration {
	margin := int64(NodeKeyExpiryMargin / time.Second)
	if expiry <= margin {
		return 0
	}
	return remainingLease(expiry-margin, now)
}

func remainingLease(cutoff, now int64) time.Duration {
	if cutoff <= now {
		return 0
	}
	const capSeconds = int64(MaxSnapshotLease / time.Second)
	if now <= (1<<63-1)-capSeconds && cutoff > now+capSeconds {
		return MaxSnapshotLease
	}
	return time.Duration(cutoff-now) * time.Second
}

func materializeDelta(
	base *controlv1.NetmapSnapshot,
	delta *controlv1.NetmapDelta,
	networkID string,
	recipientID string,
	selfPub [controlproto.WireGuardPublicKeySize]byte,
) (*controlv1.NetmapSnapshot, error) {
	return materializeDeltaForVersion(base, delta, networkID, recipientID, selfPub, controlproto.SupportedProtocolMinor)
}

func materializeDeltaForVersion(
	base *controlv1.NetmapSnapshot,
	delta *controlv1.NetmapDelta,
	networkID string,
	recipientID string,
	selfPub [controlproto.WireGuardPublicKeySize]byte,
	minor uint32,
) (*controlv1.NetmapSnapshot, error) {
	next := proto.Clone(base).(*controlv1.NetmapSnapshot)
	if su := delta.GetSelfUpdate(); su != nil {
		if !bytes.Equal(su.GetNodePublicKey(), selfPub[:]) {
			return nil, ErrIdentityMismatch
		}
		next.Self = proto.Clone(su).(*controlv1.SelfNode)
	}

	peerMap := make(map[string]*controlv1.PeerView, len(next.GetPeers())+len(delta.GetUpsertPeers()))
	for _, p := range next.GetPeers() {
		peerMap[p.GetNodeId()] = p
	}
	for _, rmID := range delta.GetRemovePeerIds() {
		delete(peerMap, rmID)
	}
	for _, up := range delta.GetUpsertPeers() {
		peerMap[up.GetNodeId()] = proto.Clone(up).(*controlv1.PeerView)
	}
	if len(peerMap) > controlproto.MaxPeersPerView {
		return nil, fmt.Errorf("%w: resulting peers exceed %d", controlproto.ErrCollectionLimit, controlproto.MaxPeersPerView)
	}

	peers := make([]*controlv1.PeerView, 0, len(peerMap))
	for _, p := range peerMap {
		peers = append(peers, p)
	}
	next.Peers = peers

	if fu := delta.GetFilterUpdate(); fu != nil {
		grants := make([]*controlv1.InboundEchoGrant, len(fu.GetGrants()))
		for i, g := range fu.GetGrants() {
			grants[i] = proto.Clone(g).(*controlv1.InboundEchoGrant)
		}
		next.InboundGrants = grants
	}

	if f := delta.GetPolicyFilterUpdate(); f != nil {
		next.PolicyFilter = proto.Clone(f).(*controlv1.PolicyFilter)
	}
	if rmu := delta.GetRelayMapUpdate(); rmu != nil {
		next.RelayMap = proto.Clone(rmu).(*controlv1.RelayMap)
	}
	if d := delta.GetDnsConfigUpdate(); d != nil {
		next.DnsConfig = nil
		if !controlproto.DNSOff(d) {
			next.DnsConfig = proto.Clone(d).(*controlv1.DnsConfig)
		}
	}

	canonicalizeSnapshot(next)
	if err := controlproto.ValidateStrictP1SnapshotForVersion(next, networkID, recipientID, minor); err != nil {
		return nil, err
	}
	return next, nil
}

func canonicalizeSnapshot(snap *controlv1.NetmapSnapshot) {
	slices.SortFunc(snap.Peers, func(a, b *controlv1.PeerView) int {
		return strings.Compare(a.GetNodeId(), b.GetNodeId())
	})
	slices.SortFunc(snap.InboundGrants, func(a, b *controlv1.InboundEchoGrant) int {
		if c := strings.Compare(a.GetSourceNodeId(), b.GetSourceNodeId()); c != 0 {
			return c
		}
		return strings.Compare(a.GetGrantId(), b.GetGrantId())
	})
}
