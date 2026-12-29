// Package install implements the P1-09 five-step deny barrier, revision floor
// enforcement, ADR-045 monotonic lease tracking, ADR-055 detach-on-failure, and
// ADR-057 fresh-snapshot-only restart recovery.
package install

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/zed378/zedhub/internal/agent/admission"
	"github.com/zed378/zedhub/internal/agent/filter"
	"github.com/zed378/zedhub/internal/agent/state"
	"github.com/zed378/zedhub/internal/agent/wg"
)

var (
	// ErrNotStarted reports an Apply call before Start initialized ownership.
	ErrNotStarted = errors.New("install: barrier not started")
	// ErrFilterUnavailable reports filter/install failure after isolating the owned link (ADR-055).
	ErrFilterUnavailable = errors.New("filter_unavailable")
	// ErrFilterIsolationFailed reports failure to isolate the owned interface after a filter error (ADR-055).
	ErrFilterIsolationFailed = errors.New("filter_isolation_failed")
	// ErrSnapshotRequired reports a delta delivered before a fresh authenticated snapshot (ADR-057).
	ErrSnapshotRequired = errors.New("install: fresh authenticated snapshot required before deltas")
	// ErrRevisionRegression reports a policy_revision below the durable floor (ADR-051/089).
	ErrRevisionRegression = errors.New("install: policy_revision regression")
	// ErrPolicyConflict reports different effective policy under the same policy_revision (ADR-051).
	ErrPolicyConflict = errors.New("install: equal-revision policy integrity conflict")
	// ErrSequenceMismatch reports a non-consecutive delta sequence or epoch mismatch (ADR-030).
	ErrSequenceMismatch = errors.New("install: netmap sequence or epoch mismatch")
	// ErrLeaseExpired reports an expired snapshot lease or node-key cutoff (ADR-045).
	ErrLeaseExpired = errors.New("install: snapshot lease or node key expired")
)

// Clock provides monotonic and wall-clock timestamps for lease and state checks.
type Clock interface {
	NowMono() time.Time
	NowWall() time.Time
}

type realClock struct{}

func (realClock) NowMono() time.Time { return time.Now() }
func (realClock) NowWall() time.Time { return time.Now().UTC() }

// Config configures the deny-barrier installer.
type Config struct {
	Local            admission.LocalIdentity
	NodePrivateKey   wg.PrivateKey
	ControllerOrigin string
	ListenPort       int
	Enrolled         bool
	Filter           filter.Manager
	Dataplane        wg.Dataplane
	StateStore       state.Store
	Clock            Clock
	// LocalExit returns what this host does with exit nodes now. It is read for
	// every view, because a person can change it while the agent runs (ADR-216).
	LocalExit func(context.Context) (admission.LocalExit, error)
}

// Status summarizes the installer's safe non-secret state for diagnostics.
type Status struct {
	Started                  bool
	GateOpen                 bool
	IsolationFailed          bool
	HasActiveSessionSnapshot bool
	RevisionFloor            uint64
	ActiveEpoch              uint64
	ActiveSeq                uint64
	ActivePolicyRevision     uint64
	// ADR-099: installed own addresses are copied; no peer or key material is exposed.
	OwnAddresses []netip.Prefix
	// LeaseExpiresUnixS is the snapshot lease timestamp, not the earlier
	// node-key cutoff of ADR-045. Deltas never extend this timestamp.
	LeaseExpiresUnixS int64
}

// Installer serializes five-step deny-barrier updates on a single agent.
type Installer struct {
	mu               contextMutex
	local            admission.LocalIdentity
	nodePrivKey      wg.PrivateKey
	controllerOrigin string
	listenPort       int
	enrolled         bool
	filter           filter.Manager
	dataplane        wg.Dataplane
	store            state.Store
	clock            Clock
	localExit        func(context.Context) (admission.LocalExit, error)

	started         bool
	isolationFailed bool
	gateOpen        bool
	versionRefused  error
	filterOwnership bool

	revisionFloor uint64
	lastWallNs    int64
	lastRecord    *state.Record
	bootID        [16]byte

	hasActiveSnapshot   bool
	activeEpoch         uint64
	activeSeq           uint64
	activeRevision      uint64
	activeAuthDigest    [32]byte
	activeEnvDigest     [32]byte
	activeDeadlineMono  time.Time
	activeEarliestKeyEx int64
	// ADR-205: the lease and own key alone; zero when a peer key also ends the view.
	activeBaseMono     time.Time
	activeSelfKeyEx    int64
	activeOwnAddresses []netip.Prefix
	activeLeaseExpires int64
	activeSpec         *wg.DeviceSpec
	activeFilter       admission.FilterPolicy
}

// NewInstaller validates dependencies and constructs an Installer.
func NewInstaller(cfg Config) (*Installer, error) {
	if cfg.Filter == nil || cfg.Dataplane == nil || cfg.StateStore == nil {
		return nil, errors.New("install: filter, dataplane, and state store are required")
	}
	origin, err := state.NormalizeOrigin(cfg.ControllerOrigin)
	if err != nil {
		return nil, fmt.Errorf("install controller_origin: %w", err)
	}
	if _, err := state.ParseUUIDBytes(cfg.Local.NetworkID); err != nil {
		return nil, fmt.Errorf("install network_id: %w", err)
	}
	if _, err := state.ParseUUIDBytes(cfg.Local.NodeID); err != nil {
		return nil, fmt.Errorf("install node_id: %w", err)
	}
	if cfg.Local.NodePublicKey == ([32]byte{}) {
		return nil, errors.New("install: local node_public_key required")
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return nil, errors.New("install: invalid listen port")
	}
	clk := cfg.Clock
	if clk == nil {
		clk = realClock{}
	}
	return &Installer{
		local:            cfg.Local,
		nodePrivKey:      cfg.NodePrivateKey,
		controllerOrigin: origin,
		listenPort:       cfg.ListenPort,
		enrolled:         cfg.Enrolled,
		filter:           cfg.Filter,
		dataplane:        cfg.Dataplane,
		store:            cfg.StateStore,
		clock:            clk,
		localExit:        cfg.LocalExit,
	}, nil
}

// Start executes ADR-057 restart recovery: loads protected state (without
// reopening traffic from disk), verifies/closes the owned nftables table, clears
// live sets, and prepares the owned WireGuard device closed.
func (i *Installer) Start(ctx context.Context, machinePubKey [32]byte) error {
	if err := i.mu.LockContext(ctx); err != nil {
		return err
	}
	defer i.mu.Unlock()

	if i.versionRefused != nil {
		return i.versionRefused
	}
	if i.isolationFailed {
		return ErrFilterIsolationFailed
	}
	// ADR-106: only this start's successfully bound protected record authorizes
	// a close-only write; stale state from an earlier start grants no authority.
	i.filterOwnership = false

	bootID, err := i.store.CurrentBootID()
	if err != nil {
		return i.detachLocked(ctx, err)
	}
	i.bootID = bootID

	expected := state.ExpectedBinding{
		NetworkID:        i.local.NetworkID,
		RecipientNodeID:  i.local.NodeID,
		MachinePublicKey: machinePubKey,
		NodePublicKey:    i.local.NodePublicKey,
		ControllerOrigin: i.controllerOrigin,
	}
	rec, exists, err := i.store.Load(expected, i.enrolled)
	if err != nil {
		// Still ensure any existing owned device/gate is closed before failing.
		return errors.Join(err, i.detachLocked(ctx, err))
	}

	allowExistingOwned := false
	if exists && rec != nil {
		i.lastRecord = rec
		i.revisionFloor = rec.RevisionFloor
		i.lastWallNs = rec.LastObservedWallUnixNs
		i.enrolled = true
		allowExistingOwned = true
		i.filterOwnership = true
	}

	if err := i.filter.EnsureClosedTable(ctx, allowExistingOwned); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := i.dataplane.EnsureDevice(ctx, allowExistingOwned); err != nil {
		return i.detachLocked(ctx, err)
	}

	i.started = true
	i.gateOpen = false
	i.hasActiveSnapshot = false
	return nil
}

// Apply validates view and runs the serialized five-step deny barrier.
func (i *Installer) Apply(ctx context.Context, view admission.View, machinePubKey [32]byte) error {
	// Preserve the immediate canceled-apply containment path (ADR-055).
	// If another writer owns installation, never outwait shutdown to acquire it.
	if !i.mu.TryLock() {
		if err := i.mu.LockContext(ctx); err != nil {
			return err
		}
	}
	defer i.mu.Unlock()

	if !i.started {
		return ErrNotStarted
	}
	if i.isolationFailed {
		return ErrFilterIsolationFailed
	}
	// A canceled apply must still drive the deny/isolating path.  Do this
	// before validation so a caller cannot leave an existing gate open by
	// canceling while a candidate is being prepared (ADR-055).
	if err := ctx.Err(); err != nil {
		return i.detachLocked(ctx, err)
	}

	local := i.local
	if i.localExit != nil {
		exit, err := i.localExit(ctx)
		if err != nil {
			return i.detachLocked(ctx, err)
		}
		local.Exit = exit
	}
	validated, err := admission.ValidateView(view, local)
	if err != nil {
		return err
	}

	nowMono := i.clock.NowMono()
	nowWall := i.clock.NowWall().UTC()
	nowWallSec := nowWall.Unix()
	nowWallNs := nowWall.UnixNano()

	if err := i.checkRevisionAndSequenceLocked(ctx, validated); err != nil {
		return err
	}

	// ADR-045 / AB-13: a closed gate does not renew a duplicate's cutoff.
	if i.hasActiveSnapshot && !validated.View.PeerExpiry &&
		(i.lastRecord == nil || !i.lastRecord.Pending) &&
		validated.View.HistoryEpoch == i.activeEpoch &&
		validated.View.Seq == i.activeSeq &&
		validated.View.PolicyRevision == i.activeRevision &&
		validated.View.EnvelopeDigest == i.activeEnvDigest {
		// ADR-045 / AB-13: idempotence never renews or bypasses the
		// installed monotonic cutoff before the next periodic lease check.
		if admission.ComputeGateTTL(i.activeDeadlineMono, nowMono, i.activeEarliestKeyEx, nowWallSec) <= 0 {
			return i.rejectLocked(ctx, ErrLeaseExpired)
		}
		if i.gateOpen {
			return nil
		}
	}

	var deadlineMono time.Time
	earliestKeyExp := validated.EarliestKeyExpiryUnixS
	baseMono, selfKeyExp := validated.View.BaseDeadline, validated.View.Self.NodeKeyExpiresUnixS
	if validated.View.IsSnapshot {
		var ok bool
		deadlineMono, ok = admission.ComputeSnapshotDeadline(validated, nowMono, nowWallSec)
		if !ok {
			return i.rejectLocked(ctx, ErrLeaseExpired)
		}
	} else if !baseMono.IsZero() && !i.activeBaseMono.IsZero() {
		// ADR-205: without the peer whose key ended, the view lives on, but never
		// longer than the lease and own key of the snapshot (ADR-045, AB-13).
		if i.activeBaseMono.Before(baseMono) {
			baseMono = i.activeBaseMono
		}
		selfKeyExp = min(selfKeyExp, i.activeSelfKeyEx)
		earliestKeyExp = min(earliestKeyExp, selfKeyExp)
		deadlineMono = baseMono
		if !validated.View.MonotonicDeadline.IsZero() && validated.View.MonotonicDeadline.Before(deadlineMono) {
			deadlineMono = validated.View.MonotonicDeadline
		}
	} else {
		baseMono = time.Time{}
		deadlineMono = i.activeDeadlineMono
		// ADR-045: a materialized delta may tighten the receiver cutoff, but
		// cannot renew the snapshot lifetime retained by the barrier.
		if !validated.View.MonotonicDeadline.IsZero() && validated.View.MonotonicDeadline.Before(deadlineMono) {
			deadlineMono = validated.View.MonotonicDeadline
		}
		if i.activeEarliestKeyEx > 0 && i.activeEarliestKeyEx < earliestKeyExp {
			earliestKeyExp = i.activeEarliestKeyEx
		}
	}

	if ttl := admission.ComputeGateTTL(deadlineMono, nowMono, earliestKeyExp, nowWallSec); ttl <= 0 {
		return i.rejectLocked(ctx, ErrLeaseExpired)
	}

	spec, err := wg.BuildDeviceSpec(i.nodePrivKey, i.listenPort, validated)
	if err != nil {
		return err
	}
	// U233/ADR-029: a running daemon's equal effective view preserves live
	// echo tuples. Restart, expiry, changed policy or peer binding still clears
	// them; gate closure, readback and durable commit remain mandatory.
	preserveLive := i.hasActiveSnapshot && i.gateOpen &&
		validated.View.PolicyRevision == i.activeRevision && i.activeSpec != nil &&
		reflect.DeepEqual(spec.Peers, i.activeSpec.Peers) &&
		slices.Equal(spec.SelfAddresses, i.activeSpec.SelfAddresses) &&
		reflect.DeepEqual(validated.Filter, i.activeFilter)

	// --- Five-step deny barrier (ADR-055 / ADR-057 / ADR-089) ---
	abortIfCanceled := func() error {
		if err := ctx.Err(); err != nil {
			return i.detachLocked(ctx, err)
		}
		return nil
	}

	// Step 1: Close gate, verify empty, raise durable revision_floor & pending=true.
	if err := abortIfCanceled(); err != nil {
		return err
	}
	if err := i.filter.CloseGate(ctx); err != nil {
		return i.detachLocked(ctx, err)
	}
	i.gateOpen = false
	if err := abortIfCanceled(); err != nil {
		return err
	}

	newFloor := i.revisionFloor
	if validated.View.PolicyRevision > newFloor {
		newFloor = validated.View.PolicyRevision
	}
	if nowWallNs > i.lastWallNs {
		i.lastWallNs = nowWallNs
	}

	pendingRec := i.buildRecord(machinePubKey, newFloor, true, state.CandidateMeta{
		PolicyRevision: validated.View.PolicyRevision,
		HistoryEpoch:   validated.View.HistoryEpoch,
		Seq:            validated.View.Seq,
		EnvelopeDigest: validated.View.EnvelopeDigest,
		AuthDigest:     validated.View.AuthDigest,
	})
	if err := i.store.Save(pendingRec); err != nil {
		return i.detachLocked(ctx, err)
	}
	i.revisionFloor = newFloor
	i.lastRecord = &pendingRec
	i.enrolled = true
	if err := abortIfCanceled(); err != nil {
		return err
	}

	// Step 2: Atomically replace static filter sets and flush live sets (gate stays closed).
	if !preserveLive {
		if err := i.filter.ReplaceSets(ctx, validated.Filter); err != nil {
			return i.detachLocked(ctx, err)
		}
	}
	if err := abortIfCanceled(); err != nil {
		return err
	}

	// Step 3: Install narrow WireGuard peers, local addresses, link up, and host routes.
	if err := i.dataplane.Apply(ctx, spec); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := abortIfCanceled(); err != nil {
		return err
	}

	// Step 4: Read back and verify filter sets (gate still empty) and WireGuard/netlink state,
	// then durably commit installation metadata and clear pending=false.
	if _, err := i.filter.VerifyStaticSets(ctx, validated.Filter, ""); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := abortIfCanceled(); err != nil {
		return err
	}
	if err := i.dataplane.Verify(ctx, spec); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := abortIfCanceled(); err != nil {
		return err
	}

	committedRec := i.buildCommittedRecord(machinePubKey, newFloor, state.CandidateMeta{
		PolicyRevision: validated.View.PolicyRevision,
		HistoryEpoch:   validated.View.HistoryEpoch,
		Seq:            validated.View.Seq,
		EnvelopeDigest: validated.View.EnvelopeDigest,
		AuthDigest:     validated.View.AuthDigest,
	})
	if err := i.store.Save(committedRec); err != nil {
		return i.detachLocked(ctx, err)
	}
	i.lastRecord = &committedRec
	if err := abortIfCanceled(); err != nil {
		return err
	}

	// Step 5: Open timed gate_open singleton only after verification & durable commit.
	finalNowMono := i.clock.NowMono()
	finalNowWall := i.clock.NowWall().UTC().Unix()
	ttl := admission.ComputeGateTTL(deadlineMono, finalNowMono, earliestKeyExp, finalNowWall)
	if ttl <= 0 {
		i.clearActiveSnapshotLocked()
		return i.rejectLocked(ctx, ErrLeaseExpired)
	}
	if err := i.filter.OpenGate(ctx, ttl); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := abortIfCanceled(); err != nil {
		return err
	}

	// ADR-045/055, AB-13: host acknowledgement may arrive after the cutoff;
	// never publish expired authority from the final gate-open transaction.
	if admission.ComputeGateTTL(deadlineMono, i.clock.NowMono(), earliestKeyExp, i.clock.NowWall().UTC().Unix()) <= 0 {
		i.clearActiveSnapshotLocked()
		return i.rejectLocked(ctx, ErrLeaseExpired)
	}

	i.gateOpen = true
	i.hasActiveSnapshot = true
	i.activeEpoch = validated.View.HistoryEpoch
	i.activeSeq = validated.View.Seq
	i.activeRevision = validated.View.PolicyRevision
	i.activeAuthDigest = validated.View.AuthDigest
	i.activeEnvDigest = validated.View.EnvelopeDigest
	i.activeDeadlineMono = deadlineMono
	i.activeEarliestKeyEx = earliestKeyExp
	i.activeBaseMono, i.activeSelfKeyEx = baseMono, selfKeyExp
	i.activeOwnAddresses = slices.Clone(validated.View.Self.Addresses)
	i.activeSpec = &spec
	i.activeFilter = validated.Filter
	if validated.View.IsSnapshot {
		i.activeLeaseExpires = validated.View.LeaseExpiresUnixS
	}
	return nil
}

// CloseGateOnExpiry closes gate_open when the ADR-045 offline lease or
// node-key expiry cutoff is reached without deleting the running daemon's link.
func (i *Installer) CloseGateOnExpiry(ctx context.Context) error {
	if err := i.mu.LockContext(ctx); err != nil {
		return err
	}
	defer i.mu.Unlock()
	return i.closeGateKeepClosedLocked(ctx)
}

// CheckLease closes the gate if the active monotonic lease or key expiry has elapsed.
func (i *Installer) CheckLease(ctx context.Context) (bool, error) {
	if err := i.mu.LockContext(ctx); err != nil {
		return false, err
	}
	defer i.mu.Unlock()
	// ADR-055: only proven containment permits the control loop to retry.
	// A closed diagnostic gate cannot hide failed host isolation.
	if i.isolationFailed {
		return false, ErrFilterIsolationFailed
	}
	if !i.gateOpen {
		return false, nil
	}
	ttl := admission.ComputeGateTTL(
		i.activeDeadlineMono,
		i.clock.NowMono(),
		i.activeEarliestKeyEx,
		i.clock.NowWall().UTC().Unix(),
	)
	if ttl > 0 {
		return true, nil
	}
	if err := i.closeGateKeepClosedLocked(ctx); err != nil {
		return false, err
	}
	return false, nil
}

// Down performs orderly teardown: close gate, clear live sets, remove owned
// peers/routes/link, and delete the owned nftables table only after link and
// route absence is proven (ADR-055, ADR-057).
func (i *Installer) Down(ctx context.Context) error {
	if err := i.mu.LockContext(ctx); err != nil {
		return err
	}
	defer i.mu.Unlock()
	if i.versionRefused != nil {
		return i.versionRefused
	}

	// ADR-057: teardown ends this installation session, even on partial failure.
	i.started = false
	i.hasActiveSnapshot = false
	if err := i.filter.CloseGate(ctx); err != nil {
		return i.shutdownFilterFailureLocked(ctx, err)
	}
	i.gateOpen = false
	i.hasActiveSnapshot = false
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := i.filter.FlushLiveSets(ctx); err != nil {
		return i.shutdownFilterFailureLocked(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := i.dataplane.Teardown(ctx); err != nil {
		// Preserve closed table whenever link deletion fails (ADR-055).
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// ADR-098: a successful backend return does not renew the shared budget.
	return errors.Join(i.filter.DeleteTable(ctx), ctx.Err())
}

// ADR-055/098: filter failure cannot prevent final owned-link cleanup. Keep
// the table on this path and spend only the existing shutdown deadline.
func (i *Installer) shutdownFilterFailureLocked(ctx context.Context, cause error) error {
	err := i.detachLocked(ctx, cause)
	if i.versionRefused != nil {
		// ADR-106 permits only its single close command on version refusal.
		return err
	}
	if ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	return errors.Join(err, i.dataplane.Teardown(ctx), ctx.Err())
}

// Status returns a copied, coherent installation view (ADR-099). Active fields
// are zero before a successful session snapshot and after detach, Down or Start
// (ADR-055/057). A closed gate may retain verified installation metadata: lease
// closure does not remove the link. GateOpen reflects acknowledged barrier state;
// callers must continue scheduling CheckLease, not use Status as authorization.
func (i *Installer) Status() Status {
	i.mu.Lock()
	defer i.mu.Unlock()
	s := Status{
		Started:                  i.started,
		GateOpen:                 i.gateOpen,
		IsolationFailed:          i.isolationFailed,
		HasActiveSessionSnapshot: i.hasActiveSnapshot,
		RevisionFloor:            i.revisionFloor,
	}
	if i.hasActiveSnapshot {
		s.ActiveEpoch = i.activeEpoch
		s.ActiveSeq = i.activeSeq
		s.ActivePolicyRevision = i.activeRevision
		s.OwnAddresses = slices.Clone(i.activeOwnAddresses)
		s.LeaseExpiresUnixS = i.activeLeaseExpires
	}
	return s
}

func (i *Installer) checkRevisionAndSequenceLocked(ctx context.Context, validated *admission.ValidatedView) error {
	v := validated.View
	if !v.IsSnapshot {
		if !i.hasActiveSnapshot {
			return ErrSnapshotRequired
		}
		if v.PeerExpiry {
			// The receiver may only take peers out of exactly the installed view.
			if i.activeBaseMono.IsZero() || v.HistoryEpoch != i.activeEpoch || v.Seq != i.activeSeq ||
				v.PolicyRevision != i.activeRevision || v.PolicyRevision < i.revisionFloor ||
				v.EnvelopeDigest != i.activeEnvDigest || v.AuthDigest != i.activeAuthDigest {
				return ErrSequenceMismatch
			}
			return nil
		}
		// ADR-030: a duplicate of the installed envelope is an idempotent no-op.
		duplicate := i.gateOpen && v.Seq == i.activeSeq &&
			v.EnvelopeDigest == i.activeEnvDigest && v.AuthDigest == i.activeAuthDigest
		if v.HistoryEpoch != i.activeEpoch || (!duplicate && (v.BaseSeq != i.activeSeq || v.Seq != i.activeSeq+1)) {
			return ErrSequenceMismatch
		}
		if v.PolicyRevision < i.activeRevision || v.PolicyRevision < i.revisionFloor {
			return i.rejectLocked(ctx, ErrRevisionRegression)
		}
		if v.PolicyRevision == i.activeRevision && v.AuthDigest != i.activeAuthDigest {
			return i.rejectLocked(ctx, ErrPolicyConflict)
		}
		return nil
	}

	// Snapshot checks against revision_floor and persisted pending/committed digests.
	if v.PolicyRevision < i.revisionFloor {
		return i.rejectLocked(ctx, ErrRevisionRegression)
	}
	if v.PolicyRevision == i.revisionFloor && i.lastRecord != nil {
		if i.lastRecord.Pending && i.lastRecord.PendingCandidate.PolicyRevision == v.PolicyRevision {
			if v.AuthDigest != i.lastRecord.PendingCandidate.AuthDigest {
				return i.rejectLocked(ctx, ErrPolicyConflict)
			}
		} else if i.lastRecord.HasCommitted && i.lastRecord.CommittedInstall.PolicyRevision == v.PolicyRevision {
			if v.AuthDigest != i.lastRecord.CommittedInstall.AuthDigest {
				return i.rejectLocked(ctx, ErrPolicyConflict)
			}
		}
	}
	// ADR-030 / ADR-114 / ADR-123 / AB-10: enforce monotonic history_epoch and
	// within-epoch sequence across active sessions and persisted restart records.
	if err := i.checkSnapshotEpochAndSeqLocked(v); err != nil {
		return err
	}
	// ADR-057: restart stays closed until this fresh authenticated snapshot.
	return nil
}

func (i *Installer) checkSnapshotEpochAndSeqLocked(v admission.View) error {
	if i.hasActiveSnapshot {
		if v.HistoryEpoch < i.activeEpoch || (v.HistoryEpoch == i.activeEpoch && v.Seq < i.activeSeq) {
			return ErrSequenceMismatch
		}
	}
	if i.lastRecord != nil {
		if i.lastRecord.HasCommitted {
			c := i.lastRecord.CommittedInstall
			if v.HistoryEpoch < c.HistoryEpoch || (v.HistoryEpoch == c.HistoryEpoch && v.Seq < c.Seq) {
				return ErrSequenceMismatch
			}
		}
		if i.lastRecord.Pending {
			p := i.lastRecord.PendingCandidate
			if v.HistoryEpoch < p.HistoryEpoch || (v.HistoryEpoch == p.HistoryEpoch && v.Seq < p.Seq) {
				return ErrSequenceMismatch
			}
		}
	}
	return nil
}

func (i *Installer) clearActiveSnapshotLocked() {
	// ADR-055/057: an expired final gate-open step has already replaced host
	// state and committed a different view. Only a fresh snapshot can recover it.
	i.hasActiveSnapshot = false
	i.activeEpoch = 0
	i.activeSeq = 0
	i.activeRevision = 0
	i.activeAuthDigest = [32]byte{}
	i.activeEnvDigest = [32]byte{}
	i.activeDeadlineMono = time.Time{}
	i.activeEarliestKeyEx = 0
	i.activeBaseMono, i.activeSelfKeyEx = time.Time{}, 0
	i.activeOwnAddresses = nil
	i.activeLeaseExpires = 0
	i.activeSpec = nil
	i.activeFilter = admission.FilterPolicy{}
}

func (i *Installer) rejectLocked(ctx context.Context, reason error) error {
	// ADR-055: preserve failed containment alongside the resynchronization reason.
	return errors.Join(reason, i.closeGateKeepClosedLocked(ctx))
}

func (i *Installer) buildRecord(machinePubKey [32]byte, floor uint64, pending bool, cand state.CandidateMeta) state.Record {
	rec := state.Record{
		BootID:                 i.bootID,
		NetworkID:              i.local.NetworkID,
		RecipientNodeID:        i.local.NodeID,
		MachinePublicKey:       machinePubKey,
		NodePublicKey:          i.local.NodePublicKey,
		LastObservedWallUnixNs: i.lastWallNs,
		RevisionFloor:          floor,
		Pending:                pending,
		PendingCandidate:       cand,
		ControllerOrigin:       i.controllerOrigin,
	}
	if i.lastRecord != nil && i.lastRecord.HasCommitted {
		rec.HasCommitted = true
		rec.CommittedInstall = i.lastRecord.CommittedInstall
	}
	return rec
}

func (i *Installer) buildCommittedRecord(machinePubKey [32]byte, floor uint64, committed state.CandidateMeta) state.Record {
	return state.Record{
		BootID:                 i.bootID,
		NetworkID:              i.local.NetworkID,
		RecipientNodeID:        i.local.NodeID,
		MachinePublicKey:       machinePubKey,
		NodePublicKey:          i.local.NodePublicKey,
		LastObservedWallUnixNs: i.lastWallNs,
		RevisionFloor:          floor,
		Pending:                false,
		HasCommitted:           true,
		CommittedInstall:       committed,
		ControllerOrigin:       i.controllerOrigin,
	}
}

func (i *Installer) closeGateKeepClosedLocked(ctx context.Context) error {
	if i.versionRefused != nil {
		return i.versionRefused
	}
	i.gateOpen = false
	if err := i.filter.CloseGate(ctx); err != nil {
		return i.detachLocked(ctx, err)
	}
	if err := i.filter.FlushLiveSets(ctx); err != nil {
		return i.detachLocked(ctx, err)
	}
	return nil
}

func (i *Installer) detachLocked(ctx context.Context, cause error) error {
	// ADR-055/098: canceling an apply revokes the writer, not containment.
	// The runtime supplies the shared shutdown budget; explicit deadlines
	// remain upper bounds, including an already exhausted cleanup deadline.
	ctx, cancel := containmentContext(ctx)
	defer cancel()
	i.gateOpen = false
	i.hasActiveSnapshot = false
	if i.versionRefused != nil {
		return i.versionRefused
	}
	if errors.Is(cause, filter.ErrUnsupportedNFTVersion) {
		return i.refuseVersionLocked(ctx, cause)
	}
	if err := i.filter.CloseGate(ctx); errors.Is(err, filter.ErrUnsupportedNFTVersion) {
		return i.refuseVersionLocked(ctx, errors.Join(cause, err))
	}
	if err := i.filter.FlushLiveSets(ctx); errors.Is(err, filter.ErrUnsupportedNFTVersion) {
		return i.refuseVersionLocked(ctx, errors.Join(cause, err))
	}
	if isoErr := i.dataplane.Isolate(ctx); isoErr != nil {
		i.isolationFailed = true
		return fmt.Errorf("%w: %w (cause: %w)", ErrFilterIsolationFailed, isoErr, cause)
	}
	return fmt.Errorf("%w: %w", ErrFilterUnavailable, cause)
}

// unsupportedVersionCloser is deliberately separate from ordinary filter
// ownership APIs: ADR-106 authorizes only the close-only refusal command.
type unsupportedVersionCloser interface {
	CloseGateOnVersionRefusal(context.Context) error
}

func (i *Installer) refuseVersionLocked(ctx context.Context, cause error) error {
	i.started = false
	var closeErr error
	if i.filterOwnership {
		closeErr = errors.New("install: close-only filter operation unavailable")
		if closer, ok := i.filter.(unsupportedVersionCloser); ok {
			closeErr = closer.CloseGateOnVersionRefusal(ctx)
		}
	}
	// ADR-106: retain the refusal through cleanup so Down cannot flush sets,
	// delete objects, retry the close command, or claim readiness afterward.
	i.versionRefused = errors.Join(ErrFilterUnavailable, cause, closeErr)
	return i.versionRefused
}
