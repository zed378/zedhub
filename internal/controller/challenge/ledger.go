// Package challenge implements the ADR-040 volatile bounded machine-key
// challenge attempt ledger, ADR-054 direct Ed25519 verification, and P1-05
// atomic enrollment handoff for zedhub-controller (P1-05, P1-07).
package challenge

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controlproto"
	controlv1 "github.com/zed378/zedhub/proto/gen/go/zedhub/control/v1"
)

const (
	// DefaultAttemptTTL is the ADR-040 controller monotonic challenge acceptance window (< 60 s, initial value).
	DefaultAttemptTTL = 60 * time.Second
	// MaxPerMachine is the ADR-040 per-machine outstanding attempt cap (initial value).
	MaxPerMachine = 4
	// MaxPerSource is the ADR-040 per-trusted-source outstanding attempt cap (initial value).
	MaxPerSource = 32
	// MaxGlobal is the ADR-040 global outstanding attempt cap (initial value).
	MaxGlobal = 4096
)

var (
	// ErrLedgerExhausted indicates a per-machine, per-source, or global ledger cap was reached (ADR-040).
	ErrLedgerExhausted = errors.New("challenge attempt ledger capacity exhausted")
	// ErrChallengeInvalid indicates an unknown, malformed, or context-invalid challenge attempt.
	ErrChallengeInvalid = errors.New("invalid or unknown challenge attempt")
	// ErrChallengeExpired indicates the challenge attempt exceeded its monotonic acceptance window.
	ErrChallengeExpired = errors.New("challenge attempt expired")
	// ErrChallengeReplay indicates the challenge attempt was already consumed.
	ErrChallengeReplay = errors.New("challenge attempt already consumed")
	// ErrForeignStream indicates an attempt bound to a different Connect stream (ADR-067).
	ErrForeignStream = errors.New("challenge attempt belongs to another stream")
)

// LedgerConfig configures the volatile in-memory challenge attempt ledger (ADR-040).
type LedgerConfig struct {
	ControllerID  string
	AttemptTTL    time.Duration // Must be in (0, 60s]; defaults to 60s (initial value, accepted when age < ttl)
	MaxPerMachine int           // Defaults to 4 (initial value)
	MaxPerSource  int           // Defaults to 32 (initial value)
	MaxGlobal     int           // Defaults to 4096 (initial value)
	Now           func() time.Time
}

// IssueInput carries validated challenge parameters to record in the ledger.
type IssueInput struct {
	StreamID        uint64
	MachinePubKey   [controlproto.Ed25519PublicKeySize]byte
	Operation       controlv1.MachineChallengeOperation
	NetworkID       string
	NodeID          string
	SelectedVersion controlproto.ProtocolVersion
	TrustedSource   netip.Addr
	HasSource       bool
}

// IssuedChallenge holds the immutable controller-generated challenge context.
type IssuedChallenge struct {
	Nonce           [controlproto.NonceSize]byte
	AttemptID       [controlproto.AttemptIDSize]byte
	BootEpoch       [controlproto.BootEpochSize]byte
	ControllerID    string
	SelectedVersion controlproto.ProtocolVersion
}

// ClaimedAttempt holds the immutable context of a claimed and consumed attempt.
type ClaimedAttempt struct {
	AttemptID       [controlproto.AttemptIDSize]byte
	Nonce           [controlproto.NonceSize]byte
	BootEpoch       [controlproto.BootEpochSize]byte
	ControllerID    string
	MachinePubKey   [controlproto.Ed25519PublicKeySize]byte
	Operation       controlv1.MachineChallengeOperation
	NetworkID       string
	NodeID          string
	SelectedVersion controlproto.ProtocolVersion
	Deadline        time.Time
}

// LedgerMetrics exposes secret-free occupancy and rejection counters (DET-01, DET-02).
type LedgerMetrics struct {
	ActiveEntries           int
	PendingEntries          int
	ConsumedRetainedEntries int
	IssuedTotal             uint64
	ConsumedTotal           uint64
	RejectedGlobal          uint64
	RejectedPerMachine      uint64
	RejectedPerSource       uint64
	RejectedExpired         uint64
	RejectedReplay          uint64
	RejectedUnknown         uint64
	RejectedForeignStream   uint64
	ExpiredSwept            uint64
}

type attemptEntry struct {
	attemptID     [controlproto.AttemptIDSize]byte
	nonce         [controlproto.NonceSize]byte
	streamID      uint64
	machinePubKey [controlproto.Ed25519PublicKeySize]byte
	operation     controlv1.MachineChallengeOperation
	networkID     string
	nodeID        string
	selectedVer   controlproto.ProtocolVersion
	trustedSource netip.Addr
	hasSource     bool
	deadline      time.Time
	consumed      bool
}

// Ledger stores pending and retained-consumed challenge attempts in volatile memory (ADR-040).
type Ledger struct {
	controllerID  string
	bootEpoch     [controlproto.BootEpochSize]byte
	ttl           time.Duration
	maxPerMachine int
	maxPerSource  int
	maxGlobal     int
	now           func() time.Time

	mu         sync.Mutex
	entries    map[[controlproto.AttemptIDSize]byte]*attemptEntry
	perMachine map[[controlproto.Ed25519PublicKeySize]byte]int
	perSource  map[netip.Addr]int

	issuedTotal   uint64
	consumedTotal uint64
	rejGlobal     uint64
	rejMachine    uint64
	rejSource     uint64
	rejExpired    uint64
	rejReplay     uint64
	rejUnknown    uint64
	rejForeign    uint64
	expiredSwept  uint64
}

// NewLedger creates a fresh volatile attempt ledger with a new CSPRNG boot_epoch.
func NewLedger(cfg LedgerConfig) (*Ledger, error) {
	if err := controlproto.ValidateOpaqueID(cfg.ControllerID, 1, controlproto.MaxControllerIDBytes); err != nil {
		return nil, fmt.Errorf("controller_id: %w", err)
	}
	ttl := cfg.AttemptTTL
	if ttl == 0 {
		ttl = DefaultAttemptTTL
	}
	if ttl < 0 || ttl > DefaultAttemptTTL {
		return nil, fmt.Errorf("attempt TTL must be in (0, %s]", DefaultAttemptTTL)
	}
	maxMachine := cfg.MaxPerMachine
	if maxMachine <= 0 {
		maxMachine = MaxPerMachine
	}
	maxSource := cfg.MaxPerSource
	if maxSource <= 0 {
		maxSource = MaxPerSource
	}
	maxGlobal := cfg.MaxGlobal
	if maxGlobal <= 0 {
		maxGlobal = MaxGlobal
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var epoch [controlproto.BootEpochSize]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, fmt.Errorf("generate boot_epoch: %w", err)
	}

	return &Ledger{
		controllerID:  cfg.ControllerID,
		bootEpoch:     epoch,
		ttl:           ttl,
		maxPerMachine: maxMachine,
		maxPerSource:  maxSource,
		maxGlobal:     maxGlobal,
		now:           nowFn,
		entries:       make(map[[controlproto.AttemptIDSize]byte]*attemptEntry),
		perMachine:    make(map[[controlproto.Ed25519PublicKeySize]byte]int),
		perSource:     make(map[netip.Addr]int),
	}, nil
}

// BootEpoch returns a copy of this ledger's process-local CSPRNG boot_epoch.
func (l *Ledger) BootEpoch() [controlproto.BootEpochSize]byte {
	return l.bootEpoch
}

// ControllerID returns the configured byte-exact controller identity.
func (l *Ledger) ControllerID() string {
	return l.controllerID
}

// Issue creates a new pending challenge attempt if capacity allows, sweeping only
// already-expired entries and never evicting live records (ADR-040).
func (l *Ledger) Issue(in IssueInput) (*IssuedChallenge, error) {
	if err := validateIssueInput(in); err != nil {
		return nil, err
	}

	var nonce [controlproto.NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate challenge nonce: %w", err)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepExpiredLocked(now)

	if len(l.entries) >= l.maxGlobal {
		l.rejGlobal++
		return nil, ErrLedgerExhausted
	}
	if l.perMachine[in.MachinePubKey] >= l.maxPerMachine {
		l.rejMachine++
		return nil, ErrLedgerExhausted
	}
	if in.HasSource && l.perSource[in.TrustedSource] >= l.maxPerSource {
		l.rejSource++
		return nil, ErrLedgerExhausted
	}

	var attemptID [controlproto.AttemptIDSize]byte
	for {
		if _, err := rand.Read(attemptID[:]); err != nil {
			return nil, fmt.Errorf("generate attempt_id: %w", err)
		}
		if _, exists := l.entries[attemptID]; !exists {
			break
		}
	}

	entry := &attemptEntry{
		attemptID:     attemptID,
		nonce:         nonce,
		streamID:      in.StreamID,
		machinePubKey: in.MachinePubKey,
		operation:     in.Operation,
		networkID:     in.NetworkID,
		nodeID:        in.NodeID,
		selectedVer:   in.SelectedVersion,
		trustedSource: in.TrustedSource,
		hasSource:     in.HasSource,
		deadline:      now.Add(l.ttl),
	}
	l.entries[attemptID] = entry
	l.perMachine[in.MachinePubKey]++
	if in.HasSource {
		l.perSource[in.TrustedSource]++
	}
	l.issuedTotal++

	return &IssuedChallenge{
		Nonce:           nonce,
		AttemptID:       attemptID,
		BootEpoch:       l.bootEpoch,
		ControllerID:    l.controllerID,
		SelectedVersion: in.SelectedVersion,
	}, nil
}

// Claim atomically consumes a pending attempt bound to streamID on its first
// well-formed submission, retaining the consumed marker until deadline_mono (ADR-040).
func (l *Ledger) Claim(streamID uint64, attemptID [controlproto.AttemptIDSize]byte) (*ClaimedAttempt, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	entry, ok := l.entries[attemptID]
	if !ok {
		l.rejUnknown++
		return nil, ErrChallengeInvalid
	}
	if !now.Before(entry.deadline) {
		l.deleteEntryLocked(attemptID, entry)
		l.expiredSwept++
		l.rejExpired++
		return nil, ErrChallengeExpired
	}
	if entry.streamID != streamID {
		// Reject foreign-stream use without burning the issuing stream's attempt (ADR-067).
		l.rejForeign++
		return nil, ErrForeignStream
	}
	if entry.consumed {
		l.rejReplay++
		return nil, ErrChallengeReplay
	}

	// ADR-040: mark consumed before returning for admission/verification; never revert.
	entry.consumed = true
	l.consumedTotal++

	return &ClaimedAttempt{
		AttemptID:       entry.attemptID,
		Nonce:           entry.nonce,
		BootEpoch:       l.bootEpoch,
		ControllerID:    l.controllerID,
		MachinePubKey:   entry.machinePubKey,
		Operation:       entry.operation,
		NetworkID:       entry.networkID,
		NodeID:          entry.nodeID,
		SelectedVersion: entry.selectedVer,
		Deadline:        entry.deadline,
	}, nil
}

// Metrics returns a point-in-time snapshot of secret-free ledger counters.
func (l *Ledger) Metrics() LedgerMetrics {
	l.mu.Lock()
	defer l.mu.Unlock()
	pending := 0
	consumed := 0
	for _, e := range l.entries {
		if e.consumed {
			consumed++
		} else {
			pending++
		}
	}
	return LedgerMetrics{
		ActiveEntries:           len(l.entries),
		PendingEntries:          pending,
		ConsumedRetainedEntries: consumed,
		IssuedTotal:             l.issuedTotal,
		ConsumedTotal:           l.consumedTotal,
		RejectedGlobal:          l.rejGlobal,
		RejectedPerMachine:      l.rejMachine,
		RejectedPerSource:       l.rejSource,
		RejectedExpired:         l.rejExpired,
		RejectedReplay:          l.rejReplay,
		RejectedUnknown:         l.rejUnknown,
		RejectedForeignStream:   l.rejForeign,
		ExpiredSwept:            l.expiredSwept,
	}
}

func (l *Ledger) sweepExpiredLocked(now time.Time) {
	for id, e := range l.entries {
		if !now.Before(e.deadline) {
			l.deleteEntryLocked(id, e)
			l.expiredSwept++
		}
	}
}

func (l *Ledger) deleteEntryLocked(id [controlproto.AttemptIDSize]byte, e *attemptEntry) {
	delete(l.entries, id)
	if n := l.perMachine[e.machinePubKey] - 1; n <= 0 {
		delete(l.perMachine, e.machinePubKey)
	} else {
		l.perMachine[e.machinePubKey] = n
	}
	if e.hasSource {
		if n := l.perSource[e.trustedSource] - 1; n <= 0 {
			delete(l.perSource, e.trustedSource)
		} else {
			l.perSource[e.trustedSource] = n
		}
	}
}

func isSupportedProtocolVersion(v controlproto.ProtocolVersion) bool {
	return v.Major == controlproto.SupportedProtocolMajor &&
		v.Minor >= controlproto.MinSupportedProtocolMinor &&
		v.Minor <= controlproto.MaxSupportedProtocolMinor
}

func validateIssueInput(in IssueInput) error {
	if !isSupportedProtocolVersion(in.SelectedVersion) {
		return controlproto.ErrUnsupportedVersion
	}
	if err := controlproto.ValidateCanonicalUUID(in.NetworkID); err != nil {
		return err
	}
	switch in.Operation {
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_AUTHENTICATE:
		if err := controlproto.ValidateCanonicalUUID(in.NodeID); err != nil {
			return err
		}
	case controlv1.MachineChallengeOperation_MACHINE_CHALLENGE_OPERATION_ENROLL:
		if in.NodeID != "" {
			return fmt.Errorf("%w: node_id must be empty for ENROLL", controlproto.ErrInvalidField)
		}
	default:
		return fmt.Errorf("%w: invalid challenge operation", controlproto.ErrInvalidField)
	}
	return nil
}
