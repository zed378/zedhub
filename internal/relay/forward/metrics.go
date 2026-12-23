// Package forward implements the bounded, TLS-1.3-only TCP relay forwarding
// server for zedhub-relay (P2-05, ADR-164, ADR-166, ADR-168, ADR-176 to ADR-179).
// Ciphertext is never inspected, logged, or persisted; every event and counter
// uses fixed allowlisted categories with no identifiers (AB-09, AB-21).
package forward

import "sync/atomic"

// EventCode identifies a fixed lifecycle event emitted by Server.
type EventCode uint8

const (
	EventListen EventCode = iota + 1
	EventTLSReload
	EventRelayState
	EventShutdown
)

// Event carries a fixed event code, an allowlisted reason category, and an
// outcome flag without any IP, node ID, network ID, relay ID, key, or token (AB-21).
type Event struct {
	Code   EventCode
	Reason string
	Failed bool
}

func sanitizeEventReason(reason string) string {
	switch reason {
	case "none", "config", "listen", "tls", "state_stale", "protocol", "capacity", "canceled", "deadline", "failure":
		return reason
	default:
		return "failure"
	}
}

// Stats is a bounded snapshot of aggregate relay counters and gauges
// matching P2-05 section 20.1 (ADR-124, AB-09, AB-21). No identifiers or labels
// derived from peer input are ever recorded.
type Stats struct {
	ConnectionsActive uint64
	PairsActive       uint64

	BytesForwardedRx  uint64
	BytesForwardedTx  uint64
	FramesForwardedRx uint64
	FramesForwardedTx uint64

	DroppedPairQueueFull   uint64
	DroppedConnQueueFull   uint64
	DroppedGlobalQueueFull uint64
	DroppedDstOffline      uint64
	DroppedPairNotAdmitted uint64
	DroppedRateNode        uint64
	DroppedRateGlobal      uint64

	RejectedTLS        uint64
	RejectedVersion    uint64
	RejectedMalformed  uint64
	RejectedOversized  uint64
	RejectedAuth       uint64
	RejectedProof      uint64
	RejectedStateStale uint64
	RejectedRate       uint64
	RejectedCapacity   uint64
	RejectedTimeout    uint64

	PairClosedRefused        uint64
	PairClosedExpired        uint64
	PairClosedRevoked        uint64
	PairClosedKeyCompromised uint64
	PairClosedPairLimit      uint64
	PairClosedDisconnect     uint64
}

type metrics struct {
	connectionsActive atomic.Int64
	pairsActive       atomic.Int64

	bytesForwardedRx  atomic.Uint64
	bytesForwardedTx  atomic.Uint64
	framesForwardedRx atomic.Uint64
	framesForwardedTx atomic.Uint64

	droppedPairQueueFull   atomic.Uint64
	droppedConnQueueFull   atomic.Uint64
	droppedGlobalQueueFull atomic.Uint64
	droppedDstOffline      atomic.Uint64
	droppedPairNotAdmitted atomic.Uint64
	droppedRateNode        atomic.Uint64
	droppedRateGlobal      atomic.Uint64

	rejectedTLS        atomic.Uint64
	rejectedVersion    atomic.Uint64
	rejectedMalformed  atomic.Uint64
	rejectedOversized  atomic.Uint64
	rejectedAuth       atomic.Uint64
	rejectedProof      atomic.Uint64
	rejectedStateStale atomic.Uint64
	rejectedRate       atomic.Uint64
	rejectedCapacity   atomic.Uint64
	rejectedTimeout    atomic.Uint64

	pairClosedRefused        atomic.Uint64
	pairClosedExpired        atomic.Uint64
	pairClosedRevoked        atomic.Uint64
	pairClosedKeyCompromised atomic.Uint64
	pairClosedPairLimit      atomic.Uint64
	pairClosedDisconnect     atomic.Uint64
}

func (m *metrics) snapshot() Stats {
	conns := m.connectionsActive.Load()
	if conns < 0 {
		conns = 0
	}
	pairs := m.pairsActive.Load()
	if pairs < 0 {
		pairs = 0
	}
	return Stats{
		ConnectionsActive:        uint64(conns), // #nosec G115 -- clamped >= 0
		PairsActive:              uint64(pairs), // #nosec G115 -- clamped >= 0
		BytesForwardedRx:         m.bytesForwardedRx.Load(),
		BytesForwardedTx:         m.bytesForwardedTx.Load(),
		FramesForwardedRx:        m.framesForwardedRx.Load(),
		FramesForwardedTx:        m.framesForwardedTx.Load(),
		DroppedPairQueueFull:     m.droppedPairQueueFull.Load(),
		DroppedConnQueueFull:     m.droppedConnQueueFull.Load(),
		DroppedGlobalQueueFull:   m.droppedGlobalQueueFull.Load(),
		DroppedDstOffline:        m.droppedDstOffline.Load(),
		DroppedPairNotAdmitted:   m.droppedPairNotAdmitted.Load(),
		DroppedRateNode:          m.droppedRateNode.Load(),
		DroppedRateGlobal:        m.droppedRateGlobal.Load(),
		RejectedTLS:              m.rejectedTLS.Load(),
		RejectedVersion:          m.rejectedVersion.Load(),
		RejectedMalformed:        m.rejectedMalformed.Load(),
		RejectedOversized:        m.rejectedOversized.Load(),
		RejectedAuth:             m.rejectedAuth.Load(),
		RejectedProof:            m.rejectedProof.Load(),
		RejectedStateStale:       m.rejectedStateStale.Load(),
		RejectedRate:             m.rejectedRate.Load(),
		RejectedCapacity:         m.rejectedCapacity.Load(),
		RejectedTimeout:          m.rejectedTimeout.Load(),
		PairClosedRefused:        m.pairClosedRefused.Load(),
		PairClosedExpired:        m.pairClosedExpired.Load(),
		PairClosedRevoked:        m.pairClosedRevoked.Load(),
		PairClosedKeyCompromised: m.pairClosedKeyCompromised.Load(),
		PairClosedPairLimit:      m.pairClosedPairLimit.Load(),
		PairClosedDisconnect:     m.pairClosedDisconnect.Load(),
	}
}
