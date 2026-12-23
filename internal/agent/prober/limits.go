// Package prober schedules bounded, authenticated disco reachability probes
// for authorized peer candidates and exposes confirmed direct paths for P2-07
// (P2-03 sections 05, 07.2, 10, 12.2, 12.3, 12.4 and 20; ADR-127, ADR-169,
// ADR-175, ADR-180, ADR-182, ADR-183).
//
// This package never references WireGuard, MuxBind, AllowedIPs, or packet
// filters (AB-10). A confirmed path is strictly an authenticated Ping/Pong
// signal and never authorizes user traffic.
package prober

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/zed378/zedhub/internal/candidateaddr"
	"github.com/zed378/zedhub/internal/diag"
)

const (
	// MaxCandidatesPerPeer caps validated candidates per peer including any
	// administrator endpoint (initial value, ADR-127, ADR-169, ADR-182).
	MaxCandidatesPerPeer = 8
	// MaxCandidateStringBytes bounds candidate text length before parsing
	// (exact existing cap, controlproto.MaxEndpointStringBytes / candidateaddr).
	MaxCandidateStringBytes = candidateaddr.MaxStringBytes
	// MaxLearnedPerPeer caps candidates learned from accepted Pings, on top of
	// MaxCandidatesPerPeer (initial value, ADR-188).
	MaxLearnedPerPeer = 2
	// LearnedTTL removes an unconfirmed learned candidate this long after the
	// last Ping from it (initial value, ADR-188, 3 * KeepaliveInterval).
	LearnedTTL = 75 * time.Second
	// MaxPeers caps tracked authorized peers (initial value, ADR-126).
	MaxPeers = 49
	// MaxHostAddrs caps cached local host addresses (initial value, matches
	// candidate.MaxScannedAddresses).
	MaxHostAddrs = 1024

	// MaxPendingPerPeer caps concurrent in-flight probes per peer
	// (initial value, ADR-127, ADR-182; matches disco.MaxPendingPerPeer).
	MaxPendingPerPeer = 4
	// MaxPendingGlobal caps concurrent in-flight probes across all peers
	// (initial value, ADR-127, ADR-182; matches disco.MaxPendingGlobal).
	MaxPendingGlobal = 32
	// ProbeTimeout is the monotonic expiry for one outbound Ping
	// (initial value, ADR-127, P2-02 section 07; matches disco.ProbeTimeout).
	ProbeTimeout = 2 * time.Second

	// BackoffInitial is the initial retry delay after a probe timeout
	// (initial value, ADR-127, ADR-183).
	BackoffInitial = 250 * time.Millisecond
	// BackoffMax is the maximum retry delay after repeated probe timeouts
	// (initial value, ADR-127, ADR-183).
	BackoffMax = 4 * time.Second
	// DormantAfterFailures moves an unconfirmed candidate to slow retry after
	// this many consecutive timeouts (initial value, ADR-183, SC-P203-12).
	DormantAfterFailures = 6
	// DormantRetryInterval is the periodic re-probe interval for a dormant
	// candidate (initial value, ADR-183, SC-P203-12).
	DormantRetryInterval = 25 * time.Second

	// KeepaliveInterval is the probe interval for a confirmed path
	// (initial value, ADR-127, ADR-183).
	KeepaliveInterval = 25 * time.Second
	// ConfirmedStaleTimeout evicts a confirmed path after this duration without
	// a valid Pong (initial value, ADR-183, 3 * KeepaliveInterval).
	ConfirmedStaleTimeout = 75 * time.Second

	// PeerProbeRatePerSec is the sustained outbound probe rate per peer
	// (initial value, ADR-182, ADR-183, OD-P203-5).
	PeerProbeRatePerSec = 4
	// PeerProbeBurst is the burst allowance per peer (initial value, ADR-182, ADR-183).
	PeerProbeBurst = 4
	// GlobalProbeRatePerSec is the sustained outbound probe rate across all peers
	// (initial value, ADR-182, ADR-183, OD-P203-5).
	GlobalProbeRatePerSec = 32
	// GlobalProbeBurst is the global burst allowance (initial value, ADR-182, ADR-183).
	GlobalProbeBurst = 32
	// DestProbeRatePerSec is the sustained outbound probe rate per destination
	// address (/32 IPv4 or /64 IPv6) (initial value, ADR-182, ADR-183, OD-P203-5).
	DestProbeRatePerSec = 2
	// DestProbeBurst is the burst allowance per destination address
	// (initial value, ADR-182, ADR-183, OD-P203-5).
	DestProbeBurst = 2
	// MaxDestRateEntries caps the destination rate-limit table
	// (initial value, ADR-182, ADR-183, OD-P203-5).
	MaxDestRateEntries = 4096

	// HostAddrsCacheTTL caches HostAddrs results to avoid repeated interface
	// scans (initial value, ADR-183, P2-03 section 11).
	HostAddrsCacheTTL = 30 * time.Second

	// HintCallTimeout bounds one best-effort RequestCallMeMaybe call
	// (initial value, ADR-175).
	HintCallTimeout = 5 * time.Second

	// maxDrainPerTick bounds channel draining per loop iteration so bursts do
	// not starve timer handling or context cancellation.
	maxDrainPerTick = 64

	peerTokenInterval   = time.Second / PeerProbeRatePerSec
	globalTokenInterval = time.Second / GlobalProbeRatePerSec
	destTokenInterval   = time.Second / DestProbeRatePerSec
)

// Fixed sentinel errors without addresses, ports, or node IDs (AB-21).
var (
	ErrNilDisco       = errors.New("prober: disco prober is required")
	ErrAlreadyRunning = errors.New("prober: already running")
	ErrInvalidInput   = errors.New("prober: invalid input")
)

// CandidateSource identifies whether a candidate came from the administrator's
// endpoint field, from discovered peer candidates (ADR-169), or from the source
// of an accepted Ping (ADR-188).
type CandidateSource uint8

const (
	SourceDiscovered CandidateSource = iota + 1
	SourceAdminEndpoint
	SourceLearned
)

func (s CandidateSource) label() string {
	switch s {
	case SourceDiscovered:
		return "discovered"
	case SourceAdminEndpoint:
		return "admin"
	case SourceLearned:
		return "learned"
	default:
		return "unknown"
	}
}

// ConfirmedPath is an immutable, authenticated direct-path observation (never
// WG authorization by itself). Produced by P2-03, consumed by P2-07.
type ConfirmedPath struct {
	PeerNodeID  string
	Remote      netip.AddrPort
	LocalPort   uint16
	RTT         time.Duration
	ConfirmedAt time.Time // monotonic
	Source      CandidateSource
}

// String redacts address, port, and node ID (AB-21).
func (cp ConfirmedPath) String() string {
	return fmt.Sprintf("confirmed_path{source=%s has_rtt=%t}", cp.Source.label(), cp.RTT > 0)
}

// GoString redacts address, port, and node ID (AB-21).
func (cp ConfirmedPath) GoString() string { return cp.String() }

// Format redacts ConfirmedPath across all fmt verbs (AB-21).
func (cp ConfirmedPath) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, cp.String()) }

// MarshalText redacts ConfirmedPath from text serialization (AB-21).
func (cp ConfirmedPath) MarshalText() ([]byte, error) { return []byte(cp.String()), nil }

// LogValue emits only source and has_rtt metadata (AB-21).
func (cp ConfirmedPath) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("source", cp.Source.label()),
		slog.Bool("has_rtt", cp.RTT > 0),
	)
}

// PathSource is the read-only seam consumed by P2-07 (and P2-10 diagnostics).
type PathSource interface {
	ConfirmedPaths(peerNodeID string) []ConfirmedPath // sorted by RTT, then Remote
	AllConfirmedPaths() []ConfirmedPath               // sorted by RTT, then PeerNodeID, then Remote
	Changes() <-chan struct{}                         // capacity-1 coalesced notification
	RefreshPeer(peerNodeID string)
	// CheckPath probes one confirmed path now. No answer removes it.
	CheckPath(peerNodeID string, remote netip.AddrPort)
}

// PeerInput supplies one authorized peer's probe inputs from the netmap.
type PeerInput struct {
	NodeID        string
	HasDiscoKey   bool
	AdminEndpoint string   // empty or one canonical numeric UDP endpoint (ADR-169)
	Candidates    []string // discovered candidates as text (up to 7 or 8)
}

// Stats holds aggregate counters with no addresses, ports, or node IDs (AB-21).
type Stats struct {
	PingsSent         uint64
	Confirmed         uint64
	Dormant           uint64
	StaleEvicted      uint64
	CandidatesRefused uint64
	RateLimited       uint64
	DestTableFull     uint64
	DroppedUnmatched  uint64
	HintsRequested    uint64
	HintsReceived     uint64
}

// String redacts prober state from diagnostics (AB-21).
func (*Prober) String() string { return diag.Redacted }

// GoString redacts prober state from Go-syntax diagnostics (AB-21).
func (*Prober) GoString() string { return diag.Redacted }

// Format redacts prober state across all fmt verbs (AB-21).
func (*Prober) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, diag.Redacted) }

// MarshalText redacts prober state from text serialization (AB-21).
func (*Prober) MarshalText() ([]byte, error) { return []byte(diag.Redacted), nil }

// LogValue redacts prober state from structured logs (AB-21).
func (*Prober) LogValue() slog.Value { return slog.StringValue(diag.Redacted) }
