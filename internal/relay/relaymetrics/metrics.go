// Package relaymetrics exports aggregate snapshots, never pair identities (AB-09, AB-21).
package relaymetrics

import (
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/obs/metrics"
	"github.com/zed378/zedhub/internal/relay/forward"
	"github.com/zed378/zedhub/internal/relay/stunserver"
)

type Sources struct {
	Forward           func() forward.Stats
	STUN              func() stunserver.Stats
	StateFresh        func() bool
	CertificateExpiry func() time.Time
}

const (
	received        = "received"
	sent            = "sent"
	pairQueueFull   = "pair_queue_full"
	connQueueFull   = "conn_queue_full"
	globalQueueFull = "global_queue_full"
	dstOffline      = "dst_offline"
	pairNotAdmitted = "pair_not_admitted"
	rateNode        = "rate_node"
	rateGlobal      = "rate_global"
	reasonTLS       = "tls"
	version         = "version"
	malformed       = "malformed"
	oversized       = "oversized"
	auth            = "auth"
	proof           = "proof"
	stateStale      = "state_stale"
	rate            = "rate"
	capacity        = "capacity"
	timeout         = "timeout"
	refused         = "refused"
	expired         = "expired"
	revoked         = "revoked"
	keyCompromised  = "key_compromised"
	pairLimit       = "pair_limit"
	disconnect      = "disconnect"
	served          = "served"
	invalidSource   = "invalid_source"
	rateLimitSource = "rate_limit_source"
	rateLimitGlobal = "rate_limit_global"
	invalidMessage  = "invalid_message"
	writeError      = "write_error"
	readError       = "read_error"
)

// New omits absent sources and leaves forwarding's existing atomics untouched (ADR-221).
func New(s Sources) (*metrics.Registry, func(), error) {
	r, err := metrics.New(metrics.MaxSeries)
	if err != nil {
		return nil, nil, err
	}
	process, err := metrics.RegisterProcess(r)
	if err != nil {
		return nil, nil, err
	}
	var definitions []metrics.Definition
	if s.Forward != nil {
		definitions = append(definitions,
			metrics.Definition{Name: "zedhub_relay_connections_active", Help: "Active relay connections.", Kind: metrics.Gauge},
			metrics.Definition{Name: "zedhub_relay_pairs_active", Help: "Active directed relay pairs.", Kind: metrics.Gauge},
			counter("zedhub_relay_forwarded_bytes_total", "Forwarded ciphertext bytes.", received, sent),
			counter("zedhub_relay_forwarded_frames_total", "Forwarded ciphertext frames.", received, sent),
			counter("zedhub_relay_dropped_frames_total", "Dropped relay frames.", pairQueueFull, connQueueFull, globalQueueFull, dstOffline, pairNotAdmitted, rateNode, rateGlobal),
			counter("zedhub_relay_rejected_total", "Refused relay requests.", reasonTLS, version, malformed, oversized, auth, proof, stateStale, rate, capacity, timeout),
			counter("zedhub_relay_pairs_closed_total", "Closed directed relay pairs.", refused, expired, revoked, keyCompromised, pairLimit, disconnect),
		)
	}
	if s.STUN != nil {
		definitions = append(definitions,
			counter("zedhub_stun_requests_total", "STUN server outcomes.", served, invalidSource, rateLimitSource, rateLimitGlobal, invalidMessage, writeError, readError),
			metrics.Definition{Name: "zedhub_stun_source_evictions_total", Help: "Sources dropped from the full rate limit table.", Kind: metrics.Counter})
	}
	if s.StateFresh != nil {
		definitions = append(definitions, metrics.Definition{Name: "zedhub_relay_state_fresh", Help: "Controller state is fresh.", Kind: metrics.Gauge})
	}
	if s.CertificateExpiry != nil {
		definitions = append(definitions, metrics.Definition{Name: "zedhub_relay_certificate_expiry_seconds", Help: "Certificate in use expiry in Unix seconds.", Kind: metrics.Gauge})
	}
	for _, d := range definitions {
		if err := r.Register(d); err != nil {
			return nil, nil, err
		}
	}
	var mu sync.Mutex
	refresh := func() {
		mu.Lock()
		defer mu.Unlock()
		process()
		if s.Forward != nil {
			copyForward(r, s.Forward())
		}
		if s.STUN != nil {
			copySTUN(r, s.STUN())
		}
		if s.StateFresh != nil {
			value := 0.0
			if s.StateFresh() {
				value = 1
			}
			_ = r.Set("zedhub_relay_state_fresh", nil, value)
		}
		if s.CertificateExpiry != nil {
			value := 0.0
			if expiry := s.CertificateExpiry(); !expiry.IsZero() {
				value = float64(expiry.Unix())
			}
			_ = r.Set("zedhub_relay_certificate_expiry_seconds", nil, value)
		}
	}
	refresh()
	return r, refresh, nil
}

func counter(name, help string, reasons ...string) metrics.Definition {
	return metrics.Definition{Name: name, Help: help, Kind: metrics.Counter, Labels: map[string][]string{"reason": reasons}}
}

func total(r *metrics.Registry, family, reason string, value uint64) {
	// Definitions and labels are fixed above; stale snapshots must not lower totals.
	_ = r.SetTotal(family, metrics.Labels{"reason": reason}, value)
}

func copyForward(r *metrics.Registry, s forward.Stats) {
	_ = r.Set("zedhub_relay_connections_active", nil, float64(s.ConnectionsActive))
	_ = r.Set("zedhub_relay_pairs_active", nil, float64(s.PairsActive))
	total(r, "zedhub_relay_forwarded_bytes_total", received, s.BytesForwardedRx)
	total(r, "zedhub_relay_forwarded_bytes_total", sent, s.BytesForwardedTx)
	total(r, "zedhub_relay_forwarded_frames_total", received, s.FramesForwardedRx)
	total(r, "zedhub_relay_forwarded_frames_total", sent, s.FramesForwardedTx)
	total(r, "zedhub_relay_dropped_frames_total", pairQueueFull, s.DroppedPairQueueFull)
	total(r, "zedhub_relay_dropped_frames_total", connQueueFull, s.DroppedConnQueueFull)
	total(r, "zedhub_relay_dropped_frames_total", globalQueueFull, s.DroppedGlobalQueueFull)
	total(r, "zedhub_relay_dropped_frames_total", dstOffline, s.DroppedDstOffline)
	total(r, "zedhub_relay_dropped_frames_total", pairNotAdmitted, s.DroppedPairNotAdmitted)
	total(r, "zedhub_relay_dropped_frames_total", rateNode, s.DroppedRateNode)
	total(r, "zedhub_relay_dropped_frames_total", rateGlobal, s.DroppedRateGlobal)
	total(r, "zedhub_relay_rejected_total", reasonTLS, s.RejectedTLS)
	total(r, "zedhub_relay_rejected_total", version, s.RejectedVersion)
	total(r, "zedhub_relay_rejected_total", malformed, s.RejectedMalformed)
	total(r, "zedhub_relay_rejected_total", oversized, s.RejectedOversized)
	total(r, "zedhub_relay_rejected_total", auth, s.RejectedAuth)
	total(r, "zedhub_relay_rejected_total", proof, s.RejectedProof)
	total(r, "zedhub_relay_rejected_total", stateStale, s.RejectedStateStale)
	total(r, "zedhub_relay_rejected_total", rate, s.RejectedRate)
	total(r, "zedhub_relay_rejected_total", capacity, s.RejectedCapacity)
	total(r, "zedhub_relay_rejected_total", timeout, s.RejectedTimeout)
	total(r, "zedhub_relay_pairs_closed_total", refused, s.PairClosedRefused)
	total(r, "zedhub_relay_pairs_closed_total", expired, s.PairClosedExpired)
	total(r, "zedhub_relay_pairs_closed_total", revoked, s.PairClosedRevoked)
	total(r, "zedhub_relay_pairs_closed_total", keyCompromised, s.PairClosedKeyCompromised)
	total(r, "zedhub_relay_pairs_closed_total", pairLimit, s.PairClosedPairLimit)
	total(r, "zedhub_relay_pairs_closed_total", disconnect, s.PairClosedDisconnect)
}

func copySTUN(r *metrics.Registry, s stunserver.Stats) {
	total(r, "zedhub_stun_requests_total", served, s.Served)
	total(r, "zedhub_stun_requests_total", invalidSource, s.InvalidSource)
	total(r, "zedhub_stun_requests_total", rateLimitSource, s.RateLimitSource)
	total(r, "zedhub_stun_requests_total", rateLimitGlobal, s.RateLimitGlobal)
	total(r, "zedhub_stun_requests_total", invalidMessage, s.InvalidMessage)
	total(r, "zedhub_stun_requests_total", writeError, s.WriteError)
	total(r, "zedhub_stun_requests_total", readError, s.ReadError)
	_ = r.SetTotal("zedhub_stun_source_evictions_total", nil, s.Evictions)
}
