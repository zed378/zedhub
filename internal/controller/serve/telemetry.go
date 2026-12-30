package serve

import (
	"context"
	"sync"
	"time"

	"github.com/zed378/zedhub/internal/controller/httpapi"
	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
	"github.com/zed378/zedhub/internal/obs/metrics"
)

const (
	metricDatabaseUp         = "zedhub_controller_database_up"
	metricMaintenanceFailed  = "zedhub_controller_maintenance_failures_total"
	metricNetmapPollFailed   = "zedhub_controller_netmap_poll_failures_total"
	metricStreamsActive      = "zedhub_controller_streams_active"
	metricStreamsClosed      = "zedhub_controller_streams_closed_total"
	metricRejected           = "zedhub_controller_rejected_total"
	metricChallenges         = "zedhub_controller_challenges_total"
	metricAPIRequests        = "zedhub_controller_api_requests_total"
	metricAPIDuration        = "zedhub_controller_api_request_duration_seconds"
	metricLogins             = "zedhub_controller_login_total"
	metricRelays             = "zedhub_controller_relays"
	metricDiskFree           = "zedhub_controller_disk_free_bytes"
	metricDiskSize           = "zedhub_controller_disk_size_bytes"
	relayStaleAfter          = 10 * time.Minute // Initial value (P4-08).
	hostObservationsInterval = 15 * time.Second // Initial value: one scrape interval.
)

var (
	succeeded = metrics.Labels{"outcome": "success"}
	failed    = metrics.Labels{"outcome": "failure"}
)

func reason(v string) metrics.Labels { return metrics.Labels{"reason": v} }

func outcome(ok bool) metrics.Labels {
	if ok {
		return succeeded
	}
	return failed
}

// telemetry holds the metrics of the controller. A nil telemetry counts nothing.
type telemetry struct {
	reg       *metrics.Registry
	keepalive func(transport.AdmissionSnapshot) error
	disk      func() (free, size uint64, ok bool)
	started   time.Time
	now       func() time.Time

	// nextLook belongs to the maintenance loop.
	nextLook time.Time

	mu      sync.Mutex
	fetched map[store.ID]time.Time
}

func newTelemetry(now func() time.Time, disk func() (uint64, uint64, bool)) (*telemetry, error) {
	reg, err := metrics.New(metrics.MaxSeries)
	if err != nil {
		return nil, err
	}
	outcomes := map[string][]string{"outcome": {"success", "failure"}}
	reasons := func(v ...string) map[string][]string { return map[string][]string{"reason": v} }
	definitions := []metrics.Definition{
		{Name: metricDatabaseUp, Kind: metrics.Gauge, Help: "1 if the last maintenance pass reached the database."},
		{Name: metricMaintenanceFailed, Kind: metrics.Counter, Help: "Failed maintenance passes."},
		{Name: metricNetmapPollFailed, Kind: metrics.Counter, Help: "Failed reads of the change queue, which end the control streams."},
		{Name: metricStreamsActive, Kind: metrics.Gauge, Help: "Control streams of nodes."},
		{Name: metricStreamsClosed, Kind: metrics.Counter, Help: "Control streams that the controller ended.", Labels: reasons("queue_overflow", "write_deadline", "replaced", "join_timeout")},
		{Name: metricRejected, Kind: metrics.Counter, Help: "Connections and proofs refused before a stream exists.", Labels: reasons(
			"tls_concurrency", "tls_rate", "tls_deadline", "hello_rate", "hello_slot", "identity", "proof_rate", "proof_worker", "stream_cap")},
		{Name: metricChallenges, Kind: metrics.Counter, Help: "Results of challenges, proofs, enrollments and key changes.", Labels: outcomes},
		{Name: metricAPIRequests, Kind: metrics.Counter, Help: "Answers of the management API.", Labels: reasons(
			"ok", "client_error", "unauthorized", "forbidden", "rate_limited", "server_error")},
		{Name: metricAPIDuration, Kind: metrics.Histogram, Help: "Time until the answer of the management API, without exports.", Bounds: []float64{0.005, 0.025, 0.1, 0.25, 1, 2.5, 10}},
		{Name: metricLogins, Kind: metrics.Counter, Help: "Completed logins and refused login steps.", Labels: outcomes},
		{Name: metricRelays, Kind: metrics.Gauge, Help: "Enabled relays by the age of their last state fetch.", Labels: reasons("current", "stale")},
	}
	if disk != nil {
		definitions = append(definitions,
			metrics.Definition{Name: metricDiskFree, Kind: metrics.Gauge, Help: "Free bytes of the file system that holds the database."},
			metrics.Definition{Name: metricDiskSize, Kind: metrics.Gauge, Help: "Size of the file system that holds the database."})
	}
	for _, d := range definitions {
		if err := reg.Register(d); err != nil {
			return nil, err
		}
	}
	keepalive, err := transport.RegisterKeepaliveMetrics(reg)
	if err != nil {
		return nil, err
	}
	return &telemetry{reg: reg, keepalive: keepalive, disk: disk, started: now(), now: now, fetched: make(map[store.ID]time.Time)}, nil
}

// copyAdmission runs before each scrape. Names and labels are constants that the
// catalog test covers, so the registry cannot refuse an update.
func (t *telemetry) copyAdmission(s transport.AdmissionSnapshot) {
	_ = t.reg.Set(metricStreamsActive, nil, float64(s.ActiveStreams))
	for label, total := range map[string]uint64{
		"queue_overflow": s.QueueOverflowClosed, "write_deadline": s.WriteDeadlineClosed, "replaced": s.StreamReplaced, "join_timeout": s.StreamJoinTimeout,
	} {
		_ = t.reg.SetTotal(metricStreamsClosed, reason(label), total)
	}
	for label, total := range map[string]uint64{
		"tls_concurrency": s.TLSConcurrencyRejected, "tls_rate": s.TLSRateRejected, "tls_deadline": s.HandshakeDeadlineExpired,
		"hello_rate": s.HelloChallengeRateReject, "hello_slot": s.HelloChallengeSlotReject, "identity": s.ChallengeIdentityRejected,
		"proof_rate": s.ProofVerifyRateRejected, "proof_worker": s.ProofVerifyWorkerRejected, "stream_cap": s.StreamCapRejected,
	} {
		_ = t.reg.SetTotal(metricRejected, reason(label), total)
	}
	_ = t.keepalive(s)
}

func (t *telemetry) challenge(err error) {
	if t != nil {
		_ = t.reg.Add(metricChallenges, outcome(err == nil), 1)
	}
}

func (t *telemetry) netmapPoll(err error) {
	if t != nil && err != nil {
		_ = t.reg.Add(metricNetmapPollFailed, nil, 1)
	}
}

// Request implements httpapi.Meter.
func (t *telemetry) Request(status int, took time.Duration, export bool) {
	label := "ok"
	switch {
	case status >= 500:
		label = "server_error"
	case status == 401:
		label = "unauthorized"
	case status == 403:
		label = "forbidden"
	case status == 429:
		label = "rate_limited"
	case status >= 400:
		label = "client_error"
	}
	_ = t.reg.Add(metricAPIRequests, reason(label), 1)
	if !export {
		_ = t.reg.Observe(metricAPIDuration, max(took, 0).Seconds())
	}
}

// Login implements httpapi.Meter.
func (t *telemetry) Login(ok bool) { _ = t.reg.Add(metricLogins, outcome(ok), 1) }

func (t *telemetry) relayFetched(id store.ID) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fetched[id] = t.now()
}

type relayLister interface {
	ListEnabledRelays(ctx context.Context) (*store.RelayMapView, error)
}

// maintenance records the result of a pass. Now and then it also looks at the
// relays and the disk, so that a scrape itself never reads the database.
func (t *telemetry) maintenance(ctx context.Context, repo relayLister, err error) {
	if t == nil {
		return
	}
	if err == nil && !t.now().Before(t.nextLook) {
		var view *store.RelayMapView
		if view, err = repo.ListEnabledRelays(ctx); err == nil {
			t.countRelays(view.Relays)
			t.nextLook = t.now().Add(hostObservationsInterval)
		}
		if ctx.Err() != nil {
			return
		}
	}
	if t.disk != nil {
		if free, size, ok := t.disk(); ok {
			_ = t.reg.Set(metricDiskFree, nil, float64(free))
			_ = t.reg.Set(metricDiskSize, nil, float64(size))
		}
	}
	if err != nil {
		_ = t.reg.Add(metricMaintenanceFailed, nil, 1)
		_ = t.reg.Set(metricDatabaseUp, nil, 0)
		return
	}
	_ = t.reg.Set(metricDatabaseUp, nil, 1)
}

func (t *telemetry) countRelays(relays []store.Relay) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now, stale := t.now(), 0
	enabled := make(map[store.ID]time.Time, len(relays))
	for _, r := range relays {
		last, seen := t.fetched[r.RelayID]
		if seen {
			enabled[r.RelayID] = last
		} else {
			last = t.started // Nobody could fetch before the controller ran.
		}
		if now.Sub(last) > relayStaleAfter {
			stale++
		}
	}
	t.fetched = enabled // Forgets relays that were removed or disabled.
	_ = t.reg.Set(metricRelays, reason("stale"), float64(stale))
	_ = t.reg.Set(metricRelays, reason("current"), float64(len(relays)-stale))
}

var _ httpapi.Meter = (*telemetry)(nil)
