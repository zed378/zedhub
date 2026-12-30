package serve

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zed378/zedhub/internal/controller/store"
	"github.com/zed378/zedhub/internal/controller/transport"
)

func testTelemetry(t *testing.T, now *time.Time) *telemetry {
	t.Helper()
	m, err := newTelemetry(func() time.Time { return *now }, func() (uint64, uint64, bool) { return 25, 100, true })
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func value(t *testing.T, m *telemetry, series string) string {
	t.Helper()
	for line := range strings.Lines(string(m.reg.Text())) {
		if v, ok := strings.CutPrefix(line, series+" "); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no series %s", series)
	return ""
}

func expect(t *testing.T, m *telemetry, want map[string]string) {
	t.Helper()
	for series, v := range want {
		if got := value(t, m, "zedhub_controller_"+series); got != v {
			t.Errorf("%s = %s, want %s", series, got, v)
		}
	}
}

// TestAB21_ControllerCatalog fixes every series, so a new label value needs a review.
func TestAB21_ControllerCatalog(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var got []string
	for line := range strings.Lines(string(testTelemetry(t, &now).reg.Text())) {
		if !strings.HasPrefix(line, "#") {
			got = append(got, strings.TrimPrefix(strings.Fields(line)[0], "zedhub_"))
		}
	}
	want := map[string][]string{
		"controller_api_requests_total":           {"client_error", "forbidden", "ok", "rate_limited", "server_error", "unauthorized"},
		"controller_rejected_total":               {"hello_rate", "hello_slot", "identity", "proof_rate", "proof_worker", "stream_cap", "tls_concurrency", "tls_deadline", "tls_rate"},
		"controller_relays":                       {"current", "stale"},
		"controller_streams_closed_total":         {"join_timeout", "queue_overflow", "replaced", "write_deadline"},
		"control_keepalive_skipped_total":         {"queue_full"},
		"controller_challenges_total":             nil,
		"controller_login_total":                  nil,
		"controller_api_request_duration_seconds": nil,
	}
	var all []string
	for name, reasons := range want {
		for _, r := range reasons {
			all = append(all, name+`{reason="`+r+`"}`)
		}
	}
	for _, name := range []string{"controller_challenges_total", "controller_login_total"} {
		all = append(all, name+`{outcome="failure"}`, name+`{outcome="success"}`)
	}
	for _, le := range []string{"0.005", "0.025", "0.1", "0.25", "1", "2.5", "10", "+Inf"} {
		all = append(all, `controller_api_request_duration_seconds_bucket{le="`+le+`"}`)
	}
	all = append(all, "controller_api_request_duration_seconds_sum", "controller_api_request_duration_seconds_count", "control_keepalive_sent_total",
		"controller_database_up", "controller_maintenance_failures_total", "controller_netmap_poll_failures_total", "controller_streams_active",
		"controller_disk_free_bytes", "controller_disk_size_bytes")
	slices.Sort(got)
	slices.Sort(all)
	if !slices.Equal(got, all) {
		t.Fatalf("got  %q\nwant %q", got, all)
	}
}

// Every counter of the admission control must have a metric or a reason not to.
func TestCopyAdmissionCoversEveryCounter(t *testing.T) {
	unused := map[string]bool{
		"TLSHandshakesAccepted": true, "HelloChallengeAccepted": true, "ProofVerifyAccepted": true, // Successes show as streams and challenges.
		"SourceAttributedCount": true, "SourceUnavailableCount": true, // Follow from the configuration.
	}
	typ := reflect.TypeFor[transport.AdmissionSnapshot]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Type.Kind() != reflect.Uint64 {
			continue
		}
		now := time.Unix(1_800_000_000, 0)
		m := testTelemetry(t, &now)
		before := string(m.reg.Text())
		var s transport.AdmissionSnapshot
		reflect.ValueOf(&s).Elem().Field(i).SetUint(7)
		m.copyAdmission(s)
		if changed := string(m.reg.Text()) != before; changed == unused[f.Name] {
			t.Errorf("%s: metric changed is %v", f.Name, changed)
		}
	}
}

type fakeRelays struct {
	relays []store.Relay
	err    error
	calls  int
}

func (f *fakeRelays) ListEnabledRelays(context.Context) (*store.RelayMapView, error) {
	f.calls++
	return &store.RelayMapView{Relays: f.relays}, f.err
}

func TestRelayAge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := testTelemetry(t, &now)
	a, b := store.Relay{RelayID: store.ID{1}}, store.Relay{RelayID: store.ID{2}}
	repo := &fakeRelays{relays: []store.Relay{a, b}}
	step := func(d time.Duration, current, stale string) {
		t.Helper()
		now = now.Add(d)
		m.maintenance(t.Context(), repo, nil)
		expect(t, m, map[string]string{`relays{reason="current"}`: current, `relays{reason="stale"}`: stale, "database_up": "1", "disk_free_bytes": "25", "disk_size_bytes": "100"})
	}
	step(0, "2", "0") // Right after the start nobody is late.
	m.relayFetched(a.RelayID)
	step(relayStaleAfter, "2", "0")
	step(hostObservationsInterval, "0", "2")
	m.relayFetched(b.RelayID)
	step(hostObservationsInterval, "1", "1")
	repo.relays = repo.relays[:1]
	step(hostObservationsInterval, "0", "1")
	if m.relayFetchedAt(b.RelayID).IsZero() {
		t.Fatal("the last contact of a disabled relay is lost")
	}
	calls := repo.calls
	step(time.Second, "0", "1")
	if repo.calls != calls {
		t.Fatal("each pass reads the relays")
	}
}

func TestMaintenanceMetrics(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := testTelemetry(t, &now)
	repo := &fakeRelays{}
	m.maintenance(t.Context(), repo, store.ErrStorage)
	expect(t, m, map[string]string{"database_up": "0", "maintenance_failures_total": "1"})
	m.maintenance(t.Context(), repo, nil)
	expect(t, m, map[string]string{"database_up": "1", "maintenance_failures_total": "1"})
	now, repo.err = now.Add(time.Minute), store.ErrStorage
	m.maintenance(t.Context(), repo, nil)
	expect(t, m, map[string]string{"database_up": "0", "maintenance_failures_total": "2"})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.maintenance(ctx, repo, nil)
	expect(t, m, map[string]string{"maintenance_failures_total": "2"})
}

func TestRequestMetrics(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := testTelemetry(t, &now)
	for status, label := range map[int]string{
		200: "ok", 204: "ok", 304: "ok", 400: "client_error", 404: "client_error", 409: "client_error",
		401: "unauthorized", 403: "forbidden", 429: "rate_limited", 500: "server_error", 503: "server_error",
	} {
		series := `api_requests_total{reason="` + label + `"}`
		before := value(t, m, "zedhub_controller_"+series)
		m.Request(status, time.Millisecond, false)
		if value(t, m, "zedhub_controller_"+series) == before {
			t.Errorf("status %d did not count as %s", status, label)
		}
	}
	m.Request(200, time.Hour, true)
	m.Request(200, -time.Second, false)
	m.Login(true)
	m.Login(false)
	m.challenge(nil)
	m.challenge(errors.New("SYNTHETIC_MARKER"))
	m.netmapPoll(nil)
	m.netmapPoll(errors.New("SYNTHETIC_MARKER"))
	expect(t, m, map[string]string{
		"api_request_duration_seconds_count": "12", `login_total{outcome="success"}`: "1", `login_total{outcome="failure"}`: "1",
		`challenges_total{outcome="success"}`: "1", `challenges_total{outcome="failure"}`: "1", "netmap_poll_failures_total": "1",
	})
	if strings.Contains(string(m.reg.Text()), "MARKER") {
		t.Fatal("an error text reached the metrics")
	}
	var none *telemetry
	none.challenge(nil)
	none.netmapPoll(store.ErrStorage)
	none.relayFetched(store.ID{1})
	none.maintenance(t.Context(), nil, nil)
}

// The document is the catalog that operators read, so it must name every metric.
func TestCatalogDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/OBSERVABILITY/00-LOGS-METRICS-ALERTS.md")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	for line := range strings.Lines(string(testTelemetry(t, &now).reg.Text())) {
		if f := strings.Fields(line); f[0] == "#" && f[1] == "TYPE" && !strings.Contains(string(doc), "`"+f[2]+"`") {
			t.Errorf("%s is not in the document", f[2])
		}
	}
}
